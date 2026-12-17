#!/usr/bin/env python3
"""Watch every repository in a GitHub organization for force-pushes and branch
deletions, and open an alert issue in a private repository for each one.

Runs unchanged in GitHub Actions and in a Kubernetes CronJob. Uses only the
standard library plus the `openssl` command (to sign the GitHub App JWT).
Each event gets one issue; the issues double as the record of handled events,
so both runners share state and never alert twice for the same event.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

API = "https://api.github.com"
MARKER = "<!-- guardian-event:{} -->"


def env_list(name, default=""):
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


class Config:
    def __init__(self):
        self.org = os.environ.get("GUARDIAN_ORG", "Cuoral")
        self.alert_repo = os.environ.get("GUARDIAN_ALERT_REPO", "security-alerts")
        self.allowlist = {login.lower() for login in env_list("GUARDIAN_ALLOWLIST")}
        self.branches = env_list("GUARDIAN_BRANCHES", "*")
        self.deletion_branches = env_list("GUARDIAN_DELETION_BRANCHES", "main")
        self.events = env_list("GUARDIAN_EVENTS", "force_push,branch_deletion")
        self.mode = os.environ.get("GUARDIAN_MODE", "alert")
        self.dry_run = os.environ.get("GUARDIAN_DRY_RUN") == "1"
        self.verbose = os.environ.get("GUARDIAN_VERBOSE") == "1"
        self.lookback = timedelta(hours=int(os.environ.get("GUARDIAN_LOOKBACK_HOURS", "6")))
        if self.mode not in ("alert", "restore"):
            raise SystemExit("GUARDIAN_MODE must be 'alert' or 'restore'")


class GitHub:
    def __init__(self, token):
        self.token = token

    def request(self, method, path, body=None, auth=None):
        url = path if path.startswith("http") else API + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "repo-guardian")
        req.add_header("Authorization", auth or f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else None, resp.headers.get("Link", "")

    def get(self, path):
        return self.request("GET", path)[0]

    def paginate(self, path, key=None):
        url = path
        while url:
            data, link = self.request("GET", url)
            yield from (data[key] if key else data)
            url = next((part.split(";")[0].strip(" <>") for part in link.split(",")
                        if 'rel="next"' in part), None)


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def app_jwt(app_id, private_key_pem, now=None):
    """Sign a GitHub App JWT (RS256) with the openssl command."""
    now = int(now or time.time())
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}).encode())
    signing_input = f"{header}.{payload}".encode()
    key_fd, key_path = tempfile.mkstemp(suffix=".pem")  # created with mode 0600
    try:
        with os.fdopen(key_fd, "w") as handle:
            handle.write(private_key_pem)
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=signing_input, capture_output=True, check=True,
        ).stdout
    finally:
        os.remove(key_path)
    return f"{header}.{payload}.{b64url(signature)}"


def login(cfg):
    """Return (client, repositories) using a GitHub App, or GITHUB_TOKEN for local tests."""
    app_id = os.environ.get("GUARDIAN_APP_ID")
    if app_id:
        key = os.environ.get("GUARDIAN_APP_PRIVATE_KEY")
        if not key:
            with open(os.environ["GUARDIAN_APP_PRIVATE_KEY_FILE"]) as handle:
                key = handle.read()
        app = GitHub(None)
        auth = f"Bearer {app_jwt(app_id, key)}"
        installation = app.request("GET", f"/orgs/{cfg.org}/installation", auth=auth)[0]
        # A restore is itself a force-push by this App. Reacting to it would undo the
        # restore, then undo that, forever, so the App's own account is always trusted.
        cfg.allowlist.add(f"{installation['app_slug']}[bot]".lower())
        token = app.request("POST", f"/app/installations/{installation['id']}/access_tokens",
                            body={}, auth=auth)[0]["token"]
        client = GitHub(token)
        return client, list(client.paginate("/installation/repositories?per_page=100", "repositories"))
    client = GitHub(os.environ["GITHUB_TOKEN"])
    return client, list(client.paginate(f"/orgs/{cfg.org}/repos?type=all&per_page=100"))


def watched(cfg, event_type, ref):
    branches = cfg.deletion_branches if event_type == "branch_deletion" else cfg.branches
    return "*" in branches or ref.removeprefix("refs/heads/") in branches


def new_events(gh, cfg, repo, since, handled):
    for event_type in cfg.events:
        query = urllib.parse.urlencode({"activity_type": event_type, "time_period": "week", "per_page": 100})
        for event in gh.get(f"/repos/{cfg.org}/{repo}/activity?{query}") or []:
            key = f"{repo}:{event['id']}"
            when = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            actor = (event.get("actor") or {}).get("login", "unknown")
            if (key in handled or when < since or actor.lower() in cfg.allowlist
                    or not watched(cfg, event_type, event["ref"])):
                continue
            yield key, event


def restore(gh, cfg, repo, event):
    """Put the branch back on its previous commit, only if nobody has pushed since."""
    branch = event["ref"].removeprefix("refs/heads/")
    path = f"/repos/{cfg.org}/{repo}/git/ref/heads/{urllib.parse.quote(branch)}"
    try:
        current = gh.get(path)["object"]["sha"]
    except urllib.error.HTTPError as err:
        if err.code != 404:
            raise
        current = None
    if event["activity_type"] == "force_push" and current == event["after"]:
        gh.request("PATCH", f"/repos/{cfg.org}/{repo}/git/refs/heads/{urllib.parse.quote(branch)}",
                   body={"sha": event["before"], "force": True})
        return f"Restored `{branch}` to `{event['before'][:8]}`."
    if event["activity_type"] == "branch_deletion" and current is None:
        gh.request("POST", f"/repos/{cfg.org}/{repo}/git/refs",
                   body={"ref": event["ref"], "sha": event["before"]})
        return f"Recreated `{branch}` at `{event['before'][:8]}`."
    return "Not restored: the branch has changed since this event. Check it by hand."


def alert_body(cfg, repo, key, event, outcome):
    base = f"https://github.com/{cfg.org}/{repo}"
    before, after = event.get("before", ""), event.get("after", "")
    lines = [
        f"**{event['activity_type'].replace('_', ' ')}** on `{repo}` branch `{event['ref'].removeprefix('refs/heads/')}`",
        "",
        f"- Actor: `{(event.get('actor') or {}).get('login', 'unknown')}`",
        f"- Time (UTC): {event['timestamp']}",
        f"- Before: [`{before[:8]}`]({base}/commit/{before})",
    ]
    if event["activity_type"] == "force_push":
        lines += [f"- After: [`{after[:8]}`]({base}/commit/{after})",
                  f"- Compare: {base}/compare/{before}...{after}"]
    lines += ["", f"Result: {outcome}", "", MARKER.format(key)]
    return "\n".join(lines)


def run(gh, cfg, repos, now=None):
    now = now or datetime.now(timezone.utc)
    since = now - cfg.lookback
    issues_path = (f"/repos/{cfg.org}/{cfg.alert_repo}/issues?state=all&per_page=100"
                   f"&since={(since - timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    handled = {line.split("guardian-event:")[1].split(" ")[0]
               for issue in gh.paginate(issues_path)
               for line in (issue.get("body") or "").splitlines() if "guardian-event:" in line}
    alerts = errors = 0
    names = sorted(r["name"] for r in repos if not r.get("archived"))
    for repo in names:
        try:
            for key, event in new_events(gh, cfg, repo, since, handled):
                alerts += 1
                if cfg.verbose or cfg.dry_run:
                    print(f"{event['activity_type']} {repo} {event['ref']} by "
                          f"{(event.get('actor') or {}).get('login')} at {event['timestamp']}")
                if cfg.dry_run:
                    continue
                outcome = restore(gh, cfg, repo, event) if cfg.mode == "restore" else "Alert only (mode=alert)."
                title = f"{event['activity_type'].replace('_', '-')}: {repo}/{event['ref'].removeprefix('refs/heads/')}"
                gh.request("POST", f"/repos/{cfg.org}/{cfg.alert_repo}/issues",
                           body={"title": title, "body": alert_body(cfg, repo, key, event, outcome)})
                handled.add(key)
        except urllib.error.HTTPError as err:
            errors += 1
            print(f"error: HTTP {err.code} while checking a repository" + (f" ({repo})" if cfg.verbose else ""),
                  file=sys.stderr)
    print(f"checked {len(names)} repositories, {alerts} new event(s), {errors} error(s)"
          + (" [dry run]" if cfg.dry_run else ""))
    return 1 if errors else 0


def main():
    cfg = Config()
    gh, repos = login(cfg)
    return run(gh, cfg, repos)


if __name__ == "__main__":
    sys.exit(main())
