import base64
import os
import subprocess
import tempfile
import unittest
import urllib.error
from datetime import datetime, timezone
from unittest import mock

import guardian

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def event(event_id, kind="force_push", ref="refs/heads/main", actor="attacker",
          before="a" * 40, after="b" * 40, when="2026-12-09T11:00:00Z"):
    return {"id": event_id, "activity_type": kind, "ref": ref, "timestamp": when,
            "actor": {"login": actor}, "before": before, "after": after}


class FakeGitHub:
    """Stands in for the GitHub API: activity per repo, branch tips, and alert issues."""

    def __init__(self, activity, branches=None, issues=None):
        self.activity = activity          # {(repo, type): [events]}
        self.branches = branches or {}    # {(repo, branch): sha}
        self.issues = issues or []
        self.writes = []

    def get(self, path):
        if "/activity?" in path:
            repo = path.split("/repos/Cuoral/")[1].split("/")[0]
            kind = path.split("activity_type=")[1].split("&")[0]
            return self.activity.get((repo, kind), [])
        if "/git/ref/heads/" in path:
            repo = path.split("/repos/Cuoral/")[1].split("/")[0]
            branch = path.split("/git/ref/heads/")[1]
            if (repo, branch) not in self.branches:
                raise urllib.error.HTTPError(path, 404, "Not Found", {}, None)
            return {"object": {"sha": self.branches[(repo, branch)]}}
        raise AssertionError(path)

    def paginate(self, path, key=None):
        assert "/security-alerts/issues" in path
        return iter(self.issues)

    def request(self, method, path, body=None, auth=None):
        self.writes.append((method, path, body))
        if path.endswith("/security-alerts/issues"):
            self.issues.append({"body": body["body"]})
        return None, ""


def config(**overrides):
    env = {"GUARDIAN_ORG": "Cuoral", "GUARDIAN_ALERT_REPO": "security-alerts"}
    env.update(overrides)
    with mock.patch.dict(os.environ, env, clear=True):
        return guardian.Config()


REPOS = [{"name": "cuoral-portal"}, {"name": "old-repo", "archived": True}]


class RunTests(unittest.TestCase):
    def test_alerts_once_per_event_with_empty_allowlist(self):
        gh = FakeGitHub({("cuoral-portal", "force_push"): [event(1, actor="electr-OP")]})
        cfg = config()
        self.assertEqual(guardian.run(gh, cfg, REPOS, now=NOW), 0)
        self.assertEqual(guardian.run(gh, cfg, REPOS, now=NOW), 0)
        issues = [w for w in gh.writes if w[1].endswith("/issues")]
        self.assertEqual(len(issues), 1)
        self.assertIn("guardian-event:cuoral-portal:1", issues[0][2]["body"])
        self.assertIn("electr-OP", issues[0][2]["body"])

    def test_allowlisted_actor_old_event_and_unwatched_branch_are_skipped(self):
        gh = FakeGitHub({("cuoral-portal", "force_push"): [
            event(1, actor="electr-OP"),
            event(2, when="2026-12-01T00:00:00Z"),
            event(3, ref="refs/heads/feature/x"),
        ]})
        guardian.run(gh, config(GUARDIAN_ALLOWLIST="Electr-OP", GUARDIAN_BRANCHES="main"), REPOS, now=NOW)
        self.assertEqual(gh.writes, [])

    def test_deletions_only_watched_on_main_by_default(self):
        gh = FakeGitHub({("cuoral-portal", "branch_deletion"): [
            event(10, kind="branch_deletion", ref="refs/heads/feature/merged"),
            event(11, kind="branch_deletion"),
        ]})
        guardian.run(gh, config(), REPOS, now=NOW)
        self.assertEqual(len(gh.issues), 1)
        self.assertIn("cuoral-portal:11", gh.issues[0]["body"])

    def test_dry_run_writes_nothing(self):
        gh = FakeGitHub({("cuoral-portal", "branch_deletion"): [event(5, kind="branch_deletion")]})
        guardian.run(gh, config(GUARDIAN_DRY_RUN="1"), REPOS, now=NOW)
        self.assertEqual(gh.writes, [])

    def test_restore_moves_branch_back_only_if_unchanged(self):
        gh = FakeGitHub({("cuoral-portal", "force_push"): [event(7)]},
                        branches={("cuoral-portal", "main"): "b" * 40})
        guardian.run(gh, config(GUARDIAN_MODE="restore"), REPOS, now=NOW)
        self.assertEqual(gh.writes[0], ("PATCH", "/repos/Cuoral/cuoral-portal/git/refs/heads/main",
                                        {"sha": "a" * 40, "force": True}))
        self.assertIn("Restored", gh.issues[-1]["body"])

        moved = FakeGitHub({("cuoral-portal", "force_push"): [event(8)]},
                           branches={("cuoral-portal", "main"): "c" * 40})
        guardian.run(moved, config(GUARDIAN_MODE="restore"), REPOS, now=NOW)
        self.assertFalse(any(w[0] == "PATCH" for w in moved.writes))
        self.assertIn("Not restored", moved.issues[-1]["body"])

    def test_restore_recreates_deleted_branch(self):
        gh = FakeGitHub({("cuoral-portal", "branch_deletion"): [event(9, kind="branch_deletion")]})
        guardian.run(gh, config(GUARDIAN_MODE="restore"), REPOS, now=NOW)
        self.assertEqual(gh.writes[0], ("POST", "/repos/Cuoral/cuoral-portal/git/refs",
                                        {"ref": "refs/heads/main", "sha": "a" * 40}))

    def test_app_login_ignores_its_own_restores(self):
        """A restore is itself a force-push; reacting to it flips the branch back forever."""
        def api(method, path, body=None, auth=None):
            if path == "/orgs/Cuoral/installation":
                return {"id": 1, "app_slug": "cuoral-repo-guardian"}, ""
            return {"token": "t"}, ""

        env = {"GUARDIAN_APP_ID": "1", "GUARDIAN_APP_PRIVATE_KEY": "key"}
        cfg = config()
        with mock.patch.dict(os.environ, env), mock.patch.object(guardian, "app_jwt", return_value="jwt"), \
                mock.patch.object(guardian.GitHub, "request", side_effect=api), \
                mock.patch.object(guardian.GitHub, "paginate", return_value=iter(REPOS)):
            guardian.login(cfg)

        gh = FakeGitHub({("cuoral-portal", "force_push"): [
            event(1, actor="electr-OP"),
            event(2, actor="cuoral-repo-guardian[bot]", before="b" * 40, after="a" * 40),
        ]}, branches={("cuoral-portal", "main"): "b" * 40})
        cfg.mode = "restore"
        guardian.run(gh, cfg, REPOS, now=NOW)
        patches = [w for w in gh.writes if w[0] == "PATCH"]
        self.assertEqual(patches, [("PATCH", "/repos/Cuoral/cuoral-portal/git/refs/heads/main",
                                    {"sha": "a" * 40, "force": True})])
        self.assertEqual(len(gh.issues), 1)

    def test_api_error_fails_the_run(self):
        gh = FakeGitHub({})
        gh.get = mock.Mock(side_effect=urllib.error.HTTPError("x", 500, "err", {}, None))
        self.assertEqual(guardian.run(gh, config(), REPOS, now=NOW), 1)

    def test_bad_mode_is_rejected(self):
        with self.assertRaises(SystemExit):
            config(GUARDIAN_MODE="delete")


class JwtTests(unittest.TestCase):
    def test_jwt_signature_verifies_with_public_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            key, pub = os.path.join(tmp, "k.pem"), os.path.join(tmp, "p.pem")
            subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
            subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", pub], check=True, capture_output=True)
            with open(key) as handle:
                token = guardian.app_jwt(12345, handle.read(), now=1_700_000_000)
            header, payload, signature = token.split(".")
            sig_path = os.path.join(tmp, "sig")
            with open(sig_path, "wb") as handle:
                handle.write(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)))
            result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig_path],
                                    input=f"{header}.{payload}".encode(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'"iss": "12345"', base64.urlsafe_b64decode(payload + "=="))


if __name__ == "__main__":
    unittest.main()
