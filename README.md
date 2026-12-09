# Cuoral repo guardian

Watches every repository in the `Cuoral` GitHub organization for **force-pushes**
and **branch deletions**, and opens an issue in the private `Cuoral/security-alerts`
repository for each one (GitHub emails you about new issues there).

The same `guardian.py` runs in two places, so an attacker has to beat both:

1. **GitHub Actions** in this public repository (free), every 5 minutes. GitHub may start these runs late.
2. **A CronJob on the GKE cluster**, every 5 minutes.

Both use one GitHub App and share their record of handled events through the alert
issues, so each event is reported once.

## Behaviour

- **Allowlist is empty on purpose:** every force-push and every deletion of `main`
  alerts, including the org owner's own. Deleting other branches (for example after
  merging a PR) is ignored.
  To skip an account later, set `GUARDIAN_ALLOWLIST` (comma-separated logins).
- **Mode `alert`** (default): report only.
  **Mode `restore`**: also move a force-pushed branch back to its previous commit,
  or recreate a deleted branch, but only if nobody has pushed to it since.
  With an empty allowlist, restore would also undo your own force-pushes.
- Public Actions logs show only counts. Never set `GUARDIAN_VERBOSE=1` in the workflow.
- An API error makes the run fail, so GitHub or the cluster shows it.

## Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `GUARDIAN_ORG` | `Cuoral` | Organization to watch |
| `GUARDIAN_ALERT_REPO` | `security-alerts` | Private repo where alerts are opened |
| `GUARDIAN_ALLOWLIST` | empty | Logins to ignore |
| `GUARDIAN_BRANCHES` | `*` | Branches watched for force-pushes (`*` = all) |
| `GUARDIAN_DELETION_BRANCHES` | `main` | Branches watched for deletion (`*` = all) |
| `GUARDIAN_EVENTS` | `force_push,branch_deletion` | Event types to watch |
| `GUARDIAN_MODE` | `alert` | `alert` or `restore` |
| `GUARDIAN_LOOKBACK_HOURS` | `6` | How far back to look (covers a monitor being down up to this long) |
| `GUARDIAN_DRY_RUN` | off | `1` = print events, write nothing |
| `GUARDIAN_APP_ID` + `GUARDIAN_APP_PRIVATE_KEY` or `GUARDIAN_APP_PRIVATE_KEY_FILE` | | GitHub App login |
| `GITHUB_TOKEN` | | Local testing only, instead of the App |

## Setup (org owner)

### 1. GitHub App
Org settings → Developer settings → GitHub Apps → **New GitHub App**:
- Name: `Cuoral Repo Guardian`; Homepage URL: this repository's URL; **Webhook: off**.
- Repository permissions: **Contents: Read-only** (Read and write only if you will use `restore`),
  **Issues: Read and write**, Metadata: Read-only (automatic).
- Where can it be installed: **Only on this account**.

Create it, note the **App ID**, **Generate a private key** (downloads a `.pem`), then
**Install App** on the `Cuoral` org with **All repositories**.

### 2. GitHub Actions (this repository)
```bash
gh secret set GUARDIAN_APP_ID -R Cuoral/cuoral-repo-guardian
gh secret set GUARDIAN_APP_PRIVATE_KEY -R Cuoral/cuoral-repo-guardian < path/to/key.pem
gh variable set GUARDIAN_ENABLED -R Cuoral/cuoral-repo-guardian --body true
gh workflow run guardian.yml -R Cuoral/cuoral-repo-guardian
```

### 3. GKE
```bash
kubectl apply -f k8s/namespace.yaml
kubectl -n repo-guardian create secret generic guardian-app \
  --from-literal=app-id=<APP_ID> --from-file=private-key=path/to/key.pem
kubectl apply -k .
kubectl -n repo-guardian create job --from=cronjob/guardian guardian-first-run
kubectl -n repo-guardian logs job/guardian-first-run
```
Then delete the downloaded `.pem` from your computer.

Keep this out of the backend Helm chart: that chart deploys automatically from
`CuoralBackend` `main`, which is one of the branches being watched.

## Tests
```bash
python3 -m unittest -v test_guardian
```
