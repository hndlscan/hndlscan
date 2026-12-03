# Credential inventory format

`hndlscan import` accepts a generic inventory, so credentials from **any** SaaS or internal system can be scored with the same rules as AWS, Azure, GCP and GitHub. Export what you can (an admin console CSV, an API call, a spreadsheet) into this shape.

## Fields

CSV with a header row, or a JSON array of objects. Field names are case-insensitive. Only `name` and `system` are required.

| Field | Example | Meaning |
|---|---|---|
| `name` | `prod-billing-api-key` | Identifies the credential. Never put the secret value here. |
| `system` | `stripe` | Where the credential is valid. |
| `type` | `api-key`, `oauth-client-secret`, `password`, `bot-token` | Free text. |
| `owner` | `payments-team` | Who rotates it. |
| `created_at` | `2024-01-15` or RFC 3339 | Issue date. |
| `last_rotated_at` | `2025-06-01` | Used instead of `created_at` when present. |
| `expires_at` | `2027-01-01` | Already-expired credentials are skipped. |
| `last_used_at` | `2026-12-01` | Informational. |
| `transport` | `classical`, `pq`, `unknown` | `pq` means every endpoint it is sent to has used post-quantum key exchange **since it was issued**. Those rows are skipped. |
| `endpoint` | `https://api.stripe.com` | Where it is sent. Probe it with `hndlscan probe`. |
| `privilege` | `high`, `admin`, `medium`, `low` | `high`/`admin` raises priority to P1 regardless of age. |
| `id` | `cred-123` | Your identifier; shown as the location. |
| `notes` | | Free text. |

## Scoring

A credential is reported when it is still valid, not marked `pq`, and was last rotated before `--cutoff` (default: today, meaning no verified cutover yet):

- **P1:** older than `--max-age` days (default 90) or `privilege` is high/admin.
- **P2:** newer than that, or the issue date is unknown.

## Template

See [`examples/inventory/credentials.csv`](../examples/inventory/credentials.csv).

## Built-in importers

These formats are detected automatically:

| Source | Command that produces the input |
|---|---|
| AWS IAM | `aws iam generate-credential-report; aws iam get-credential-report --query Content --output text \| base64 -d > aws.csv` |
| Azure / Entra ID app client secrets | `az ad app list --all > azure-apps.json` |
| GCP service account keys | `gcloud iam service-accounts keys list --iam-account SA_EMAIL --format=json > gcp-keys.json` |
| TruffleHog | `trufflehog git file://. --json > trufflehog.jsonl` |
| Gitleaks / Betterleaks | `gitleaks git --report-format json --report-path gitleaks.json` |
| GitHub (org-wide) | `hndlscan github --org NAME` (native, no import needed) |

Plaintext secret values in TruffleHog and Gitleaks output are reduced to a truncated SHA-256 fingerprint and discarded. They are never written to a report.

Contributions of native importers for more platforms are welcome; see [CONTRIBUTING.md](../CONTRIBUTING.md).
