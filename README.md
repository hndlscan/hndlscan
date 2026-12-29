# hndlscan

**Find the secrets that "harvest now, decrypt later" may already have put at risk, and get a prioritized list of what to rotate.**

![hndlscan flags five secrets to rotate: the file was moved to a post-quantum age1pq recipient, but its 2024 ciphertext for a classical X25519 recipient is still in git history](docs/demo.png)

**Do you keep SOPS or age files in git?** Since version 1.4.0 (December 2026), the `age` command warns when a key is not post-quantum. [SOPS does not show that warning](https://devops-daily.com/posts/age-1-4-post-quantum-sops-secrets), and moving to a new key does not change the copies already in your git history. Run `hndlscan scan .` in a full clone to list the secrets in those old copies, by name, without decrypting anything.

On 2026-12-02 the NSA told national security system owners to *immediately* accelerate the move to post-quantum cryptography, and its inventory checklist excludes every elliptic curve except P-384 and P-521 ([advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), [joint ONCD/NSA/CISA statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)). That rules out P-256 and the Curve25519 family (X25519 and Ed25519). The joint statement also says there is no immediate and widespread threat, so treat this as planned work, not an emergency.

Upgrading TLS protects **future** traffic. It does nothing for secrets that were **already** encrypted with those algorithms, wherever that ciphertext now lives: git history, every clone and fork, CI caches, backups, recorded traffic. `hndlscan` finds those secrets and tells you which to rotate first.

```
$ hndlscan scan .
P0  [A] SOPS file encrypted to a classical age recipient (age X25519)
    deploy/prod/secrets.enc.yaml:11 · in git history since 2024-03-11 (5323ec54) · no longer in current tree
    Rotate (5): AWS_SECRET_ACCESS_KEY, DATABASE_URL, JWT_SIGNING_SECRET, SENDGRID_API_KEY, STRIPE_SECRET_KEY
    1 of 2 recipients are classical; any single recipient can decrypt every value. Ciphertext is in git
    history (first committed 2024-03-11); re-encrypting does not remove it from existing clones, so rotate the secrets.

P1  [A] .sops.yaml creation rule encrypts new files to classical age recipients
P2  [C] cosign signing key uses ECDSA P-256                  .github/cosign.pub:1
P2  [C] JWK signature key uses EC P-256 (kid=auth-2023)      config/jwks.json:1

Summary: 5 secrets/credentials to rotate · 2 signing keys to migrate · 0 endpoints without PQ key exchange
Exposure is not compromise: a finding means the data would be readable or forgeable if the listed algorithm is broken.
```

In that example the team had already migrated the file to a post-quantum `age1pq1…` recipient and deleted three of the secrets. hndlscan still lists all five, because the old ciphertext is in every clone. **Re-encrypting is not remediation. Rotation is.**

It never decrypts anything, never prints secret values, and makes no network calls unless you ask it to.

## Install

```sh
go install github.com/hndlscan/hndlscan/cmd/hndlscan@latest   # Go 1.26+
```

Or download a binary from [Releases](https://github.com/hndlscan/hndlscan/releases) (each has a build provenance attestation: `gh attestation verify <file> -R hndlscan/hndlscan`), or use the container:

```sh
docker build -t hndlscan . && docker run --rm -v "$PWD:/repo:ro" hndlscan
```

`git` must be on `PATH` for history scanning.

## What it checks

| Class | What | Why it matters | Default priority |
|---|---|---|---|
| **A: stored ciphertext** | SOPS files (YAML/JSON/dotenv/INI), `.sops.yaml` rules, age files, OpenPGP messages, JWE tokens encrypted to classical keys | Whoever holds the ciphertext can decrypt it once the key exchange falls. No interception needed. | **P0** in git history or a public repo, P1 working tree only |
| **B: credentials** | Private keys committed (PEM, OpenSSH, PGP, JWK, WireGuard); long-lived credentials from AWS, Azure, GCP, GitHub Actions and any SaaS inventory; plaintext secrets from TruffleHog/Gitleaks | Values that crossed classical TLS before your post-quantum cutover may be in recorded traffic | P0 to P2 |
| **C: signing keys** | SSH keys, X.509 certs and PEM public keys (`cosign.pub`), JWK/JWKS, OpenPGP keys, GitHub deploy keys, TLS and SSH server keys | Forgery risk: tokens, code signatures, host identity | P2 |
| **T: transport** | Live TLS and SSH endpoints, WireGuard configs without a PresharedKey | Is new traffic protected yet? Gives you the cutover date for rotation | P1 if classical |

Paths that look like test, example, documentation or vendored third-party data are lowered one priority level and labeled. Interim algorithms (RSA-3072+, P-384, P-521) are hidden unless you pass `--include-interim`.

The SOPS check matters most for many teams. SOPS encrypts each file's data key to **every** recipient. One classical `age1…` recipient is enough to decrypt the file, even if AWS KMS is also listed. SOPS leaves key names in plaintext, so hndlscan can list exactly which secrets to rotate without decrypting anything.

## Use it across an organization

```sh
# 1. Every repository in a GitHub org: full history, deploy keys, Actions secret ages.
export GITHUB_TOKEN=...            # read access to repos; admin for deploy keys/secrets metadata
hndlscan github --org acme --format json -o github.json

# 2. Live endpoints your secrets are sent to (TLS/SSH handshakes only).
hndlscan probe --from-scan ./services --format json -o endpoints.json
hndlscan probe api.stripe.com ssh://git.internal:22 --format json -o more.json

# 3. Credentials in clouds and SaaS. Secret values are fingerprinted and discarded.
aws iam generate-credential-report >/dev/null; aws iam get-credential-report --query Content --output text | base64 -d > aws.csv
az ad app list --all > azure-apps.json
gcloud iam service-accounts keys list --iam-account SA_EMAIL --format=json > gcp-keys.json
trufflehog git file://. --json > trufflehog.jsonl
hndlscan import aws.csv azure-apps.json gcp-keys.json trufflehog.jsonl saas-inventory.csv \
  --cutoff 2026-12-04 --format json -o credentials.json

# 4. One report for the whole organization.
hndlscan merge github.json endpoints.json more.json credentials.json --format md -o hndlscan-report.md
```

Any SaaS (Salesforce connected apps, Okta tokens, Snowflake users, Stripe keys, Slack bots, internal systems) can be included through the [credential inventory format](docs/inventory.md): one CSV or JSON row per credential with `name`, `system` and dates. `--cutoff` is the date from which the endpoints a credential is sent to verifiably use post-quantum key exchange. Credentials last rotated before it are presumed exposed. Use `hndlscan probe` to find that date.

## GitHub Action

```yaml
name: hndlscan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # for code scanning upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0     # full history; shallow clones miss older exposures (hndlscan warns)
      - uses: hndlscan/hndlscan@v0.2.1
        with:
          fail-on: P1        # P0, P1, P2, P3 or none
```

Findings appear in the job summary and in the repository's **Security → Code scanning** tab (SARIF).

## Output and exit codes

`--format table|json|sarif|md`, `--output FILE`. `hndlscan merge` combines JSON reports and re-renders them in any format.

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `P1`) |
| 1 | Findings at or above `--fail-on` |
| 2 | Error |

`hndlscan explain <rule>` explains a finding and how to fix it. `hndlscan rules` lists rules; `hndlscan policy` prints the algorithm table and its sources.

## Limitations: read before relying on a clean result

- **Exposure is not compromise.** hndlscan reports what would be readable or forgeable *if* an algorithm is broken. It does not, and cannot, tell you whether anyone recorded your traffic or copied your ciphertext.
- **The policy is an interpretation of public guidance.** The details of the disclosed discoveries are not public. Policy `2026-12-02-nsa-pqc` follows the NSA advisory's inventory list: 256-bit curves are *vulnerable*, RSA below 3072 is *legacy*, RSA-3072+/P-384/P-521 are *interim*. If public understanding changes, the policy will be updated and versioned; every report records the version used.
- **Transport exposure is estimated, not observed.** For class B, hndlscan uses credential age, the cutover date you provide, and live probes. A probe shows today's configuration from one vantage point, not history.
- **Coverage is what's listed above.** It does not find plaintext secrets on its own (use TruffleHog or Betterleaks and import their output). It does not read secret stores' values, inspect binaries or archives, or see systems you haven't scanned or imported. For SOPS files with PGP recipients, the algorithm is read from the stored PGP-wrapped data key; if that isn't possible the finding says "not verified".
- **History needs the history.** Scans of shallow clones warn that results are incomplete. Blobs over `--max-file-size` (2 MiB by default) are skipped and counted.

## Privacy and safety

- `scan`, `import` and `merge` are offline. `probe` performs TLS/SSH handshakes only. `github` calls the GitHub API and clones into a temporary directory that is deleted afterwards. `scan --check-visibility` makes one GitHub API call.
- No telemetry.
- Secret values are never stored or printed. Importers keep only a truncated SHA-256 fingerprint. Private keys are parsed in memory only to identify their algorithm.
- The GitHub token is passed to git through environment configuration, never on the command line or in URLs, and is redacted from errors.

## Contributing

New detectors, importers for more SaaS platforms, and policy reviews are very welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). Created and maintained by [@shivankur-code](https://github.com/shivankur-code).
