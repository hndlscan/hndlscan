# Security policy

## Reporting a vulnerability

Please report security issues in hndlscan privately through [GitHub private vulnerability reporting](https://github.com/shivankur-code/hndlscan/security/advisories/new). Do not open a public issue.

Particularly important:

- Any way a secret value, private key or token could appear in output, logs or errors.
- Malicious repository content that causes code execution, crashes or resource exhaustion during a scan.
- A false negative for a supported format: a vulnerable file that hndlscan reports as clean.

## Scope of findings

hndlscan reports cryptographic **exposure** under a published, versioned policy. It does not test, implement or verify any cryptographic attack.
