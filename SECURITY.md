# Security Policy & Authorized Defensive Use

`kavach` is strictly a **defensive security posture, audit-normalization, and drift-verification toolkit** for authorized infrastructure and source repositories.

## Scope & Guardrails

- **Read-only by default:** `kavach` normalizes outputs from defensive scanners (`Trivy`, `Opengrep`, `Gitleaks`, `Checkov`, `Lynis`, `testssl.sh`) and inspects local socket bindings (`ss -tulnp`) without modifying configs, restarting services, or running offensive payloads.
- **No offensive capabilities:** This repository does not include, invoke, or support exploitation frameworks, brute-forcers, fuzzers, or unauthorized network scanning.
- **Secret redaction:** `kavach.redact` deterministically scrubs credentials, tokens, private key headers, JWTs, and password hashes before emitting reports or MCP responses. Never commit real credentials or unredacted scan dumps.
- **Human-in-the-loop remediation:** Automated agents consuming `kavach` Action Packets must present exact diffs and obtain human confirmation before modifying SSH, firewall, PAM, reverse-proxy, or runtime-defense policies.

## Reporting a Vulnerability

If you discover a security issue in `kavach` (for example, a redaction bypass, path traversal in an adapter, or unsafe subprocess handling), please report it responsibly to **jay@vamfi.org** with steps to reproduce. Do not open public issues for unpatched vulnerabilities.
