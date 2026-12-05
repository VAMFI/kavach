# Changelog

All notable changes to `kavach` are documented in this file.

## [0.5.1] — 2026-12-05

### Fixed
- **Proxmox VE 9.x `PVE-USER-NO-TFA` False Positive (`src/kavach/audit_host.py`, `src/kavach/verify.py`):** Switched Proxmox TFA collection from `pveum user tfa list <uid> --output-format json` (rejected on Proxmox VE 9.x with `Unknown option: output-format`) to `pvesh get /access/tfa --output-format json` with plain-text `pveum user tfa list <uid>` fallback, ignoring disabled and `recovery`-only entries so real `totp`/`webauthn`/`yubico`/`u2f` factors are accurately recognized across both `audit-host` and `verify`.

## [0.5.0] — 2026-12-04

### Added
- **Deep Proxmox VE & LXC Guest Fleet Auditing (`src/kavach/audit_host.py`, `--include-guests`):** Audits `cluster.fw` `policy_in`, `pveum` TFA enrollment & API token `privsep`/`expiry`, `pvenode` cert expiry, guest NIC `firewall=1` flags, `/etc/sudoers*` wildcard `NOPASSWD`, bounded secret file permissions, and parallel read-only `pct exec` LXC guest posture (`LXC-SSH-*`, `LXC-PATCH-PENDING-SECURITY`, `LXC-WILDCARD-LISTENER`, `LXC-FILE-SECRET-PERMS`).
- **100% Native Verify Coverage & Parallel Batch Verify (`src/kavach/verify.py`, `--all`):** Added internal read-only probes for all host, apt, sudoers, auditd, runtime, Proxmox, and LXC guest rules, plus `kavach verify --all` and MCP `kavach_verify_batch`.
- **In-Memory MCP `posture_id` Cache & Passive Web Tool (`src/kavach/mcp_server.py`):** Added `kavach_audit_web` and `kavach_verify_batch` (`12` default tools; `13` with `--allow-live-host-audit`), plus bounded zero-disk `posture_id` caching so agents can chain `list`/`explain`/`verify`/`remediate-plan`/`policy-check` without temp JSON files.
- **Fleet Targets & CLI Ergonomics (`src/kavach/cli.py`):** Added `protect --targets <json>`, `--include-guests`, `verify --all --min-severity`, and `--path` alias for `--target`.
- **Deterministic Agent Self-Test Eval Loop (`evals/agent_loop_eval.py`):** Verifies 0% false-positive rate on doc/env placeholders, real hazard detection, 100% native probe coverage, and full MCP `posture_id` round-trips (plus `--live-smoke`).

### Fixed
- **Placeholder False Positives (`src/kavach/redact.py`):** Prevented false secret redaction/alerts on shell env refs (`$VAR`, `${VAR}`) and doc placeholders (`<api-key>`, `Bearer <api-key>`).
- **Proxmox Firewall `policy_in: ACCEPT` Blind Spot (`src/kavach/adapters/exposure.py`, `src/kavach/runner.py`):** Stopped counting `pve-firewall status == running` as protected when `cluster.fw` sets `policy_in: ACCEPT`.
- **`ss -tlnp` Column Layout & JSON API Header Context (`src/kavach/adapters/exposure.py`, `src/kavach/audit_web.py`):** Supported single-family `ss -tlnp` output without `Netid`, tailored JSON API CSP advice (`default-src 'none'`), and avoided escalating informational JSON API headers.

## [0.4.0] — 2026-12-03

### Breaking Changes
- **MCP Progressive Disclosure Default (`kavach mcp`):** `kavach_correlate`, `kavach_audit_agent`, and `kavach_audit_host` now default to `detail="summary"` and `include_markdown=false` (cutting response size by ~90% and removing duplicate `brief_markdown` + `findings[]` blobs). Pass `detail="full"` and `include_markdown=true` to restore verbose `v0.3.0` responses.

### Added
- **Multi-Cloud & K8s OCSF Ingestion (`src/kavach/adapters/ocsf.py`):** Native parser for OCSF `DetectionFinding` (`class_uid: 2004`) across JSON arrays, JSONL, and single objects (Prowler AWS/GCP/Azure/K8s, AWS Security Hub) via `--ocsf` / `ocsf_paths`.
- **Scoped OpenVEX & CycloneDX VEX Filtering (`src/kavach/vex.py`):** Suppresses proven `not_affected` CVEs via `--vex` / `vex_paths` only when both CVE ID and product/PURL scope match, recording justifications in `metadata.vex_suppressed`.
- **Infra Fingerprinting & Research Contracts (`src/kavach/infra.py`):** Passively fingerprints web edges (`cloudflare`, `nginx`, `caddy`, `traefik`, `apache`, `aws-cloudfront`, `vercel`, `netlify`) and host stacks, enriching findings with `detected_infra`, `observed`, `expected`, `standards_refs`, `research_query`, and structured `verify_target`.
- **3-Level Progressive Disclosure & Surgical Verification (`src/kavach/verify.py`):** Added `kavach explain`, `kavach verify`, `kavach_list_findings`, `kavach_explain`, and `kavach_verify` (hardcoded read-only internal probes, zero shell execution from JSON).
- **Infra-Aware Patch Staging (`src/kavach/fixgen.py`):** Emits `_headers` for Cloudflare, `kavach-nginx-headers.conf` for Nginx, `Caddyfile.kavach-headers` for Caddy, and skips guessing when edge is `unknown`.
- **Bounded Parallelism:** Added `ThreadPoolExecutor(max_workers=4)` to `audit_host` (`pct config`) and `protect`.
- **Defensive Suite Container & Benchmark:** Added non-root `Dockerfile` (pinned SHA-256 `trivy` + `gitleaks` + `testssl.sh`), `evals/benchmark.py`, and tag-triggered `.github/workflows/release.yml`.

## [0.3.0] — 2026-12-03
- Added `kavach audit-agent`, `kavach policy-check`, `remediate-plan --emit-patches` (`00-kavach-sshd.conf`, safe `99-kavach-sysctl.conf`), `kavach protect`, `apt-get -s` & `auditctl -l` host checks, and MCP `--print-manifest`.

## [0.2.0] — 2026-12-03
- Added zero-dependency `kavach audit-host`, strictly passive `kavach audit-web`, `kavach remediate-plan`, `nft -j` + `pve-firewall` parity, and offline-default `kavach mcp`.

## [0.1.0] — 2026-12-03
- Initial release with OASIS SARIF 2.1.0 normalization, Lynis/testssl/ss adapters, secret redaction, baseline drift diffing, and MCP server.
