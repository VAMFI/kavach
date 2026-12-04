# Changelog

All notable changes to `kavach` are documented in this file.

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
