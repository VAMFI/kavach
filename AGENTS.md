# AGENTS.md — Agent Execution Contract for Kavach

This file defines the canonical, harness-agnostic workflow for AI coding and operations agents (`Antigravity`, `Claude Code`, `Codex CLI`, `Cursor`, `Gemini CLI`) using `kavach`.

## 1. Non-Negotiable Safety Boundaries

1. **Strictly defensive & read-only:** Never add, invoke, or suggest offensive/exploitation tools (fuzzers, brute-forcers, exploit payloads). Audit only explicitly authorized systems and repositories.
2. **Redaction is mandatory:** All outputs through `kavach` pass through `kavach.redact.redact_text`. Never print raw private keys, API tokens, JWTs, `.env` values, or `/etc/shadow` hashes into context or reports.
3. **Lockout-safe human confirmation gate:** Never edit SSH (`/etc/ssh/sshd_config*`), firewalls (`nftables`, `ufw`, `iptables`, `pve-firewall`), PAM, `sudoers`, reverse proxies, or Proxmox `pveproxy` without:
   - Showing the exact proposed diff and obtaining **explicit human confirmation**.
   - Backing up the target config file first.
   - Running pre-flight syntax checks (`sshd -t`, `nft -c -f`, `visudo -c`, `pve-firewall compile`, `nginx -t`).
   - Arming an auto-rollback timer (`systemd-run --on-active=120s ...`), keeping the active SSH/management session open, and verifying a **second** fresh login before disarming.

## 2. Canonical Agent Workflow

1. **Discover capabilities:** Run `./bin/kavach doctor --json` (or MCP `kavach_doctor`).
2. **Collect read-only posture:**
   - Host: `./bin/kavach audit-host --json-out /tmp/posture.json --sarif-out /tmp/posture.sarif --md-out /tmp/brief.md`
   - Authorized Web/TLS edge: `./bin/kavach audit-web --url https://<authorized-host> --json-out /tmp/web.json --sarif-out /tmp/web.sarif`
   - Repo/External scanners: `./bin/kavach correlate --sarif ... --lynis ... --testssl ... --exposure-ss ...`
3. **Route to `/skill-foundry` skills:** Run `./bin/kavach skill-map --posture /tmp/posture.json --json` (or MCP `kavach_skill_map`) and load the mapped `SKILL.md` SOP:
   - `host-hardening` / `exposure` -> `linux-server-security-audit`
   - `vuln-sbom` / `iac` -> `backend-vuln-sbom-scan`
   - `sast` / `secret` -> `backend-sast-secrets-audit`
   - `tls-http` -> `tls-http-surface-audit`
   - `runtime-defense` -> `linux-runtime-defense-audit`
4. **Generate phased plan:** Run `./bin/kavach remediate-plan --posture /tmp/posture.json --md-out /tmp/plan.md` (or MCP `kavach_remediate_plan`).
5. **Verify post-fix drift:** Re-run the relevant audit and execute `./bin/kavach diff --baseline /tmp/baseline.json --current /tmp/current.json --fail-on high`.

## 3. MCP Server Security Model

- Default (`./bin/kavach mcp`): exposes **5 offline-artifact tools only** (`kavach_doctor`, `kavach_correlate`, `kavach_diff_baseline`, `kavach_skill_map`, `kavach_remediate_plan`).
- Opt-in live host inspection (`./bin/kavach mcp --allow-live-host-audit`): adds `kavach_audit_host`.

## 4. Development & Verification Gate

Before committing changes to this repository:
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
Never store literal secret patterns, RFC 1918 private LAN IPs, or local machine paths inside tracked files or test fixtures.
