# AGENTS.md — Agent Execution Contract for Kavach

This file defines the canonical, harness-agnostic workflow for AI coding and operations agents (`Antigravity`, `Claude Code`, `Codex CLI`, `Cursor`, `Gemini CLI`) using `kavach`.

## 1. Non-Negotiable Safety Boundaries

1. **Strictly defensive & read-only:** Never add, invoke, or suggest offensive/exploitation tools (fuzzers, brute-forcers, exploit payloads). Audit only explicitly authorized systems and repositories.
2. **Redaction is mandatory:** All outputs through `kavach` pass through `kavach.redact.redact_text`. Never print raw private keys, API tokens, JWTs, `.env` values, or `/etc/shadow` hashes into context or reports.
3. **Private output directories:** Store posture snapshots and staged patches inside `0700` directories (enforced automatically by `kavach protect`, `kavach scan`, and `kavach remediate-plan --emit-patches`).
4. **Lockout-safe human confirmation gate:** Never edit SSH (`/etc/ssh/sshd_config*`), firewalls (`nftables`, `ufw`, `iptables`, `pve-firewall`), PAM, `sudoers`, reverse proxies, or Proxmox `pveproxy` without:
   - Showing the exact proposed diff (or staged patch under `patches/`) and obtaining **explicit human confirmation**.
   - Backing up the target config file first.
   - Running pre-flight syntax checks (`sshd -t`, `nft -c -f`, `visudo -c`, `pve-firewall compile`, `nginx -t`).
   - Note on OpenSSH precedence: `sshd_config(5)` evaluates `Include` drop-ins **first-match-wins**, which is why `kavach` emits `00-kavach-sshd.conf` rather than `99-*`.
   - Arming an auto-rollback timer (`systemd-run --on-active=120s ...`), keeping the active SSH/management session open, and verifying a **second** fresh login before disarming.

## 2. Canonical Agent Workflow

1. **Discover capabilities & verify MCP tool integrity:**
   - Run `./bin/kavach doctor --json` (or MCP `kavach_doctor`).
   - Run `./bin/kavach mcp --print-manifest` to pin expected SHA-256 hashes of MCP tool schemas before trusting long-lived tool registrations.
2. **Run unified read-only posture collection:**
   - Repo + policy + staged patches: `./bin/kavach protect --repo . --policy ./examples/policy.strict.json --emit-patches --out-dir /tmp/kavach-out`
   - Full server + authorized web edge: `./bin/kavach protect --host --repo <dir> --url https://<authorized-host> --policy <policy.json> --emit-patches --out-dir <0700-dir>`
   - Or run focused subcommands: `audit-host`, `audit-web`, `audit-agent`, `correlate`.
3. **Route to `/skill-foundry` skills:** Run `./bin/kavach skill-map --posture <out>/posture.json --json` (or MCP `kavach_skill_map`) and load the mapped `SKILL.md`:
   - `host-hardening` / `exposure` -> `linux-server-security-audit`
   - `vuln-sbom` / `iac` -> `backend-vuln-sbom-scan`
   - `sast` / `secret` -> `backend-sast-secrets-audit`
   - `tls-http` -> `tls-http-surface-audit`
   - `runtime-defense` -> `linux-runtime-defense-audit`
   - `agent-mcp` -> `agent-mcp-security-audit`
   - Policy gates / SARIF waivers / drift -> `policy-as-code-sarif-gates`
4. **Enforce Policy-as-Code & Verify Drift:**
   - `./bin/kavach policy-check --posture <out>/posture.json --policy ./examples/policy.strict.json`
   - `./bin/kavach diff --baseline <old.json> --current <new.json> --fail-on high`

## 3. MCP Server Security Model

- Default (`./bin/kavach mcp`): exposes **7 offline/workspace tools only** (`kavach_doctor`, `kavach_correlate`, `kavach_diff_baseline`, `kavach_skill_map`, `kavach_remediate_plan`, `kavach_audit_agent`, `kavach_policy_check`).
- Opt-in live host inspection (`./bin/kavach mcp --allow-live-host-audit`): adds `kavach_audit_host` (`8` tools total).

## 4. Development & Verification Gate

Before committing changes to this repository:
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
Never store literal secret patterns, RFC 1918 private LAN IPs, or local machine paths inside tracked files or test fixtures.
