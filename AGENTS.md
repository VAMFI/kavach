# AGENTS.md — Agent Execution Contract for Kavach (`v0.5.1`)

This file defines the canonical, harness-agnostic workflow for AI coding and operations agents (`Antigravity`, `Claude Code`, `Codex CLI`, `Cursor`, `Gemini CLI`) using `kavach`.

## 1. Non-Negotiable Safety Boundaries

1. **Strictly defensive & read-only:** Never add, invoke, or suggest offensive/exploitation tools. Audit only explicitly authorized systems and repositories.
2. **Redaction is mandatory:** All outputs pass through `kavach.redact.redact_text`. Never print raw private keys, API tokens, JWTs, `.env` values, or `/etc/shadow` hashes into context or reports.
3. **Private output directories:** Store posture snapshots and staged patches inside `0700` directories (enforced by `kavach protect`, `kavach scan`, and `kavach remediate-plan --emit-patches`).
4. **Injection-safe verification:** `kavach verify` / `kavach_verify` dispatches hardcoded internal Python probes ONLY—never execute shell strings parsed from JSON files.
5. **Lockout-safe human confirmation gate:** Never edit SSH (`/etc/ssh/sshd_config*`), firewalls (`nftables`, `ufw`, `iptables`, `pve-firewall`), PAM, `sudoers`, reverse proxies, or Proxmox `pveproxy` without:
   - Showing the exact proposed diff (or infra-matched staged patch under `patches/`) and obtaining **explicit human confirmation**.
   - Backing up the target config file first and validating syntax (`sshd -t`, `nft -c -f`, `visudo -c`, `pve-firewall compile`, `nginx -t`, `caddy validate`).
   - Respecting OpenSSH first-match-wins precedence (`00-kavach-sshd.conf`, never `99-*`).
   - Arming an auto-rollback timer (`systemd-run --on-active=120s ...`), keeping the active SSH/management session open, and verifying a **second** fresh login before disarming.

## 2. Progressive Disclosure Workflow (Save ~90% Context Tokens)

1. **Verify tool integrity:** Run `./bin/kavach mcp --print-manifest` to confirm SHA-256 tool schema hashes before trusting long-lived registrations.
2. **Level 1 — Summary:** Run `./bin/kavach protect ...` (or MCP `kavach_correlate` / `kavach_audit_web` / `kavach_audit_agent` / `kavach_audit_host` with default `detail="summary"`) to get score, `posture_id`, `detected_infra`, counts, and top blockers (~500 tokens).
3. **Level 2 — Filtered List:** Call `kavach_list_findings` (`posture_id` or `posture_path`, `min_severity`, `category`, `exposure_tier`, `limit`, `offset`) to target high-leverage items.
4. **Level 3 — Research & Fix Contract:** Run `./bin/kavach explain --posture <posture.json> --fingerprint <fp>` (or MCP `kavach_explain` with `posture_id`) to inspect `detected_infra`, `observed`, `expected`, `standards_refs`, and `research_query`, then load the mapped `/skill-foundry` skill:
   - `host-hardening` / `exposure` -> `linux-server-security-audit`
   - `vuln-sbom` / `iac` -> `backend-vuln-sbom-scan`
   - `sast` / `secret` -> `backend-sast-secrets-audit`
   - `tls-http` -> `tls-http-surface-audit`
   - `runtime-defense` -> `linux-runtime-defense-audit`
   - `agent-mcp` -> `agent-mcp-security-audit`
   - `cloud-k8s` -> `cloud-k8s-ocsf-posture`
   - Policy gates / SARIF waivers / drift -> `policy-as-code-sarif-gates`
5. **Surgical Verify & Policy Gate:** After human-approved remediation, run `./bin/kavach verify --posture <posture.json> --all` (or `--fingerprint <fp>` / MCP `kavach_verify_batch`), then confirm `policy-check` and `diff --fail-on high`.

## 3. MCP Server Security Model

- Default (`./bin/kavach mcp`): exposes **12 offline/workspace/passive-web-read-only tools** (`kavach_doctor`, `kavach_correlate`, `kavach_list_findings`, `kavach_explain`, `kavach_verify`, `kavach_verify_batch`, `kavach_diff_baseline`, `kavach_skill_map`, `kavach_remediate_plan`, `kavach_audit_agent`, `kavach_audit_web`, `kavach_policy_check`). Analysis tools return a bounded in-memory `posture_id` (`"latest"`) so downstream calls need zero temp files.
- Opt-in live host & LXC guest inspection (`./bin/kavach mcp --allow-live-host-audit`): adds `kavach_audit_host` (with optional `include_guests: true`) and enables host/LXC probes inside `kavach_verify` / `kavach_verify_batch` (`13` tools total).

## 4. Development & Verification Gate

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 evals/benchmark.py
PYTHONPATH=src python3 evals/agent_loop_eval.py
```
Never store literal secret patterns, RFC 1918 private LAN IPs, or local machine paths inside tracked files or test fixtures.
