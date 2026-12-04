# Cross-Harness Setup (CLI + MCP + CI + Skill Foundry)

`kavach` works across any coding or operations harness via **CLI**, **read-only MCP stdio**, **GitHub SARIF CI**, and **Skill Foundry `SKILL.md` playbooks**.

## 1. Read-Only MCP Server (`kavach mcp`)

By default, `kavach mcp` runs in **offline-artifact mode** and exposes 5 read-only tools:
- `kavach_doctor`
- `kavach_correlate`
- `kavach_diff_baseline`
- `kavach_skill_map`
- `kavach_remediate_plan`

Configure in your harness MCP settings (replace `<KAVACH_REPO>` with your clone path):

```json
{
  "mcpServers": {
    "kavach": {
      "command": "<KAVACH_REPO>/bin/kavach",
      "args": ["mcp"]
    }
  }
}
```

To opt in to live read-only host posture inspection (`kavach_audit_host`, 6 tools total):

```json
{
  "mcpServers": {
    "kavach": {
      "command": "<KAVACH_REPO>/bin/kavach",
      "args": ["mcp", "--allow-live-host-audit"]
    }
  }
}
```

## 2. GitHub Code Scanning (SARIF 2.1.0) & Drift Gate

Use `kavach correlate --sarif-out posture.sarif` to upload normalized, redacted findings to GitHub Security -> Code Scanning (`github/codeql-action/upload-sarif@v3`), and pair it with `kavach diff --baseline baseline.json --current current.json --fail-on high` in CI or scheduled checks to block only on new/escalated regressions.

## 3. Recommended Defensive OSS Stack (License-Clean)

- **Zero-Dep Built-in:** `kavach audit-host`, `kavach audit-web`, `kavach remediate-plan`
- **Host Hardening:** `lynis`, `openscap-scanner` (`oscap`)
- **Vuln / SBOM / IaC:** `trivy` (Apache-2.0), `syft` + `grype` (Apache-2.0), `checkov` (Apache-2.0), `vuls` (GPLv3)
- **SAST & Secrets:** `opengrep` (LGPL-2.1 engine + open rules; avoids commercial restrictions of Semgrep Rules License v1.0), `gitleaks` (MIT, always invoke with `--redact`)
- **TLS & Passive Surface:** `testssl.sh` (GPLv2)
- **Runtime Defense:** `crowdsec` (MIT), `falco` (Apache-2.0), `wazuh-agent` (GPLv2), `aide` (GPLv2), `auditd`
- **Optional Central Vulnerability UI:** DefectDojo (BSD-3) with native SARIF import and MCP support.

## 4. Agent Remediation Loop

1. Run `kavach audit-host` / `kavach audit-web` / `kavach correlate` to generate a redacted Action Packet and `posture.sarif`.
2. Run `kavach remediate-plan --posture posture.json` and `kavach skill-map --posture posture.json` to load the matching `/skill-foundry` `SKILL.md`.
3. Present exact configuration/code diffs and obtain explicit human confirmation before touching SSH, firewalls, reverse proxies, PAM, or runtime bouncers.
4. Apply changes with backup + syntax validation + rollback timer (`systemd-run --on-active=120s`), verify a second session, and re-run `kavach diff --baseline <old> --current <new>`.
