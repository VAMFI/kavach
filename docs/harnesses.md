# Cross-Harness Setup (CLI + MCP + Docker + CI + Skill Foundry)

`kavach` works across any coding or operations harness via **CLI**, **progressive-disclosure MCP stdio**, **Docker defensive suite**, **GitHub SARIF CI**, and **Skill Foundry `SKILL.md` playbooks**.

## 1. Progressive-Disclosure MCP Server (`kavach mcp`) & Tool Pinning

By default, `kavach mcp` exposes **12 offline/workspace/passive-web-read-only tools**:
- `kavach_doctor`
- `kavach_correlate` *(defaults to `detail="summary"`, returns cached `posture_id`)*
- `kavach_list_findings` *(Level-2 filtered pagination by `posture_path` or `posture_id`)*
- `kavach_explain` *(Level-3 single-finding infra + research contract)*
- `kavach_verify` *(surgical `<1s` internal probe re-check)*
- `kavach_verify_batch` *(parallel surgical verification across matching findings)*
- `kavach_diff_baseline`
- `kavach_skill_map`
- `kavach_remediate_plan`
- `kavach_audit_agent` *(defaults to `detail="summary"`, returns `posture_id`)*
- `kavach_audit_web` *(strictly passive TLS + HTTP header/CORS/cookie check, returns `posture_id`)*
- `kavach_policy_check`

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

To opt in to live read-only host & LXC guest posture inspection (`kavach_audit_host` + host/LXC probes inside `kavach_verify` / `kavach_verify_batch`, `13` tools total):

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

Verify and pin tool schema hashes against unexpected modifications:

```bash
./bin/kavach mcp --print-manifest
```

### Migrating From `v0.3.0` Verbose MCP Output
In `v0.4.0`, `kavach_correlate` and `kavach_audit_agent` default to `detail="summary"` and `include_markdown=false`. Pass `{"detail": "full", "include_markdown": true}` if an existing workflow expects the full findings list and Markdown in the initial response.

## 2. All-in-One Defensive Container (`Dockerfile`)

For CI runners, Macs, or hosts without `trivy`, `gitleaks`, or `testssl.sh` pre-installed, build and run the non-root defensive container (host OS audits via `kavach audit-host` remain host-native):

```bash
docker build -t kavach-suite .
docker run --rm -v "$PWD:/workspace:ro" kavach-suite protect --repo /workspace --out-dir /tmp/kavach-out
```

## 3. Recommended Defensive OSS Stack (License-Clean)

- **Zero-Dep Built-in:** `kavach protect`, `kavach audit-host`, `kavach audit-web`, `kavach audit-agent`, `kavach explain`, `kavach verify`
- **Multi-Cloud & K8s:** `prowler` (`--output-formats json-ocsf`), `kubescape` (`--format sarif`), **OpenVEX / CycloneDX VEX** (`--vex`)
- **Host Hardening:** `lynis`, `openscap-scanner` (`oscap`)
- **Vuln / SBOM / IaC:** `trivy` (Apache-2.0), `syft` + `grype` (Apache-2.0), `checkov` (Apache-2.0), `vuls` (GPLv3)
- **SAST & Secrets:** `opengrep` (LGPL-2.1 engine + open rules; avoids Semgrep Rules License v1.0 restrictions), `gitleaks` (MIT, always `--redact`)
- **TLS & Passive Surface:** `testssl.sh` (GPLv2)
- **Runtime Defense:** `crowdsec` (MIT), `falco` (Apache-2.0), `wazuh-agent` (GPLv2), `aide` (GPLv2), `auditd`
- **Optional Central Vulnerability UI:** DefectDojo (BSD-3) with native SARIF import and MCP support.
