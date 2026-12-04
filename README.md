# Kavach

[![CI](https://github.com/VAMFI/kavach/actions/workflows/ci.yml/badge.svg)](https://github.com/VAMFI/kavach/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

**Agent-first, harness-agnostic defensive server security auditor, OASIS SARIF 2.1.0 correlator, baseline drift engine, and read-only MCP server — built with zero external runtime dependencies.**

> **For humans:** One zero-dependency CLI to audit Linux/Proxmox hosts, passively check TLS & HTTP headers, correlate scanner outputs (`Trivy`, `Opengrep`, `Gitleaks`, `Checkov`, `Lynis`, `testssl.sh`), and generate lockout-safe remediation runbooks.
> **For AI agents:** Machine-readable Action Packets, deterministic fingerprints, secret redaction, `/skill-foundry` skill routing, [`AGENTS.md`](./AGENTS.md), [`llms.txt`](./llms.txt), and a read-only stdio MCP server (`kavach mcp`).

---

## Why Kavach Exists

1. **Fragmented tools:** `Trivy`, `Opengrep`, `Gitleaks`, and `Checkov` output SARIF 2.1.0; `Lynis` (`.dat`) and `testssl.sh` (custom JSON) do not; and bare servers often have zero scanners pre-installed.
2. **Missing exposure context:** Raw scanners treat a `127.0.0.1` loopback container the same as a `0.0.0.0` internet-facing service behind `nftables` / `pve-firewall`.
3. **Agent safety & context limits:** Dumping raw reports wastes tokens, leaks credentials into LLM context, and risks SSH/firewall self-lockouts during automated fixes.

---

## 30-Second Quick Start

**Prerequisites:** Python `>= 3.11` (standard library only — zero `pip` dependencies required).

```bash
git clone https://github.com/VAMFI/kavach.git
cd kavach

# 1. Run a zero-dependency read-only host audit (Linux + conditional Proxmox VE)
./bin/kavach audit-host --json-out /tmp/host.json --sarif-out /tmp/host.sarif --plan-out /tmp/host-plan.md

# 2. Run a strictly passive TLS & HTTP security header audit on an authorized URL
./bin/kavach audit-web --url https://example.com --json-out /tmp/web.json --sarif-out /tmp/web.sarif

# 3. Correlate scanner outputs with socket/firewall exposure -> Action Packet + SARIF 2.1.0
./bin/kavach correlate \
  --sarif tests/fixtures/sample_trivy.sarif \
  --sarif tests/fixtures/sample_opengrep.sarif \
  --sarif tests/fixtures/sample_gitleaks.sarif \
  --lynis tests/fixtures/sample_lynis.dat \
  --testssl tests/fixtures/sample_testssl.json \
  --exposure tests/fixtures/sample_exposure.json \
  --json-out /tmp/posture.json \
  --sarif-out /tmp/posture.sarif \
  --md-out /tmp/agent-brief.md \
  --plan-out /tmp/remediate.md
```

### Example Output (Sanitized)

```markdown
# Kavach Defensive Action Packet — `api.example.com`

- **Posture Score:** `76/100` (Grade `C`)
- **Tools Ingested:** `kavach-web`
- **Effective Counts:** critical `0` | high `2` | medium `1` | low `0` | info `0`

1. **[HIGH]** `kavach-web/HTTP-MISSING-CSP` (raw `medium`, exposure `public-internet`)
   - **Skill / Gate:** `tls-http-surface-audit` (`human-approval-lockout-safe`)
   - **Action:** Stage a conservative `Content-Security-Policy-Report-Only` policy before enforcing.
```

---

## How Kavach Works

```text
  Built-in Zero-Dep Auditors                External OSS Scanners
  ──────────────────────────                ──────────────────────
  • kavach audit-host (sshd -T, nft -j,     • Trivy / Checkov (SARIF)
    sysctl, perms, Proxmox pveproxy/pct)    • Opengrep / Gitleaks (SARIF)
  • kavach audit-web (passive TLS + HTTP)   • Lynis (.dat) / testssl.sh (.json)
                    │                                   │
                    └───────────────┬───────────────────┘
                                    ▼
                        kavach correlate (redact + exposure-aware risk + skill route)
                                    │
          ┌─────────────────────────┼─────────────────────────┐
          ▼                         ▼                         ▼
   posture.sarif (2.1.0)     remediate-plan             kavach diff --fail-on high
   & agent-brief.md          (backup + syntax +         (CI / cron regression gate)
                              120s rollback guard)
```

---

## CLI Reference

| Command | Purpose | Mutates Host? |
| :--- | :--- | :--- |
| `kavach doctor` | Detect installed defensive OSS scanners (`trivy`, `opengrep`, `gitleaks`, `lynis`, `testssl.sh`, `ss`, `nft`) | No (read-only) |
| `kavach audit-host` | Zero-dep Linux & conditional Proxmox VE security audit + `nft -j` / `ss` exposure | No (read-only) |
| `kavach audit-web --url <URL>` | Strictly passive TLS version/expiry + OWASP security header/CORS/cookie check | No (passive) |
| `kavach capture-exposure` | Capture `ss -tulnp` TCP LISTEN sockets + `nftables`/`pve-firewall` summary | No (read-only) |
| `kavach correlate` | Deduplicate, redact, exposure-weight, and export SARIF 2.1.0 + Action Packet | No (offline) |
| `kavach remediate-plan` | Generate phased runbook with backup, syntax check, and rollback timers | No (read-only) |
| `kavach diff` | Compare baseline vs current `posture.json`; `--fail-on` exits `2` on regressions | No (offline) |
| `kavach scan --target <DIR>` | Run installed local read-only scanners (`--dry-run` supported) and correlate | No (read-only) |
| `kavach skill-map` | Group findings by paired `/skill-foundry` `SKILL.md` and safety gate | No (offline) |
| `kavach mcp` | Start JSON-RPC 2.0 stdio MCP server (offline tools default; `--allow-live-host-audit` opt-in) | No (read-only) |

---

## Documentation for Humans & AI Agents

- **For AI Agents & Harnesses:** Read [`AGENTS.md`](./AGENTS.md) and [`llms.txt`](./llms.txt) for exact CLI/MCP contracts, redaction guarantees, and mandatory lockout-safe human gates.
- **Cross-Harness MCP & CI Integration:** See [`docs/harnesses.md`](./docs/harnesses.md) for Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI, GitHub Code Scanning, and DefectDojo setup.
- **Security Policy:** See [`SECURITY.md`](./SECURITY.md) — strictly defensive, authorized targets only, zero offensive modules.

---

## Verification & Contributing

Run the full unit and integration test suite:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Contributions are welcome — see [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## License

MIT License — Copyright (c) 2026 **VAMFI Inc.** ([`vamfi.org`](https://vamfi.org)). See [`LICENSE`](./LICENSE).
