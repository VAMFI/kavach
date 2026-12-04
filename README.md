# Kavach

[![CI](https://github.com/VAMFI/kavach/actions/workflows/ci.yml/badge.svg)](https://github.com/VAMFI/kavach/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

**Agent-first, harness-agnostic defensive security graph, SARIF 2.1.0 & OCSF correlator, Policy-as-Code gate, and progressive-disclosure MCP server — built with zero external runtime dependencies.**

---

## What is Kavach? (In Plain English)

**Kavach** (Sanskrit for *armor / shield*) is a free, open-source safety layer built for **AI coding/ops agents and human engineers** to secure any backend server—VPS, bare metal, Proxmox, Docker/Kubernetes, AWS, GCP, Azure, or Cloudflare.

Traditional scanners flood agent context windows with thousands of raw lines across incompatible formats, leak secrets into chat history, and blindly suggest wrong fixes (like Nginx snippets for a Cloudflare site). **Kavach fixes that:**

1. **Scans everything read-only:** Built-in zero-dependency checks audit Linux/Proxmox hosts, passive TLS/HTTP edges, and MCP/agent skill configs—while ingesting **SARIF 2.1.0** (`Trivy`, `Opengrep`, `Gitleaks`, `Checkov`, `Kubescape`), **OCSF** (`Prowler` AWS/GCP/Azure/K8s), `Lynis`, `testssl.sh`, and **OpenVEX / CycloneDX VEX** `not_affected` filters.
2. **Tells agents *what* infra they are on & *what* "fixed" looks like:** Fingerprints `detected_infra` (`cloudflare`, `nginx`, `caddy`, `proxmox-ve`, `aws:s3`, etc.) and pairs every finding with `observed`, `expected` invariants, `standards_refs`, and a tailored `research_query`.
3. **Cuts token usage by ~90%:** 3-level progressive disclosure (`summary` ~503 tokens vs `5,509` legacy tokens -> filtered `list` -> single-item `explain`) plus a **`<10 ms` surgical `kavach verify`** re-check loop.
4. **Enforces policies & stages lockout-safe patches:** Enforces budgets + expiring waivers (`policy-check`), baseline drift (`diff --fail-on`), and emits stack-matched drop-in patches (`_headers` for Cloudflare, `kavach-nginx-headers.conf` only for Nginx, `00-kavach-sshd.conf`, safe `99-kavach-sysctl.conf`) into `0700` staging folders.

---

## 30-Second Quick Start

**Option A — Native Zero-Dependency Python (`>= 3.11`):**

```bash
git clone https://github.com/VAMFI/kavach.git
cd kavach

# Run repo + agent audit + external SARIF/OCSF/VEX + policy + staged patches
./bin/kavach protect \
  --repo . \
  --sarif tests/fixtures/sample_trivy.sarif \
  --ocsf tests/fixtures/sample_prowler.ocsf.json \
  --vex tests/fixtures/sample_openvex.json \
  --policy ./examples/policy.strict.json \
  --emit-patches \
  --out-dir /tmp/kavach-out

# Inspect one finding deeply, then verify after fixing
./bin/kavach explain --posture /tmp/kavach-out/posture.json --fingerprint <fp>
./bin/kavach verify  --posture /tmp/kavach-out/posture.json --fingerprint <fp>
```

**Option B — All-in-One Non-Root Defensive Container (Repo, Remote Web, OCSF/SARIF):**

```bash
docker build -t kavach-suite .
docker run --rm -v "$PWD:/workspace:ro" kavach-suite scan --target /workspace --dry-run
```
*(Note: Host OS audits via `kavach audit-host` / `lynis` run natively on Linux hosts rather than inside a non-root container.)*

---

## Measured Agent Efficiency (`evals/benchmark.py`)

Measured locally on this repository's multi-scanner + OCSF + OpenVEX benchmark (`PYTHONPATH=src python3 evals/benchmark.py`):

| Metric | Legacy Verbose Dump | Kavach `v0.4.0` | Improvement |
| :--- | :--- | :--- | :--- |
| **Initial MCP Context Size** | `5,509` est. tokens | **`503` est. tokens** (`detail="summary"`) | **`90.9%` token reduction** |
| **Surgical Single-Finding Verify** | Full re-scan | **`1.43 ms` (`86` est. tokens)** | Sub-second agent fix loop |
| **Scoped OpenVEX `not_affected`** | `11` findings | **`10` active** (`1` scoped CVE suppressed) | Zero cross-package false suppression |

---

## CLI Reference

| Command | Purpose | Mutates Host? |
| :--- | :--- | :--- |
| `kavach protect` | Parallel unified orchestrator (`--host`, `--include-guests`, `--repo`, `--url`, `--targets`, `--sarif`, `--ocsf`, `--vex`, `--policy`, `--emit-patches`) | No (read-only) |
| `kavach explain` | Level-3 deep dossier (`detected_infra`, `observed`, `expected`, `standards_refs`, `research_query`) | No (offline) |
| `kavach verify` | Surgical `<1s` internal read-only re-check (`--fingerprint <fp>` or `--all` parallel batch) | No (read-only) |
| `kavach audit-host` | Zero-dep Linux & Proxmox VE security audit (`sshd -T`, `nft -j`, `pveum`, `cluster.fw`, `--include-guests` parallel LXC audit) | No (read-only) |
| `kavach audit-web --url <URL>` | Strictly passive TLS version/expiry + content-type-aware HTTP header/CORS/cookie + edge detection | No (passive) |
| `kavach audit-agent --target <DIR>` | Audit MCP JSON configs & `SKILL.md`/`AGENTS.md` for secrets, unpinned runners, injection | No (read-only) |
| `kavach policy-check` | Enforce Policy-as-Code budgets, allowed ports, IPv6 parity, and expiring waivers | No (offline) |
| `kavach remediate-plan` | Generate phased runbook + `--emit-patches` infra-matched drop-in snippets | No (read-only) |
| `kavach correlate` | Deduplicate, VEX-filter, redact, enrich infra, and export SARIF 2.1.0 + Action Packet | No (offline) |
| `kavach diff` | Compare baseline vs current `posture.json`; `--fail-on` exits `2` on regressions | No (offline) |
| `kavach capture-exposure` | Capture `ss -tulnp` / `ss -tlnp` TCP `LISTEN` sockets + `nftables`/`pve-firewall` summary | No (read-only) |
| `kavach doctor` / `scan` / `skill-map` | Check installed OSS scanners / run local scanners / group findings by `/skill-foundry` skill | No (read-only) |
| `kavach mcp` | Progressive-disclosure stdio MCP (`12` default tools with `posture_id` cache; `13` with `--allow-live-host-audit`) | No (read-only) |

---

## Paired `/skill-foundry` Defensive Skills (`8` Total)

| Skill | Focus | Primary OSS Stack |
| :--- | :--- | :--- |
| `linux-server-security-audit` | Host hardening, `sshd -T`, `nftables`, Proxmox VE | `sshd`, `nft`, `lynis`, `oscap` |
| `backend-vuln-sbom-scan` | Dependencies, containers, SBOMs, IaC | `trivy`, `syft`, `grype`, `vuls`, `checkov` |
| `backend-sast-secrets-audit` | SAST & redacted secret hygiene | `opengrep` (LGPL-2.1), `gitleaks --redact` |
| `tls-http-surface-audit` | Passive TLS, headers, cookies, CORS, edge diff | `testssl.sh`, `openssl`, `curl -sSI`, `kavach audit-web` |
| `linux-runtime-defense-audit` | Runtime defense & FIM posture | `crowdsec`, `falco`, `wazuh-agent`, `aide`, `auditd` |
| `agent-mcp-security-audit` | MCP config safety, SHA-256 tool pinning, prompt safety | `kavach audit-agent`, `kavach mcp --print-manifest` |
| `policy-as-code-sarif-gates` | Policy budgets, expiring waivers, SARIF drift loops | `kavach policy-check`, `kavach diff`, OPA/Rego, DefectDojo |
| `cloud-k8s-ocsf-posture` | Multi-cloud & K8s OCSF + scoped OpenVEX/CycloneDX VEX | `prowler` (`json-ocsf`), `kubescape`, OpenVEX, `kavach` |

---

## Documentation for Humans & AI Agents

- **For AI Agents & Harnesses:** Read [`AGENTS.md`](./AGENTS.md) and [`llms.txt`](./llms.txt).
- **Cross-Harness MCP, Docker & CI Setup:** See [`docs/harnesses.md`](./docs/harnesses.md) (includes `v0.4.0` progressive disclosure MCP notes).
- **Release Notes:** See [`CHANGELOG.md`](./CHANGELOG.md) and [`examples/policy.strict.json`](./examples/policy.strict.json).
- **Security Policy & Contributing:** See [`SECURITY.md`](./SECURITY.md) and [`CONTRIBUTING.md`](./CONTRIBUTING.md).

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

MIT License — Copyright (c) 2026 **VAMFI Inc.** ([`vamfi.org`](https://vamfi.org)). See [`LICENSE`](./LICENSE).
