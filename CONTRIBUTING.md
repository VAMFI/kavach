# Contributing to Kavach

Thank you for helping make backend infrastructure and agentic workflows safer by default!

## Principles

1. **Zero runtime dependencies:** Core `kavach` uses Python 3.11+ standard library only so it runs cleanly in air-gapped hosts, CI runners, containers, and any agent harness.
2. **Defensive-only:** Contributions must focus on passive auditing, vulnerability/config normalization, exposure correlation, drift tracking, or lockout-safe verification. Offensive tooling will not be merged.
3. **Redact by default:** All adapters and formatters must pass text fields through `kavach.redact.redact_text`.
4. **No synthetic real-looking secrets or private LAN IPs in fixtures:** Construct test secret patterns dynamically inside test code rather than storing literal token shapes in fixture files.

## Adding a New Scanner Adapter

1. Add a parser module under `src/kavach/adapters/` that returns `list[Finding]`.
2. Map findings into canonical severities (`critical`, `high`, `medium`, `low`, `info`) and categories (`host-hardening`, `vuln-sbom`, `iac`, `sast`, `secret`, `tls-http`, `runtime-defense`, `exposure`).
3. Register the skill routing and safety gate in `src/kavach/correlate.py` if needed.
4. Add fixture files under `tests/fixtures/` and unit tests under `tests/`.
5. Run the full suite before opening a PR:
   ```bash
   PYTHONPATH=src python3 -m unittest discover -s tests -v
   ```
