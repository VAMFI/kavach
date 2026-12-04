"""Adapter for `testssl.sh --jsonfile` TLS and passive surface outputs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kavach.models import Finding, normalize_severity
from kavach.redact import redact_text


def _iter_entries(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        if isinstance(payload.get("scanResult"), list):
            collected: list[dict[str, Any]] = []
            for group in payload["scanResult"]:
                if not isinstance(group, dict):
                    continue
                target_host = str(group.get("targetHost") or "")
                ip = str(group.get("ip") or "")
                port = str(group.get("port") or "")
                for section in (
                    "protocols",
                    "ciphers",
                    "pfs",
                    "serverDefaults",
                    "headerResponse",
                    "vulnerabilities",
                    "cipherTests",
                    "findings",
                ):
                    items = group.get(section)
                    if isinstance(items, list):
                        for item in items:
                            if isinstance(item, dict):
                                merged = dict(item)
                                merged.setdefault("targetHost", target_host)
                                merged.setdefault("ip", ip)
                                merged.setdefault("port", port)
                                collected.append(merged)
            return collected
        if isinstance(payload.get("findings"), list):
            return [item for item in payload["findings"] if isinstance(item, dict)]
    return []


def parse_testssl_data(payload: Any, include_info: bool = False) -> list[Finding]:
    """Parse testssl.sh JSON (flat list or nested scanResult[]) into Findings."""
    findings: list[Finding] = []
    for entry in _iter_entries(payload):
        raw_sev = str(entry.get("severity") or "INFO").strip()
        sev = normalize_severity(raw_sev, default="info")
        if sev == "info" and not include_info:
            continue

        rule_id = str(entry.get("id") or "TLS-CHECK").strip()
        finding_text = redact_text(str(entry.get("finding") or rule_id))
        host = str(entry.get("targetHost") or entry.get("fqdn/ip") or entry.get("ip") or "target").strip()
        if "/" in host:
            host = host.split("/", 1)[0]
        port = str(entry.get("port") or "443").strip()
        artifact = redact_text(f"{host}:{port}")

        cve = str(entry.get("cve") or "").strip()
        cwe = str(entry.get("cwe") or "").strip()
        tags = ["tls-http", "testssl"]
        if cve:
            tags.append(cve)
        if cwe:
            tags.append(cwe)

        findings.append(
            Finding(
                tool="testssl",
                rule_id=rule_id,
                title=f"TLS/HTTP surface check: {rule_id}",
                message=finding_text,
                category="tls-http",
                raw_severity=sev,
                artifact=artifact,
                remediation_hint=redact_text(str(entry.get("hint") or "")),
                tags=tags,
            )
        )
    return findings


def parse_testssl_json(path: str | Path, include_info: bool = False) -> list[Finding]:
    """Load and parse a `testssl.sh --jsonfile` output file."""
    p = Path(path)
    payload = json.loads(p.read_text(encoding="utf-8"))
    return parse_testssl_data(payload, include_info=include_info)
