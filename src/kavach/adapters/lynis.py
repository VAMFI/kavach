"""Adapter for Lynis `lynis-report.dat` host hardening reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from kavach.models import Finding
from kavach.redact import redact_text

_CRITICAL_PREFIXES = ("SSH-", "AUTH-", "FIRE-")
_MEDIUM_PREFIXES = ("KRNL-", "FILE-", "SHLL-", "CRON-", "ACCT-")


def _map_lynis_severity(kind: str, test_id: str) -> str:
    upper_id = test_id.upper()
    if kind == "warning":
        if upper_id.startswith(_CRITICAL_PREFIXES):
            return "high"
        return "high"
    if upper_id.startswith(_CRITICAL_PREFIXES) or upper_id.startswith(_MEDIUM_PREFIXES):
        return "medium"
    return "low"


def parse_lynis_text(text: str, host_fallback: str = "localhost") -> tuple[list[Finding], dict[str, Any]]:
    """Parse Lynis report key=value lines into normalized Findings and host metadata."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if key in ("hostname", "os_fullname", "os_version", "hardening_index", "lynis_version"):
            meta[key] = redact_text(value)
            continue

        if key in ("warning[]", "suggestion[]"):
            kind = "warning" if key == "warning[]" else "suggestion"
            parts = value.split("|")
            test_id = (parts[0] if len(parts) > 0 else "LYNIS-GEN").strip() or "LYNIS-GEN"
            desc = (parts[1] if len(parts) > 1 else "").strip()
            details = (parts[2] if len(parts) > 2 else "").strip()
            solution = (parts[3] if len(parts) > 3 else "").strip()

            host_label = str(meta.get("hostname") or host_fallback)
            msg_parts = [p for p in (desc, details) if p]
            message = redact_text(" — ".join(msg_parts) if msg_parts else test_id)
            title = redact_text(desc or f"Lynis {kind}: {test_id}")
            artifact = f"host:{host_label}"
            if details and ("/" in details or ":" in details) and len(details) < 96:
                artifact = redact_text(details)

            findings.append(
                Finding(
                    tool="lynis",
                    rule_id=test_id,
                    title=title,
                    message=message,
                    category="host-hardening",
                    raw_severity=_map_lynis_severity(kind, test_id),
                    artifact=artifact,
                    remediation_hint=redact_text(solution),
                    tags=["lynis", kind],
                )
            )
    return findings, meta


def parse_lynis_report(path: str | Path) -> tuple[list[Finding], dict[str, Any]]:
    """Load and parse a `lynis-report.dat` file."""
    p = Path(path)
    return parse_lynis_text(p.read_text(encoding="utf-8"))
