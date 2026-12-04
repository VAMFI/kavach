"""Adapter for OCSF DetectionFinding (class_uid 2004) outputs from Prowler and cloud CSPMs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kavach.models import Finding
from kavach.redact import redact_text

_OCSF_SEVERITY_ID: dict[int, str] = {
    0: "info",
    1: "info",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
    6: "critical",
}

_PUBLIC_HINTS = (
    "internet-exposed",
    "internet exposed",
    "publicly accessible",
    "public access",
    "0.0.0.0/0",
    "::/0",
    "allusers",
    "allauthenticatedusers",
)


def _map_ocsf_severity(rec: dict[str, Any]) -> str:
    sev_str = str(rec.get("severity") or "").strip().lower()
    if sev_str in ("critical", "high", "medium", "low"):
        return sev_str
    if sev_str in ("informational", "info"):
        return "info"
    sev_id = rec.get("severity_id")
    if isinstance(sev_id, int):
        return _OCSF_SEVERITY_ID.get(sev_id, "medium")
    return "medium"


def _is_failing_record(rec: dict[str, Any]) -> bool:
    status_code = str(rec.get("status_code") or "").strip().upper()
    if status_code:
        return status_code in ("FAIL", "FAILED", "ERROR")
    status = str(rec.get("status") or "").strip().lower()
    if status in ("suppressed", "resolved", "closed", "pass", "passed"):
        return False
    return True


def _extract_resources(rec: dict[str, Any]) -> tuple[str, str, str]:
    resources = rec.get("resources")
    res_obj: dict[str, Any] = {}
    if isinstance(resources, list) and resources and isinstance(resources[0], dict):
        res_obj = resources[0]
    elif isinstance(rec.get("resource"), dict):
        res_obj = rec["resource"]

    uid = str(res_obj.get("uid") or res_obj.get("name") or rec.get("cloud", {}).get("account", {}).get("uid") or "cloud-resource")
    partition = str(
        res_obj.get("cloud_partition")
        or (rec.get("cloud") or {}).get("provider")
        or "cloud"
    ).strip().lower()
    rtype = str(res_obj.get("type") or "").strip()
    return uid, partition, rtype


def parse_ocsf_records(records: list[dict[str, Any]], include_info: bool = False) -> list[Finding]:
    """Parse OCSF DetectionFinding records (v1.1-v1.5) into normalized Findings."""
    findings: list[Finding] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if not include_info and not _is_failing_record(rec):
            continue

        sev = _map_ocsf_severity(rec)
        if sev == "info" and not include_info:
            continue

        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
        product = meta.get("product") if isinstance(meta.get("product"), dict) else {}
        tool_name = str(product.get("uid") or product.get("name") or "ocsf").strip().lower()
        unmapped = rec.get("unmapped") if isinstance(rec.get("unmapped"), dict) else {}
        finding_info = rec.get("finding_info") if isinstance(rec.get("finding_info"), dict) else {}

        rule_id = str(
            meta.get("event_code")
            or unmapped.get("check_id")
            or finding_info.get("uid")
            or "OCSF-FINDING"
        ).strip()
        title = redact_text(str(finding_info.get("title") or rule_id))
        message = redact_text(
            str(rec.get("status_detail") or rec.get("message") or finding_info.get("desc") or title)
        )

        res_uid, partition, rtype = _extract_resources(rec)
        service_name = str(unmapped.get("service_name") or rtype or "resource").strip()
        detected_infra = f"{partition}:{service_name}" if partition else service_name

        remediation_obj = (
            (unmapped.get("remediation") or {}).get("recommendation")
            if isinstance(unmapped.get("remediation"), dict)
            else {}
        )
        remediation_hint = redact_text(
            str(remediation_obj.get("text") or "") if isinstance(remediation_obj, dict) else ""
        )
        rem_url = str(remediation_obj.get("url") or "") if isinstance(remediation_obj, dict) else ""

        categories = [str(c) for c in (unmapped.get("categories") or []) if isinstance(c, str)]
        tags = sorted({"ocsf", partition, *categories} - {""})
        blob = f"{title} {message} {' '.join(categories)}".lower()
        exposure = "public-internet" if any(h in blob for h in _PUBLIC_HINTS) else "unknown"

        refs = [rem_url] if rem_url else []
        for t in finding_info.get("types") or []:
            if isinstance(t, str) and t:
                refs.append(t)

        findings.append(
            Finding(
                tool=tool_name,
                rule_id=rule_id,
                title=title,
                message=message,
                category="cloud-k8s",
                raw_severity=sev,
                exposure_tier=exposure,
                artifact=redact_text(res_uid),
                remediation_hint=remediation_hint,
                tags=tags,
                detected_infra=redact_text(detected_infra),
                standards_refs=[redact_text(r) for r in refs[:5]],
            )
        )
    return findings


def parse_ocsf_file(path: str | Path, include_info: bool = False) -> list[Finding]:
    """Load OCSF JSON (array, JSONL, or single object) from disk."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8").strip()
    if not raw:
        return []

    records: list[dict[str, Any]] = []
    try:
        loaded = json.loads(raw)
        if isinstance(loaded, list):
            records = [item for item in loaded if isinstance(item, dict)]
        elif isinstance(loaded, dict):
            if isinstance(loaded.get("findings"), list):
                records = [item for item in loaded["findings"] if isinstance(item, dict)]
            else:
                records = [loaded]
    except json.JSONDecodeError:
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if isinstance(item, dict):
                records.append(item)

    return parse_ocsf_records(records, include_info=include_info)
