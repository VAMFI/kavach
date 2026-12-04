"""Scoped OpenVEX v0.2.0 and CycloneDX VEX `not_affected` vulnerability filter."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from kavach.models import Finding
from kavach.redact import redact_text

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def _extract_product_tokens(raw_id: str) -> list[str]:
    """Extract normalized package/product identifiers from a PURL or product string."""
    val = raw_id.strip().lower()
    if not val:
        return []
    if val == "*":
        return ["*"]
    tokens: list[str] = [val]
    if val.startswith("pkg:"):
        no_query = val.split("?", 1)[0].split("#", 1)[0]
        body = no_query[4:]  # after pkg:
        no_ver = body.split("@", 1)[0]
        parts = [p for p in no_ver.split("/") if p]
        if parts:
            tokens.append(parts[-1])
            if len(parts) >= 2:
                tokens.append(f"{parts[-2]}/{parts[-1]}")
    else:
        base = val.split("@", 1)[0].split(":", 1)[-1]
        if "/" in base:
            tokens.append(base.rsplit("/", 1)[-1])
        tokens.append(base)
    return sorted({t for t in tokens if len(t) >= 2 or t == "*"})


def parse_vex_data(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Parse OpenVEX v0.2.0 or CycloneDX VEX `not_affected` statements."""
    statements: list[dict[str, Any]] = []

    # Format 1: OpenVEX
    if isinstance(payload.get("statements"), list):
        for st in payload["statements"]:
            if not isinstance(st, dict):
                continue
            status = str(st.get("status") or "").strip().lower()
            if status != "not_affected":
                continue
            vuln = st.get("vulnerability") if isinstance(st.get("vulnerability"), dict) else {}
            cve_id = str(vuln.get("name") or vuln.get("@id") or "").strip().upper()
            if not cve_id:
                continue
            products: list[str] = []
            for prod in st.get("products") or []:
                if isinstance(prod, dict) and prod.get("@id"):
                    products.append(str(prod["@id"]))
                elif isinstance(prod, str):
                    products.append(prod)
            statements.append(
                {
                    "format": "openvex",
                    "cve": cve_id,
                    "products": products,
                    "justification": redact_text(str(st.get("justification") or "not_affected")),
                    "detail": redact_text(str(st.get("impact_statement") or "")),
                }
            )
        return statements

    # Format 2: CycloneDX VEX
    if str(payload.get("bomFormat") or "").lower() == "cyclonedx" or isinstance(payload.get("vulnerabilities"), list):
        ref_map: dict[str, str] = {}
        meta_comp = ((payload.get("metadata") or {}).get("component") or {}) if isinstance(payload.get("metadata"), dict) else {}
        if isinstance(meta_comp, dict) and meta_comp.get("bom-ref"):
            ref_map[str(meta_comp["bom-ref"])] = str(meta_comp.get("purl") or meta_comp.get("name") or "")
        for comp in payload.get("components") or []:
            if isinstance(comp, dict) and comp.get("bom-ref"):
                ref_map[str(comp["bom-ref"])] = str(comp.get("purl") or comp.get("name") or "")

        for vuln in payload.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), dict) else {}
            state = str(analysis.get("state") or "").strip().lower()
            if state != "not_affected":
                continue
            cve_id = str(vuln.get("id") or "").strip().upper()
            if not cve_id:
                continue
            products = []
            for aff in vuln.get("affects") or []:
                if isinstance(aff, dict) and aff.get("ref"):
                    ref_id = str(aff["ref"])
                    products.append(ref_map.get(ref_id, ref_id))
            statements.append(
                {
                    "format": "cyclonedx-vex",
                    "cve": cve_id,
                    "products": products,
                    "justification": redact_text(str(analysis.get("justification") or "not_affected")),
                    "detail": redact_text(str(analysis.get("detail") or "")),
                }
            )

    return statements


def load_vex_file(path: str | Path) -> list[dict[str, Any]]:
    """Load an OpenVEX or CycloneDX VEX JSON file from disk."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in VEX file: {p}")
    return parse_vex_data(data)


def _finding_cves(finding: Finding) -> set[str]:
    blob = " ".join([finding.rule_id, finding.title, finding.message, *finding.tags])
    return {m.group(0).upper() for m in _CVE_RE.finditer(blob)}


def _product_matches_finding(products: list[str], finding: Finding) -> str | None:
    if not products:
        return None
    target_blob = f"{finding.artifact} {finding.title} {finding.message} {' '.join(finding.tags)}".lower()
    for prod in products:
        for tok in _extract_product_tokens(prod):
            if tok == "*":
                return "*"
            if re.search(rf"(?<![a-z0-9_-]){re.escape(tok)}(?![a-z0-9_-])", target_blob):
                return prod
    return None


def apply_vex_filter(
    findings: list[Finding],
    vex_statements: list[dict[str, Any]],
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Suppress findings ONLY when both CVE ID AND product/PURL scope match a `not_affected` statement."""
    if not vex_statements:
        return list(findings), []

    by_cve: dict[str, list[dict[str, Any]]] = {}
    for st in vex_statements:
        cve = str(st.get("cve") or "").upper()
        if cve:
            by_cve.setdefault(cve, []).append(st)

    kept: list[Finding] = []
    suppressed: list[dict[str, Any]] = []

    for finding in findings:
        cves = _finding_cves(finding)
        matched_log: dict[str, Any] | None = None
        for cve in sorted(cves):
            for st in by_cve.get(cve, []):
                prod_match = _product_matches_finding(list(st.get("products") or []), finding)
                if prod_match is not None:
                    matched_log = {
                        "rule": f"{finding.tool}/{finding.rule_id}",
                        "artifact": redact_text(finding.artifact),
                        "cve": cve,
                        "product_match": redact_text(prod_match),
                        "format": st.get("format", "vex"),
                        "justification": st.get("justification", "not_affected"),
                        "detail": st.get("detail", ""),
                    }
                    break
            if matched_log is not None:
                break

        if matched_log is not None:
            suppressed.append(matched_log)
        else:
            kept.append(finding)

    return kept, suppressed
