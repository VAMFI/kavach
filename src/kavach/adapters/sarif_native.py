"""Adapter for OASIS SARIF 2.1.0 outputs (Trivy, Opengrep, Semgrep, Gitleaks, Checkov)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kavach.models import Finding, normalize_severity
from kavach.redact import redact_text


def _infer_category(
    driver_name: str,
    rule_id: str,
    tags: list[str],
    explicit_category: str = "",
) -> str:
    if explicit_category:
        return explicit_category
    low_driver = driver_name.lower()
    low_rule = rule_id.lower()
    low_tags = " ".join(t.lower() for t in tags)

    if "gitleaks" in low_driver or "secret" in low_tags or "secret" in low_rule:
        return "secret"
    if "opengrep" in low_driver or "semgrep" in low_driver or "sast" in low_tags:
        return "sast"
    if "checkov" in low_driver or "iac" in low_tags or low_rule.startswith(("ckv_", "avd-")):
        return "iac"
    if "trivy" in low_driver or "grype" in low_driver:
        if "config" in low_tags or low_rule.startswith(("ds", "ksv", "avd-")):
            return "iac"
        return "vuln-sbom"
    if "tls" in low_tags or "ssl" in low_tags:
        return "tls-http"
    return "sast"


def _parse_numeric_score(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val.strip())
        except ValueError:
            return None
    return None


def _extract_severity(
    result: dict[str, Any],
    rule_meta: dict[str, Any],
    category: str,
) -> str:
    props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    rule_props = rule_meta.get("properties") if isinstance(rule_meta.get("properties"), dict) else {}

    for candidate in (
        props.get("severity"),
        rule_props.get("severity"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return normalize_severity(candidate)

    for score_val in (
        props.get("security-severity"),
        rule_props.get("security-severity"),
        props.get("cvssScore"),
    ):
        score = _parse_numeric_score(score_val)
        if score is not None:
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            if score > 0:
                return "low"
            return "info"

    level = str(result.get("level") or rule_meta.get("defaultConfiguration", {}).get("level") or "warning")
    sev = normalize_severity(level)
    if category == "secret" and sev in ("medium", "high"):
        return "high"
    return sev


def _extract_location(result: dict[str, Any]) -> tuple[str, int | None]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "", None
    first = locations[0] if isinstance(locations[0], dict) else {}
    phys = first.get("physicalLocation") if isinstance(first.get("physicalLocation"), dict) else {}
    art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
    uri = str(art.get("uri") or "")
    region = phys.get("region") if isinstance(phys.get("region"), dict) else {}
    line = region.get("startLine")
    line_num = int(line) if isinstance(line, int) and line > 0 else None
    return uri, line_num


def parse_sarif_data(payload: dict[str, Any], source_hint: str = "") -> list[Finding]:
    """Parse an in-memory OASIS SARIF 2.1.0 dict into normalized Findings."""
    runs = payload.get("runs")
    if not isinstance(runs, list):
        return []

    findings: list[Finding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        driver_name = str(driver.get("name") or source_hint or "sarif-tool").strip()

        rules_by_id: dict[str, dict[str, Any]] = {}
        raw_rules = driver.get("rules")
        if isinstance(raw_rules, list):
            for r in raw_rules:
                if isinstance(r, dict) and r.get("id"):
                    rules_by_id[str(r["id"])] = r

        results = run.get("results")
        if not isinstance(results, list):
            continue

        for res in results:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "UNSPECIFIED")
            rule_meta = rules_by_id.get(rule_id, {})

            rule_props = rule_meta.get("properties") if isinstance(rule_meta.get("properties"), dict) else {}
            res_props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            kavach_props = res_props.get("kavach") if isinstance(res_props.get("kavach"), dict) else {}
            tags_raw = list(rule_props.get("tags") or []) + list(res_props.get("tags") or [])
            tags = [str(t) for t in tags_raw if isinstance(t, (str, int, float))]

            explicit_cat = str(kavach_props.get("category") or rule_props.get("category") or "").strip()
            category = _infer_category(driver_name, rule_id, tags, explicit_category=explicit_cat)
            raw_sev = (
                normalize_severity(str(kavach_props["raw_severity"]))
                if kavach_props.get("raw_severity")
                else _extract_severity(res, rule_meta, category)
            )
            exposure_tier = str(kavach_props.get("exposure_tier") or "unknown")
            eff_tool = driver_name.lower()
            eff_rule_id = rule_id
            if eff_tool == "kavach" and "/" in rule_id:
                eff_tool, eff_rule_id = rule_id.split("/", 1)

            short_desc = (
                (rule_meta.get("shortDescription") or {}).get("text")
                if isinstance(rule_meta.get("shortDescription"), dict)
                else ""
            )
            msg_obj = res.get("message") if isinstance(res.get("message"), dict) else {}
            msg_text = str(msg_obj.get("text") or short_desc or eff_rule_id)

            title = redact_text(str(short_desc or eff_rule_id))
            message = redact_text(msg_text)
            artifact, line_num = _extract_location(res)
            artifact = redact_text(artifact)

            help_text = (
                (rule_meta.get("help") or {}).get("text")
                if isinstance(rule_meta.get("help"), dict)
                else ""
            )
            remediation_hint = redact_text(str(help_text or ""))

            findings.append(
                Finding(
                    tool=eff_tool,
                    rule_id=eff_rule_id,
                    title=title,
                    message=message,
                    category=category,
                    raw_severity=raw_sev,
                    exposure_tier=exposure_tier,
                    artifact=artifact,
                    line=line_num,
                    remediation_hint=remediation_hint,
                    tags=sorted(set(tags)),
                    detected_infra=redact_text(str(kavach_props.get("detected_infra") or "")),
                    observed=redact_text(str(kavach_props.get("observed") or "")),
                    expected=redact_text(str(kavach_props.get("expected") or "")),
                    standards_refs=[redact_text(str(r)) for r in (kavach_props.get("standards_refs") or [])],
                    research_query=redact_text(str(kavach_props.get("research_query") or "")),
                    verify_target={
                        str(k): str(v)
                        for k, v in (kavach_props.get("verify_target") or {}).items()
                    }
                    if isinstance(kavach_props.get("verify_target"), dict)
                    else {},
                )
            )
    return findings


def parse_sarif_file(path: str | Path) -> list[Finding]:
    """Load and parse a SARIF 2.1.0 file from disk."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in SARIF file: {p}")
    return parse_sarif_data(data, source_hint=p.stem)
