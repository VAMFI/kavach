"""OASIS SARIF 2.1.0 exporter for correlated Kavach findings."""

from __future__ import annotations

from typing import Any

from kavach import __version__
from kavach.models import PostureReport
from kavach.redact import redact_text

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SEVERITY_TO_SCORE: dict[str, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
    "info": "0.0",
}


def report_to_sarif(report: PostureReport) -> dict[str, Any]:
    """Convert a correlated PostureReport into an OASIS SARIF 2.1.0 payload."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        rule_id = f"{finding.tool}/{finding.rule_id}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": redact_text(finding.title)},
                "help": {
                    "text": redact_text(
                        finding.remediation_hint
                        or f"Follow skill `{finding.recommended_skill}` ({finding.safety_gate})."
                    )
                },
                "properties": {
                    "tags": list(finding.tags),
                    "category": finding.category,
                    "security-severity": _SEVERITY_TO_SCORE.get(finding.effective_severity, "5.0"),
                },
            }

        artifact_uri = redact_text(finding.artifact or f"host://{report.host}")
        phys_loc: dict[str, Any] = {
            "artifactLocation": {"uri": artifact_uri},
        }
        if finding.line is not None and finding.line > 0:
            phys_loc["region"] = {"startLine": finding.line}

        results.append(
            {
                "ruleId": rule_id,
                "level": _SEVERITY_TO_LEVEL.get(finding.effective_severity, "warning"),
                "message": {"text": redact_text(finding.message)},
                "locations": [{"physicalLocation": phys_loc}],
                "partialFingerprints": {
                    "kavach/v1": finding.fingerprint,
                },
                "properties": {
                    "kavach": {
                        "raw_severity": finding.raw_severity,
                        "effective_severity": finding.effective_severity,
                        "exposure_tier": finding.exposure_tier,
                        "category": finding.category,
                        "detected_infra": finding.detected_infra,
                        "observed": finding.observed,
                        "expected": finding.expected,
                        "standards_refs": list(finding.standards_refs),
                        "research_query": finding.research_query,
                        "verify_target": dict(finding.verify_target),
                        "recommended_skill": finding.recommended_skill,
                        "safety_gate": finding.safety_gate,
                        "verify_hint": finding.verify_hint,
                        "sources": list(finding.sources),
                    }
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kavach",
                        "version": __version__,
                        "informationUri": "https://vamfi.org",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "results": results,
                "properties": {
                    "host": report.host,
                    "posture_score": report.posture_score,
                    "grade": report.grade,
                    "tools_ingested": list(report.tools_ingested),
                },
            }
        ],
    }
