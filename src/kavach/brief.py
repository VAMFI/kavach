"""Token-budgeted Agent Action Packet and Progressive Disclosure formatters."""

from __future__ import annotations

from typing import Any

from kavach.models import DiffResult, PostureReport


def format_summary_dict(report: PostureReport, max_blockers: int = 5) -> dict[str, Any]:
    """Level-1 progressive disclosure (~150 tokens): score, infra, counts, and top blockers."""
    top_blockers = [
        {
            "fingerprint": f.fingerprint,
            "severity": f.effective_severity,
            "rule": f"{f.tool}/{f.rule_id}",
            "artifact": f.artifact,
            "detected_infra": f.detected_infra,
            "skill": f.recommended_skill,
        }
        for f in report.findings[: max(1, max_blockers)]
    ]
    return {
        "host": report.host,
        "posture_score": report.posture_score,
        "grade": report.grade,
        "counts": dict(report.counts),
        "total_findings": len(report.findings),
        "tools_ingested": list(report.tools_ingested),
        "vex_suppressed_count": int(report.metadata.get("vex_suppressed_count", 0)),
        "skill_summary": dict(report.skill_summary),
        "top_blockers": top_blockers,
        "next_steps": [
            "Call `kavach_list_findings` (or `kavach explain --fingerprint <fp>`) for deeper details.",
            "After human-approved fix, run `kavach_verify` (or `kavach verify`) for <1s proof.",
        ],
    }


def format_finding_dossier(finding: dict[str, Any]) -> str:
    """Level-3 progressive disclosure: deep single-finding research & verification contract."""
    refs = ", ".join(finding.get("standards_refs") or []) or "none"
    lines = [
        f"# Finding Dossier — `{finding.get('tool')}/{finding.get('rule_id')}`",
        "",
        f"- **Fingerprint:** `{finding.get('fingerprint', '')}`",
        f"- **Severity:** `{str(finding.get('effective_severity', '')).upper()}` (raw `{finding.get('raw_severity', '')}`, exposure `{finding.get('exposure_tier', 'unknown')}`)",
        f"- **Artifact:** `{finding.get('artifact', '-')}`",
        f"- **Detected Infra:** `{finding.get('detected_infra') or 'unknown'}`",
        f"- **Skill / Safety Gate:** `{finding.get('recommended_skill', '')}` (`{finding.get('safety_gate', '')}`)",
        f"- **Observed:** {finding.get('observed') or finding.get('message', '')}",
        f"- **Expected Invariant:** {finding.get('expected') or finding.get('remediation_hint', '')}",
        f"- **Standards Refs:** {refs}",
        f"- **Research Query:** `{finding.get('research_query', '')}`",
        f"- **Verify Command:** `kavach verify --posture <posture.json> --fingerprint {finding.get('fingerprint', '')}`",
        "",
    ]
    return "\n".join(lines)


def format_posture_brief(report: PostureReport, max_findings: int = 20) -> str:
    """Render a compact, agent-ready Markdown Action Packet from a PostureReport."""
    lines: list[str] = [
        f"# Kavach Defensive Action Packet — `{report.host}`",
        "",
        f"- **Posture Score:** `{report.posture_score}/100` (Grade `{report.grade}`)",
        f"- **Tools Ingested:** {', '.join(f'`{t}`' for t in report.tools_ingested) or 'none'}",
        (
            f"- **Effective Counts:** critical `{report.counts.get('critical', 0)}` | "
            f"high `{report.counts.get('high', 0)}` | "
            f"medium `{report.counts.get('medium', 0)}` | "
            f"low `{report.counts.get('low', 0)}` | "
            f"info `{report.counts.get('info', 0)}`"
        ),
    ]
    vex_cnt = int(report.metadata.get("vex_suppressed_count", 0))
    if vex_cnt:
        lines.append(f"- **VEX Suppressed (`not_affected`):** `{vex_cnt}`")

    lines.extend(["", "## Skill Routing Summary", ""])

    if report.skill_summary:
        for skill, count in report.skill_summary.items():
            lines.append(f"- `{skill}`: **{count}** finding(s)")
    else:
        lines.append("- No active findings requiring remediation.")

    lines.extend(["", "## Prioritized Findings", ""])
    shown = report.findings[: max(1, max_findings)] if report.findings else []
    if not shown:
        lines.append("No findings above threshold.")
    else:
        for idx, f in enumerate(shown, start=1):
            loc = f"{f.artifact}:{f.line}" if f.line else (f.artifact or "-")
            infra_note = f", infra `{f.detected_infra}`" if f.detected_infra else ""
            lines.append(
                f"{idx}. **[{f.effective_severity.upper()}]** `{f.tool}/{f.rule_id}` "
                f"(raw `{f.raw_severity}`, exposure `{f.exposure_tier}`{infra_note}) — {f.title}"
            )
            lines.append(f"   - **Artifact:** `{loc}` | **Fingerprint:** `{f.fingerprint}`")
            lines.append(f"   - **Observed:** {f.observed or f.message}")
            if f.expected:
                lines.append(f"   - **Expected:** {f.expected}")
            lines.append(f"   - **Skill / Gate:** `{f.recommended_skill}` (`{f.safety_gate}`)")
            if f.research_query:
                lines.append(f"   - **Research Hint:** `{f.research_query}`")
            lines.append(f"   - **Verify:** `kavach verify --posture <posture.json> --fingerprint {f.fingerprint}`")

    remaining = len(report.findings) - len(shown)
    if remaining > 0:
        lines.extend(["", f"_({remaining} additional lower-priority finding(s) omitted; see full JSON/SARIF output.)_"])

    lines.append("")
    return "\n".join(lines)


def format_diff_brief(diff: DiffResult) -> str:
    """Render a compact Markdown drift report from a DiffResult."""
    sign = "+" if diff.score_delta > 0 else ""
    lines: list[str] = [
        "# Kavach Baseline Drift Report",
        "",
        f"- **Score:** `{diff.baseline_score}` -> `{diff.current_score}` (`{sign}{diff.score_delta}`)",
        (
            f"- **Summary:** new `{len(diff.new)}` | escalated `{len(diff.escalated)}` | "
            f"resolved `{len(diff.resolved)}` | de-escalated `{len(diff.deescalated)}` | "
            f"unchanged `{diff.unchanged_count}`"
        ),
        "",
    ]

    for heading, items in (
        ("New Regressions", diff.new),
        ("Escalated Findings", diff.escalated),
        ("Resolved Findings", diff.resolved),
    ):
        lines.append(f"## {heading}")
        lines.append("")
        if not items:
            lines.append("- None")
        else:
            for item in items[:25]:
                sev = str(item.get("effective_severity", "unknown")).upper()
                rule = f"{item.get('tool', '?')}/{item.get('rule_id', '?')}"
                art = item.get("artifact") or "-"
                prev = f" (was `{item['previous_severity']}`)" if item.get("previous_severity") else ""
                lines.append(f"- **[{sev}]** `{rule}`{prev} at `{art}` — {item.get('title', '')}")
        lines.append("")

    return "\n".join(lines)
