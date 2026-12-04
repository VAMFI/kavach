"""Token-budgeted Agent Action Packet formatters (Markdown)."""

from __future__ import annotations

from kavach.models import DiffResult, PostureReport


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
        "",
        "## Skill Routing Summary",
        "",
    ]

    if report.skill_summary:
        for skill, count in report.skill_summary.items():
            lines.append(f"- `{skill}`: **{count}** finding(s)")
    else:
        lines.append("- No active findings requiring remediation.")

    lines.extend(["", "## Prioritized Findings", ""])
    shown = report.findings[:max(1, max_findings)] if report.findings else []
    if not shown:
        lines.append("No findings above threshold.")
    else:
        for idx, f in enumerate(shown, start=1):
            loc = f"{f.artifact}:{f.line}" if f.line else (f.artifact or "-")
            lines.append(
                f"{idx}. **[{f.effective_severity.upper()}]** `{f.tool}/{f.rule_id}` "
                f"(raw `{f.raw_severity}`, exposure `{f.exposure_tier}`) — {f.title}"
            )
            lines.append(f"   - **Artifact:** `{loc}` | **Fingerprint:** `{f.fingerprint}`")
            lines.append(f"   - **Message:** {f.message}")
            lines.append(
                f"   - **Skill / Gate:** `{f.recommended_skill}` (`{f.safety_gate}`)"
            )
            if f.remediation_hint:
                lines.append(f"   - **Action:** {f.remediation_hint}")
            lines.append(f"   - **Verify:** {f.verify_hint}")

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
