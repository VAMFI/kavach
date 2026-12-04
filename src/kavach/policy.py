"""Declarative Policy-as-Code gate with time-bounded waivers for Kavach."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from kavach.models import SEVERITY_RANK
from kavach.redact import redact_obj, redact_text


def load_policy_file(path: str | Path) -> dict[str, Any]:
    """Load a JSON policy file from disk."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in policy file: {p}")
    return data


def evaluate_policy(
    posture: dict[str, Any],
    policy: dict[str, Any],
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate a PostureReport dict against declarative budgets, ports, parity, and waivers."""
    ref_day = today or date.today()
    violations: list[dict[str, Any]] = []
    applied_waivers: list[dict[str, Any]] = []
    expired_waivers: list[dict[str, Any]] = []

    active_waiver_fps: set[str] = set()
    for raw_w in policy.get("waivers") or []:
        if not isinstance(raw_w, dict):
            continue
        fp = str(raw_w.get("fingerprint") or "").strip()
        exp_str = str(raw_w.get("expires") or "").strip()
        reason = redact_text(str(raw_w.get("reason") or ""))
        if not fp or not exp_str:
            violations.append(
                {
                    "code": "INVALID_WAIVER",
                    "message": "Waiver entry must include non-empty `fingerprint` and `expires` (YYYY-MM-DD).",
                }
            )
            continue
        try:
            exp_date = date.fromisoformat(exp_str)
        except ValueError:
            violations.append(
                {
                    "code": "INVALID_WAIVER_DATE",
                    "fingerprint": fp,
                    "message": f"Waiver `{fp}` has invalid date `{exp_str}` (expected YYYY-MM-DD).",
                }
            )
            continue
        if exp_date < ref_day:
            expired_waivers.append({"fingerprint": fp, "expires": exp_str, "reason": reason})
            violations.append(
                {
                    "code": "EXPIRED_WAIVER",
                    "fingerprint": fp,
                    "message": f"Waiver for `{fp}` expired on `{exp_str}`.",
                }
            )
        else:
            active_waiver_fps.add(fp)
            applied_waivers.append({"fingerprint": fp, "expires": exp_str, "reason": reason})

    all_findings = [f for f in posture.get("findings", []) if isinstance(f, dict)]
    active_findings = [f for f in all_findings if str(f.get("fingerprint") or "") not in active_waiver_fps]

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in active_findings:
        sev = str(f.get("effective_severity") or "medium").lower()
        if sev in counts:
            counts[sev] += 1

    for sev_key, cfg_key in (
        ("critical", "max_critical"),
        ("high", "max_high"),
        ("medium", "max_medium"),
        ("low", "max_low"),
    ):
        limit = policy.get(cfg_key)
        if limit is not None and counts[sev_key] > int(limit):
            violations.append(
                {
                    "code": f"MAX_{sev_key.upper()}_EXCEEDED",
                    "message": f"Active `{sev_key}` findings ({counts[sev_key]}) exceed budget ({int(limit)}).",
                }
            )

    min_score = policy.get("min_posture_score")
    posture_score = int(posture.get("posture_score", 0))
    if min_score is not None and posture_score < int(min_score):
        violations.append(
            {
                "code": "MIN_SCORE_BELOW_THRESHOLD",
                "message": f"Posture score `{posture_score}` is below policy minimum `{int(min_score)}`.",
            }
        )

    exposure = posture.get("exposure") if isinstance(posture.get("exposure"), dict) else {}
    fw_summary = exposure.get("firewall_summary") if isinstance(exposure.get("firewall_summary"), dict) else {}
    if policy.get("require_firewall_ipv6_parity") and fw_summary.get("ipv6_parity_gap"):
        violations.append(
            {
                "code": "IPV6_FIREWALL_PARITY_GAP",
                "message": "IPv4 input filtering is active without IPv6 parity.",
            }
        )

    allow_ports = policy.get("allow_public_ports")
    if isinstance(allow_ports, list):
        allowed_set = {int(p) for p in allow_ports}
        for entry in exposure.get("entries") or []:
            if not isinstance(entry, dict):
                continue
            if entry.get("exposure_tier") == "public-internet":
                port = int(entry.get("port") or 0)
                if port and port not in allowed_set:
                    violations.append(
                        {
                            "code": "UNEXPECTED_PUBLIC_PORT",
                            "port": port,
                            "process": redact_text(str(entry.get("process") or "")),
                            "message": f"Public-internet listener on port `{port}` is not in `allow_public_ports`.",
                        }
                    )

    active_blocking = sorted(
        [
            f
            for f in active_findings
            if SEVERITY_RANK.get(str(f.get("effective_severity") or "info").lower(), 0) >= SEVERITY_RANK["high"]
        ],
        key=lambda f: -SEVERITY_RANK.get(str(f.get("effective_severity") or "info").lower(), 0),
    )

    return redact_obj(
        {
            "host": str(posture.get("host") or "localhost"),
            "passed": len(violations) == 0,
            "posture_score": posture_score,
            "active_counts": counts,
            "waived_count": len(all_findings) - len(active_findings),
            "applied_waivers": applied_waivers,
            "expired_waivers": expired_waivers,
            "violations": violations,
            "blocking_findings": [
                {
                    "fingerprint": f.get("fingerprint"),
                    "severity": f.get("effective_severity"),
                    "rule": f"{f.get('tool')}/{f.get('rule_id')}",
                    "artifact": f.get("artifact"),
                }
                for f in active_blocking[:15]
            ],
        }
    )


def format_policy_markdown(verdict: dict[str, Any]) -> str:
    """Render a Policy-as-Code verdict in human- and agent-readable Markdown."""
    status = "PASS" if verdict.get("passed") else "FAIL"
    lines: list[str] = [
        f"# Kavach Policy Verdict — `{status}` (`{verdict.get('host', 'localhost')}`)",
        "",
        f"- **Posture Score:** `{verdict.get('posture_score', 0)}/100`",
        f"- **Active Counts (after waivers):** {verdict.get('active_counts')}",
        f"- **Waived Findings:** `{verdict.get('waived_count', 0)}`",
        "",
        "## Violations",
        "",
    ]
    violations = verdict.get("violations") or []
    if not violations:
        lines.append("- None (all policy checks passed).")
    else:
        for v in violations:
            lines.append(f"- **`{v.get('code')}`:** {v.get('message')}")
    lines.append("")
    return "\n".join(lines)
