"""Lockout-safe, human-approved remediation runbook generator."""

from __future__ import annotations

from typing import Any

from kavach.models import SEVERITY_RANK
from kavach.redact import redact_obj, redact_text

_PHASE_DEFS: tuple[tuple[str, str, set[str]], ...] = (
    (
        "phase-1-secrets",
        "Phase 1 — Secret Rotation & Immediate Exposure",
        {"rotate-and-scrub-secret"},
    ),
    (
        "phase-2-lockout-safe",
        "Phase 2 — Lockout-Sensitive Host, Firewall & Edge Changes (Human Approval Required)",
        {"human-approval-lockout-safe"},
    ),
    (
        "phase-3-code-deps",
        "Phase 3 — Code, Dependency & Container Fixes",
        {"code-fix-and-reverify", "dependency-upgrade-test"},
    ),
    (
        "phase-4-runtime",
        "Phase 4 — Observe-First Runtime Defense Rollout",
        {"observe-first-rollout"},
    ),
)


def _safety_controls(safety_gate: str, rule_id: str, artifact: str) -> dict[str, Any]:
    upper_rule = rule_id.upper()
    art_low = artifact.lower()

    if safety_gate == "rotate-and-scrub-secret":
        return {
            "requires_human_approval": True,
            "backup_cmd": "Preserve encrypted incident log without printing secret values.",
            "syntax_check": "gitleaks detect --no-git --redact --report-format sarif",
            "rollback_guard": "Revoke old credential only after verifying replacement key in staging/prod.",
        }

    if safety_gate == "human-approval-lockout-safe":
        syntax = "Verify configuration syntax before reload."
        backup = "cp -a <target-config> <target-config>.bak-$(date +%Y%m%d%H%M%S)"
        rollback = (
            "Keep active SSH/management session open; arm auto-rollback timer "
            "(e.g. `systemd-run --on-active=120s ...`) and verify a SECOND fresh login before disarming."
        )
        if "LXC-SSH" in upper_rule:
            syntax = "pct exec <vmid> -- sshd -t"
            rollback = "Keep Proxmox host shell (`pct enter <vmid>`) open for out-of-band console recovery."
        elif "SSH" in upper_rule or "sshd" in art_low:
            syntax = "sshd -t && sshd -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication)'"
        elif "LXC-PATCH" in upper_rule:
            backup = "vzdump <vmid> --compress zstd --mode snapshot"
            syntax = "pct exec <vmid> -- apt-get -s upgrade"
            rollback = "Restore container snapshot if service health check fails."
        elif "PVE-USER-NO-TFA" in upper_rule or "PVE-TOKEN" in upper_rule:
            syntax = "pveum user tfa list root@pam --output-format json"
            rollback = "Save printed recovery keys offline and verify a second browser login before closing active UI session."
        elif "FIRE" in upper_rule or "nft" in art_low or "ip6tables" in art_low:
            syntax = "nft -c -f /etc/nftables.conf  # or: pve-firewall compile"
        elif "PVE" in upper_rule:
            syntax = "pve-firewall compile  # verify port 8006 + vmbr management CIDRs first"
        elif "HTTP" in upper_rule or "TLS" in upper_rule or "nginx" in art_low:
            syntax = "nginx -t  # or: caddy validate / haproxy -c -f"
        return {
            "requires_human_approval": True,
            "backup_cmd": backup,
            "syntax_check": syntax,
            "rollback_guard": rollback,
        }

    if safety_gate == "observe-first-rollout":
        return {
            "requires_human_approval": True,
            "backup_cmd": "Snapshot existing runtime defense / allowlist configs before enabling blocking.",
            "syntax_check": "cscli allowlists list / auditctl -l / aide --check",
            "rollback_guard": "Add admin/VPN CIDRs to allowlists and run in alert-only mode before enabling active blocking.",
        }

    return {
        "requires_human_approval": False,
        "backup_cmd": "Ensure clean git working tree or lockfile backup before patching.",
        "syntax_check": "Run unit/integration test suite after dependency or code patch.",
        "rollback_guard": "Revert lockfile/commit if regression tests fail.",
    }


def build_remediation_plan(posture_dict: dict[str, Any]) -> dict[str, Any]:
    """Build an ordered, lockout-safe remediation plan from a PostureReport dictionary."""
    host = redact_text(str(posture_dict.get("host") or "localhost"))
    findings = [f for f in posture_dict.get("findings", []) if isinstance(f, dict)]

    findings_sorted = sorted(
        findings,
        key=lambda f: (
            -SEVERITY_RANK.get(str(f.get("effective_severity") or "info").lower(), 0),
            str(f.get("rule_id") or ""),
        ),
    )

    phases: list[dict[str, Any]] = []
    assigned_fps: set[str] = set()

    for phase_id, title, gates in _PHASE_DEFS:
        steps: list[dict[str, Any]] = []
        for f in findings_sorted:
            fp = str(f.get("fingerprint") or f"{f.get('tool')}:{f.get('rule_id')}:{f.get('artifact')}")
            gate = str(f.get("safety_gate") or "human-approval-lockout-safe")
            if gate in gates and fp not in assigned_fps:
                assigned_fps.add(fp)
                controls = _safety_controls(gate, str(f.get("rule_id") or ""), str(f.get("artifact") or ""))
                steps.append(
                    {
                        "fingerprint": fp,
                        "severity": str(f.get("effective_severity") or "medium"),
                        "rule": f"{f.get('tool')}/{f.get('rule_id')}",
                        "title": redact_text(str(f.get("title") or "")),
                        "artifact": redact_text(str(f.get("artifact") or "")),
                        "recommended_skill": str(f.get("recommended_skill") or "linux-server-security-audit"),
                        "safety_gate": gate,
                        "action": redact_text(str(f.get("remediation_hint") or "")),
                        "verify": redact_text(str(f.get("verify_hint") or "")),
                        **controls,
                    }
                )
        phases.append({"id": phase_id, "title": title, "steps": steps})

    leftover = [
        f
        for f in findings_sorted
        if str(f.get("fingerprint") or f"{f.get('tool')}:{f.get('rule_id')}:{f.get('artifact')}") not in assigned_fps
    ]
    if leftover:
        phases[1]["steps"].extend(
            {
                "fingerprint": str(f.get("fingerprint") or ""),
                "severity": str(f.get("effective_severity") or "medium"),
                "rule": f"{f.get('tool')}/{f.get('rule_id')}",
                "title": redact_text(str(f.get("title") or "")),
                "artifact": redact_text(str(f.get("artifact") or "")),
                "recommended_skill": str(f.get("recommended_skill") or "linux-server-security-audit"),
                "safety_gate": str(f.get("safety_gate") or "human-approval-lockout-safe"),
                "action": redact_text(str(f.get("remediation_hint") or "")),
                "verify": redact_text(str(f.get("verify_hint") or "")),
                **_safety_controls("human-approval-lockout-safe", str(f.get("rule_id") or ""), str(f.get("artifact") or "")),
            }
            for f in leftover
        )

    return redact_obj(
        {
            "host": host,
            "posture_score": int(posture_dict.get("posture_score", 0)),
            "grade": str(posture_dict.get("grade") or "?"),
            "total_steps": len(findings_sorted),
            "phases": phases,
            "post_remediation_verify": "kavach audit-host --json-out current.json && kavach diff --baseline baseline.json --current current.json",
        }
    )


def format_remediation_markdown(plan: dict[str, Any]) -> str:
    """Render a human- and agent-readable lockout-safe remediation runbook."""
    lines: list[str] = [
        f"# Kavach Lockout-Safe Remediation Plan — `{plan.get('host', 'localhost')}`",
        "",
        f"- **Current Score:** `{plan.get('posture_score', 0)}/100` (Grade `{plan.get('grade', '?')}`)",
        f"- **Total Action Steps:** `{plan.get('total_steps', 0)}`",
        "- **Rule:** Present exact diffs and get explicit human confirmation before mutating SSH, firewall, PAM, reverse proxy, or runtime bouncers.",
        "",
    ]

    for phase in plan.get("phases", []):
        steps = phase.get("steps") or []
        if not steps:
            continue
        lines.append(f"## {phase['title']}")
        lines.append("")
        for idx, step in enumerate(steps, start=1):
            lines.append(
                f"{idx}. **[{str(step['severity']).upper()}]** `{step['rule']}` — {step['title']}"
            )
            lines.append(f"   - **Target:** `{step['artifact']}` | **Skill:** `{step['recommended_skill']}`")
            if step.get("action"):
                lines.append(f"   - **Action:** {step['action']}")
            lines.append(f"   - **Backup:** `{step['backup_cmd']}`")
            lines.append(f"   - **Syntax Gate:** `{step['syntax_check']}`")
            lines.append(f"   - **Rollback Guard:** {step['rollback_guard']}")
            if step.get("verify"):
                lines.append(f"   - **Verify:** {step['verify']}")
        lines.append("")

    lines.extend(
        [
            "## Final Drift Verification",
            "",
            f"```bash\n{plan.get('post_remediation_verify', '')}\n```",
            "",
        ]
    )
    return "\n".join(lines)
