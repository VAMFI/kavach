"""Injection-safe surgical single-finding verification probes."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from kavach.audit_agent import audit_agent_workspace
from kavach.audit_host import _SYSCTL_CHECKS, audit_pveproxy_text, audit_sshd_text, audit_sysctl_map
from kavach.audit_web import audit_web_url
from kavach.redact import redact_text
from kavach.runner import collect_firewall_summary


def find_finding_by_fingerprint(posture: dict[str, Any], fingerprint: str) -> dict[str, Any] | None:
    """Locate a finding in posture.json by exact fingerprint or unique prefix."""
    fp = fingerprint.strip().lower()
    if not fp:
        return None
    findings = [f for f in posture.get("findings", []) if isinstance(f, dict)]
    for f in findings:
        if str(f.get("fingerprint") or "").lower() == fp:
            return f
    matches = [f for f in findings if str(f.get("fingerprint") or "").lower().startswith(fp)]
    if len(matches) == 1:
        return matches[0]
    return None


def verify_finding_from_posture(
    posture: dict[str, Any],
    fingerprint: str,
    target_override: str | None = None,
    url_override: str | None = None,
    allow_host_probes: bool = True,
) -> dict[str, Any]:
    """Run an internal read-only Python probe for one finding (never executes shell strings from JSON)."""
    t0 = time.monotonic()
    finding = find_finding_by_fingerprint(posture, fingerprint)
    if finding is None:
        return {
            "fingerprint": fingerprint,
            "status": "NOT_FOUND",
            "message": f"No unique finding matching fingerprint `{fingerprint}` in posture report.",
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        }

    rule_id = str(finding.get("rule_id") or "")
    tool = str(finding.get("tool") or "")
    verify_target = finding.get("verify_target") if isinstance(finding.get("verify_target"), dict) else {}
    probe = str(verify_target.get("probe") or "")

    if not probe:
        if tool == "kavach-web":
            probe = "web_tls" if rule_id.upper().startswith("TLS-") else "web_header"
        elif tool in ("kavach-host", "kavach-proxmox"):
            up = rule_id.upper()
            if up.startswith("SSH-"):
                probe = "host_sshd"
            elif up.startswith("SYSCTL-"):
                probe = "host_sysctl"
            elif up.startswith("FIRE-"):
                probe = "host_firewall"
            elif up.startswith("PVE-PROXY-"):
                probe = "host_pveproxy"
        elif tool == "kavach-agent":
            probe = "agent_workspace"

    status = "UNVERIFIABLE"
    observed = str(finding.get("observed") or finding.get("message") or "")
    still_present = False

    if probe in ("web_header", "web_tls"):
        target_url = url_override or str(verify_target.get("url") or finding.get("artifact") or "")
        if not target_url.startswith(("http://", "https://")) and ":" in target_url:
            host_part = target_url.split(":", 1)[0]
            target_url = f"https://{host_part}"
        if target_url.startswith(("http://", "https://")):
            fresh, _, _ = audit_web_url(target_url, timeout=8.0)
            matching = [f for f in fresh if f.rule_id == rule_id]
            still_present = bool(matching)
            status = "STILL_OPEN" if still_present else "RESOLVED"
            observed = matching[0].message if matching else f"Checked `{redact_text(target_url)}`; `{rule_id}` cleared."
        else:
            observed = "Missing valid http/https URL for web probe."

    elif probe == "agent_workspace":
        ws_root = target_override or str((posture.get("metadata") or {}).get("agent_audit", {}).get("target") or ".")
        fresh, _ = audit_agent_workspace(Path(ws_root))
        matching = [f for f in fresh if f.rule_id == rule_id and f.artifact == finding.get("artifact")]
        still_present = bool(matching)
        status = "STILL_OPEN" if still_present else "RESOLVED"
        observed = matching[0].message if matching else f"Re-scanned `{redact_text(ws_root)}`; `{rule_id}` cleared."

    elif probe.startswith("host_"):
        if not allow_host_probes:
            return {
                "fingerprint": finding.get("fingerprint"),
                "rule": f"{tool}/{rule_id}",
                "status": "UNVERIFIABLE",
                "observed": "Live host verification disabled (start MCP with --allow-live-host-audit or use CLI `kavach verify`).",
                "expected": finding.get("expected", ""),
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            }
        if probe == "host_sshd":
            sshd_bin = shutil.which("sshd", path="/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin")
            if sshd_bin:
                proc = subprocess.run([sshd_bin, "-T"], capture_output=True, text=True, timeout=5, check=False)
                if proc.returncode == 0:
                    fresh = audit_sshd_text(proc.stdout)
                    matching = [f for f in fresh if f.rule_id == rule_id]
                    status = "STILL_OPEN" if matching else "RESOLVED"
                    observed = matching[0].message if matching else f"`sshd -T` cleared `{rule_id}`."
        elif probe == "host_sysctl":
            sysctl_bin = shutil.which("sysctl", path="/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin")
            if sysctl_bin:
                keys = [item[0] for item in _SYSCTL_CHECKS]
                proc = subprocess.run([sysctl_bin, "-n", *keys], capture_output=True, text=True, timeout=5, check=False)
                if proc.returncode == 0 and len(proc.stdout.splitlines()) == len(keys):
                    fresh = audit_sysctl_map(dict(zip(keys, proc.stdout.splitlines())))
                    matching = [f for f in fresh if f.rule_id == rule_id]
                    status = "STILL_OPEN" if matching else "RESOLVED"
                    observed = matching[0].message if matching else f"`sysctl` cleared `{rule_id}`."
        elif probe == "host_firewall":
            fw = collect_firewall_summary()
            if rule_id == "FIRE-NO-HOST-FIREWALL":
                open_flag = not fw.get("ipv4_protected") and not fw.get("ipv6_protected")
            else:
                open_flag = bool(fw.get("ipv6_parity_gap"))
            status = "STILL_OPEN" if open_flag else "RESOLVED"
            observed = f"Firewall engines={fw.get('active_engines')}, ipv4={fw.get('ipv4_protected')}, ipv6={fw.get('ipv6_protected')}."
        elif probe == "host_pveproxy":
            p = Path("/etc/default/pveproxy")
            txt = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
            fresh = audit_pveproxy_text(txt)
            matching = [f for f in fresh if f.rule_id == rule_id]
            status = "STILL_OPEN" if matching else "RESOLVED"
            observed = matching[0].message if matching else f"`pveproxy` cleared `{rule_id}`."

    return {
        "fingerprint": finding.get("fingerprint"),
        "rule": f"{tool}/{rule_id}",
        "status": status,
        "observed": redact_text(observed),
        "expected": redact_text(str(finding.get("expected") or "")),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
    }
