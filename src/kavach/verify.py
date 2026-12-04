"""Injection-safe surgical single-finding and batch verification probes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from kavach.audit_agent import audit_agent_workspace
from kavach.audit_host import (
    _SYSCTL_CHECKS,
    _GUEST_SNAPSHOT_SH,
    _has_lxc_nic_firewall,
    _parse_guest_snapshot_sections,
    audit_apt_upgrades,
    audit_auditctl_rules,
    audit_lxc_guest_snapshot,
    audit_pct_configs,
    audit_pve_certs,
    audit_pve_firewall_config,
    audit_pve_users_and_tokens,
    audit_pveproxy_text,
    audit_sshd_text,
    audit_sudoers_text,
    audit_sysctl_map,
)
from kavach.audit_web import audit_web_url
from kavach.models import SEVERITY_RANK, normalize_severity
from kavach.redact import redact_text
from kavach.runner import collect_firewall_summary

_SBIN_PATH = "/usr/local/sbin:/usr/sbin:/sbin:/usr/bin:/bin"


def _which(name: str) -> str | None:
    base = os.environ.get("PATH", "")
    return shutil.which(name, path=f"{base}:{_SBIN_PATH}" if base else _SBIN_PATH)


def _infer_probe(finding: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    rule_id = str(finding.get("rule_id") or "")
    tool = str(finding.get("tool") or "")
    artifact = str(finding.get("artifact") or "")
    vt = dict(finding.get("verify_target")) if isinstance(finding.get("verify_target"), dict) else {}
    probe = str(vt.get("probe") or "")
    if probe:
        return probe, vt

    up = rule_id.upper()
    if tool == "kavach-web":
        return ("web_tls" if up.startswith("TLS-") else "web_header"), {"url": artifact}
    if tool == "kavach-agent":
        return "agent_workspace", {"artifact": artifact}
    if tool == "kavach-lxc":
        vmid = ""
        if artifact.startswith("lxc:"):
            vmid = artifact.split(":", 1)[1].split("(", 1)[0].split(":", 1)[0]
        check = "apt" if "PATCH" in up else ("sockets" if "WILDCARD" in up else ("perms" if "PERMS" in up else "sshd"))
        return "lxc_guest", {"vmid": vmid, "check": check}
    if tool in ("kavach-host", "kavach-proxmox"):
        if up.startswith("SSH-"):
            return "host_sshd", vt
        if up.startswith("SYSCTL-"):
            return "host_sysctl", vt
        if up.startswith("FIRE-"):
            return "host_firewall", vt
        if up.startswith("PATCH-PENDING-"):
            return "host_apt", vt
        if up.startswith("FILE-"):
            parts = artifact.split(":", 2)
            return "host_file_mode", {"path": parts[2] if len(parts) >= 3 else ""}
        if up == "RT-AUDITD-NO-RULES":
            return "host_auditd", vt
        if up in ("RT-NO-BRUTEFORCE-GUARD", "RT-NO-FIM-AUDITD", "LOG-VOLATILE-JOURNALD", "PATCH-REBOOT-REQUIRED"):
            return "host_runtime", vt
        if up.startswith("AUTH-SUDOERS-"):
            return "host_sudoers", vt
        if up == "AUTH-EXTRA-UID0":
            return "host_passwd", vt
        if up.startswith("PVE-PROXY-"):
            return "host_pveproxy", vt
        if up.startswith("PVE-FIREWALL-"):
            return "host_pve_firewall", vt
        if up.startswith(("PVE-USER-", "PVE-TOKEN-")):
            return "host_pve_tfa", vt
        if up.startswith("PVE-CERT-"):
            return "host_pve_cert", vt
        if up.startswith("PVE-LXC-"):
            vmid = artifact.rsplit("/", 1)[-1]
            return "host_pve_lxc_config", {"vmid": vmid}
    return "", vt


def _probe_host_rule(probe: str, rule_id: str, finding: dict[str, Any], vt: dict[str, Any]) -> tuple[str, str]:
    """Execute one hardcoded read-only local host/Proxmox/LXC probe."""
    if probe == "host_sshd":
        sshd_bin = _which("sshd")
        if sshd_bin:
            proc = subprocess.run([sshd_bin, "-T"], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0:
                matching = [f for f in audit_sshd_text(proc.stdout) if f.rule_id == rule_id]
                return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"`sshd -T` cleared `{rule_id}`.")
        return "UNVERIFIABLE", "`sshd -T` unavailable on this host."

    if probe == "host_sysctl":
        sysctl_bin = _which("sysctl")
        if sysctl_bin:
            keys = [item[0] for item in _SYSCTL_CHECKS]
            proc = subprocess.run([sysctl_bin, "-n", *keys], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0 and len(proc.stdout.splitlines()) == len(keys):
                matching = [f for f in audit_sysctl_map(dict(zip(keys, proc.stdout.splitlines()))) if f.rule_id == rule_id]
                return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"`sysctl` cleared `{rule_id}`.")
        return "UNVERIFIABLE", "`sysctl` check unavailable."

    if probe == "host_firewall":
        fw = collect_firewall_summary()
        open_flag = (not fw.get("ipv4_protected") and not fw.get("ipv6_protected")) if rule_id == "FIRE-NO-HOST-FIREWALL" else bool(fw.get("ipv6_parity_gap"))
        obs = f"Firewall engines={fw.get('active_engines')}, ipv4={fw.get('ipv4_protected')}, ipv6={fw.get('ipv6_protected')}."
        return ("STILL_OPEN" if open_flag else "RESOLVED"), obs

    if probe == "host_apt":
        apt_bin = _which("apt-get")
        if apt_bin:
            proc = subprocess.run([apt_bin, "-s", "upgrade"], capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode == 0:
                apt_f, stats = audit_apt_upgrades(proc.stdout)
                matching = [f for f in apt_f if f.rule_id == rule_id]
                if matching:
                    return "STILL_OPEN", matching[0].message
                return "RESOLVED", f"`apt-get -s upgrade` cleared `{rule_id}` (total={stats['apt_pending_total']}, sec={stats['apt_pending_security']})."
        return "UNVERIFIABLE", "`apt-get` unavailable on this host."

    if probe == "host_file_mode":
        fpath_str = str(vt.get("path") or "")
        if not fpath_str:
            parts = str(finding.get("artifact") or "").split(":", 2)
            fpath_str = parts[2] if len(parts) >= 3 else ""
        if not fpath_str:
            return "UNVERIFIABLE", "Missing target file path for permission probe."
        p = Path(fpath_str)
        if not p.exists():
            return "RESOLVED", f"Path `{fpath_str}` no longer exists."
        mode = stat.S_IMODE(p.stat().st_mode)
        max_mode = 0o640 if p.name == "shadow" else 0o600
        if (mode & ~max_mode) != 0:
            return "STILL_OPEN", f"`{fpath_str}` mode is still `{oct(mode)}` (expected `<= {oct(max_mode)}`)."
        return "RESOLVED", f"`{fpath_str}` mode tightened to `{oct(mode)}`."

    if probe == "host_auditd":
        auditctl_bin = _which("auditctl")
        if auditctl_bin:
            proc = subprocess.run([auditctl_bin, "-l"], capture_output=True, text=True, timeout=5, check=False)
            actl_f, cnt = audit_auditctl_rules(proc.stdout, proc.returncode)
            if proc.returncode == 0:
                return ("STILL_OPEN", actl_f[0].message) if actl_f else ("RESOLVED", f"`auditctl -l` reports {cnt} active rule(s).")
        return "UNVERIFIABLE", "`auditctl` unavailable or insufficient permissions."

    if probe == "host_runtime":
        if rule_id == "PATCH-REBOOT-REQUIRED":
            open_flag = Path("/var/run/reboot-required").exists()
        elif rule_id == "LOG-VOLATILE-JOURNALD":
            open_flag = not Path("/var/log/journal").is_dir()
        elif rule_id == "RT-NO-BRUTEFORCE-GUARD":
            open_flag = not bool(_which("fail2ban-client") or _which("cscli") or _which("sshguard"))
        elif rule_id == "RT-NO-FIM-AUDITD":
            open_flag = not bool(_which("aide") or _which("falco") or _which("auditctl"))
        else:
            return "UNVERIFIABLE", f"Unknown runtime rule `{rule_id}`."
        return ("STILL_OPEN" if open_flag else "RESOLVED"), f"Runtime state checked for `{rule_id}` (still_open={open_flag})."

    if probe == "host_sudoers":
        sudo_paths = [Path("/etc/sudoers")]
        sdir = Path("/etc/sudoers.d")
        if sdir.is_dir():
            sudo_paths.extend(sorted(p for p in sdir.iterdir() if p.is_file()))
        matches: list[Any] = []
        for sp in sudo_paths:
            if sp.is_file():
                matches.extend(audit_sudoers_text(sp.read_text(encoding="utf-8", errors="replace"), str(sp)))
        return ("STILL_OPEN", matches[0].message) if matches else ("RESOLVED", "No unrestricted `NOPASSWD: ALL` rules found.")

    if probe == "host_passwd":
        pp = Path("/etc/passwd")
        if not pp.is_file():
            return "UNVERIFIABLE", "`/etc/passwd` missing."
        non_root = [
            l.split(":", 1)[0]
            for l in pp.read_text(encoding="utf-8", errors="replace").splitlines()
            if l and not l.startswith("#") and len(l.split(":")) >= 3 and l.split(":")[2] == "0" and l.split(":", 1)[0] != "root"
        ]
        return ("STILL_OPEN", f"Additional UID 0 user(s): {', '.join(non_root)}") if non_root else ("RESOLVED", "Only `root` holds UID 0.")

    if probe == "host_pveproxy":
        p = Path("/etc/default/pveproxy")
        txt = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
        matching = [f for f in audit_pveproxy_text(txt) if f.rule_id == rule_id]
        return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"`pveproxy` cleared `{rule_id}`.")

    if probe == "host_pve_firewall":
        fw_bin = _which("pve-firewall")
        if fw_bin:
            proc = subprocess.run([fw_bin, "status"], capture_output=True, text=True, timeout=5, check=False)
            running = proc.returncode == 0 and "running" in proc.stdout.lower()
            if rule_id == "PVE-FIREWALL-DISABLED":
                return ("RESOLVED", "`pve-firewall` is running.") if running else ("STILL_OPEN", f"`pve-firewall`: {proc.stdout.strip()}")
            cfw = Path("/etc/pve/firewall/cluster.fw")
            txt = cfw.read_text(encoding="utf-8", errors="replace") if cfw.is_file() else ""
            fw_sum = collect_firewall_summary()
            matching = [f for f in audit_pve_firewall_config(txt, firewall_summary=fw_sum) if f.rule_id == rule_id]
            return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", "`cluster.fw` inbound policy hardened.")
        return "UNVERIFIABLE", "`pve-firewall` unavailable."

    if probe == "host_pve_tfa":
        pveum = _which("pveum")
        if not pveum:
            return "UNVERIFIABLE", "`pveum` unavailable."
        proc = subprocess.run([pveum, "user", "list", "--output-format", "json"], capture_output=True, text=True, timeout=8, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return "UNVERIFIABLE", "`pveum user list` failed."
        users = json.loads(proc.stdout)
        tfa_map: dict[str, list[Any]] = {}
        tok_map: dict[str, list[dict[str, Any]]] = {}
        for u in users:
            uid = str(u.get("userid") or "")
            if not uid:
                continue
            tp = subprocess.run([pveum, "user", "tfa", "list", uid, "--output-format", "json"], capture_output=True, text=True, timeout=5, check=False)
            tfa_map[uid] = json.loads(tp.stdout) if (tp.returncode == 0 and tp.stdout.strip()) else []
            kp = subprocess.run([pveum, "user", "token", "list", uid, "--output-format", "json"], capture_output=True, text=True, timeout=5, check=False)
            tok_map[uid] = json.loads(kp.stdout) if (kp.returncode == 0 and kp.stdout.strip()) else []
        all_pve = audit_pve_users_and_tokens(users, tfa_map, tok_map)
        target_tail = str(finding.get("artifact") or "").rsplit(":", 1)[-1]
        matching = [
            f
            for f in all_pve
            if f.rule_id == rule_id and (f.artifact == finding.get("artifact") or f.artifact.rsplit(":", 1)[-1] == target_tail)
        ]
        return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"`pveum` cleared `{rule_id}`.")

    if probe == "host_pve_cert":
        pvenode = _which("pvenode")
        if not pvenode:
            return "UNVERIFIABLE", "`pvenode` unavailable."
        proc = subprocess.run([pvenode, "cert", "info", "--output-format", "json"], capture_output=True, text=True, timeout=8, check=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            return "UNVERIFIABLE", "`pvenode cert info` failed."
        certs = json.loads(proc.stdout)
        matching = [f for f in audit_pve_certs(certs) if f.rule_id == rule_id]
        return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", "All Proxmox node certificates valid >= 30 days.")

    if probe == "host_pve_lxc_config":
        vmid = str(vt.get("vmid") or "").strip()
        if not vmid.isdigit():
            return "UNVERIFIABLE", "Missing valid numeric LXC VMID."
        pct_bin = _which("pct")
        if not pct_bin:
            return "UNVERIFIABLE", "`pct` unavailable."
        proc = subprocess.run([pct_bin, "config", vmid], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode != 0:
            return "UNVERIFIABLE", f"`pct config {vmid}` failed."
        matching = [f for f in audit_pct_configs({vmid: proc.stdout}) if f.rule_id == rule_id]
        return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"LXC `{vmid}` config cleared `{rule_id}`.")

    if probe == "lxc_guest":
        vmid = str(vt.get("vmid") or "").strip()
        if not vmid.isdigit():
            return "UNVERIFIABLE", "Missing valid numeric LXC VMID."
        pct_bin = _which("pct")
        if not pct_bin:
            return "UNVERIFIABLE", "`pct` unavailable."
        cfg_p = subprocess.run([pct_bin, "config", vmid], capture_output=True, text=True, timeout=5, check=False)
        has_fw = _has_lxc_nic_firewall(cfg_p.stdout) if cfg_p.returncode == 0 else False
        hostname = vmid
        for line in cfg_p.stdout.splitlines():
            if line.strip().startswith("hostname:"):
                hostname = line.strip().split(":", 1)[1].strip()
                break
        ex_p = subprocess.run([pct_bin, "exec", vmid, "--", "sh", "-c", _GUEST_SNAPSHOT_SH], capture_output=True, text=True, timeout=12, check=False)
        if ex_p.returncode != 0 or not ex_p.stdout:
            return "UNVERIFIABLE", f"`pct exec {vmid}` did not return guest snapshot (container stopped or unreachable)."
        sec = _parse_guest_snapshot_sections(ex_p.stdout)
        perms = [l for l in sec["__KAVACH_PERMS__"].splitlines() if l.strip()]
        fresh = audit_lxc_guest_snapshot(
            vmid=vmid,
            hostname=hostname,
            os_name=sec["__KAVACH_OS__"],
            sshd_t=sec["__KAVACH_SSHD__"],
            apt_sim=sec["__KAVACH_APT__"],
            ss_out=sec["__KAVACH_SS__"],
            loose_perms_lines=perms,
            has_nic_firewall=has_fw,
        )
        matching = [f for f in fresh if f.rule_id == rule_id and (f.artifact == finding.get("artifact") or not finding.get("artifact"))]
        if not matching:
            matching = [f for f in fresh if f.rule_id == rule_id]
        return ("STILL_OPEN", matching[0].message) if matching else ("RESOLVED", f"LXC `{vmid}` cleared `{rule_id}`.")

    return "UNVERIFIABLE", f"No live host probe implemented for `{probe}`."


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
    probe, vt = _infer_probe(finding)

    status = "UNVERIFIABLE"
    observed = str(finding.get("observed") or finding.get("message") or "")

    if probe in ("web_header", "web_tls"):
        target_url = url_override or str(vt.get("url") or finding.get("artifact") or "")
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
        pmeta = posture.get("metadata") or {}
        ws_root = target_override or str(
            (pmeta.get("agent_audit") or {}).get("target") or pmeta.get("target") or "."
        )
        fresh, _ = audit_agent_workspace(Path(ws_root))
        matching = [f for f in fresh if f.rule_id == rule_id and f.artifact == finding.get("artifact")]
        still_present = bool(matching)
        status = "STILL_OPEN" if still_present else "RESOLVED"
        observed = matching[0].message if matching else f"Re-scanned `{redact_text(ws_root)}`; `{rule_id}` cleared."

    elif probe.startswith(("host_", "lxc_")):
        if not allow_host_probes:
            return {
                "fingerprint": finding.get("fingerprint"),
                "rule": f"{tool}/{rule_id}",
                "status": "UNVERIFIABLE",
                "observed": "Live host/LXC verification disabled (start MCP with --allow-live-host-audit or use CLI `kavach verify`).",
                "expected": finding.get("expected", ""),
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            }
        status, observed = _probe_host_rule(probe, rule_id, finding, vt)

    return {
        "fingerprint": finding.get("fingerprint"),
        "rule": f"{tool}/{rule_id}",
        "artifact": redact_text(str(finding.get("artifact") or "")),
        "status": status,
        "observed": redact_text(observed),
        "expected": redact_text(str(finding.get("expected") or "")),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
    }


def verify_all_from_posture(
    posture: dict[str, Any],
    min_severity: str = "info",
    target_override: str | None = None,
    url_override: str | None = None,
    allow_host_probes: bool = True,
    max_workers: int = 6,
) -> dict[str, Any]:
    """Run parallel surgical verification across all matching findings in a posture report."""
    t0 = time.monotonic()
    min_rank = SEVERITY_RANK[normalize_severity(min_severity, default="info")]
    candidates = [
        f
        for f in posture.get("findings", [])
        if isinstance(f, dict)
        and f.get("fingerprint")
        and SEVERITY_RANK[normalize_severity(str(f.get("effective_severity") or "info"))] >= min_rank
    ]

    def _run_one(item: dict[str, Any]) -> dict[str, Any]:
        return verify_finding_from_posture(
            posture,
            str(item["fingerprint"]),
            target_override=target_override,
            url_override=url_override,
            allow_host_probes=allow_host_probes,
        )

    results: list[dict[str, Any]] = []
    if candidates:
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(candidates)))) as pool:
            results = list(pool.map(_run_one, candidates))

    resolved = sum(1 for r in results if r.get("status") == "RESOLVED")
    still_open = sum(1 for r in results if r.get("status") == "STILL_OPEN")
    unverifiable = sum(1 for r in results if r.get("status") == "UNVERIFIABLE")
    total = len(results)
    cov = round(((total - unverifiable) / total) * 100.0, 1) if total else 100.0

    return {
        "total": total,
        "resolved": resolved,
        "still_open": still_open,
        "unverifiable": unverifiable,
        "probe_coverage_pct": cov,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        "results": results,
    }
