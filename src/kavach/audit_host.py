"""Zero-dependency, strictly read-only Linux and conditional Proxmox VE host auditor."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import socket
import stat
import subprocess
from pathlib import Path
from typing import Any

from kavach.infra import detect_host_infra
from kavach.models import ExposureProfile, Finding
from kavach.redact import redact_text
from kavach.runner import capture_local_exposure

_SAFE_ROOT_LOGIN_MODES = frozenset(
    {"no", "prohibit-password", "without-password", "forced-commands-only"}
)

_SYSCTL_CHECKS: tuple[tuple[str, str, int, str, str], ...] = (
    ("net.ipv4.tcp_syncookies", "eq", 1, "medium", "Enable SYN cookies (`net.ipv4.tcp_syncookies = 1`)."),
    ("net.ipv4.conf.all.accept_redirects", "eq", 0, "low", "Disable ICMP redirects (`net.ipv4.conf.all.accept_redirects = 0`)."),
    ("net.ipv4.conf.all.send_redirects", "eq", 0, "low", "Disable ICMP redirect sending (`net.ipv4.conf.all.send_redirects = 0`)."),
    ("net.ipv4.conf.all.accept_source_route", "eq", 0, "medium", "Disable IP source routing (`net.ipv4.conf.all.accept_source_route = 0`)."),
    ("net.ipv6.conf.all.accept_redirects", "eq", 0, "low", "Disable IPv6 ICMP redirects (`net.ipv6.conf.all.accept_redirects = 0`)."),
    ("kernel.kptr_restrict", "ge", 1, "low", "Restrict kernel pointer exposure (`kernel.kptr_restrict >= 1`)."),
    ("kernel.dmesg_restrict", "eq", 1, "low", "Restrict unprivileged dmesg access (`kernel.dmesg_restrict = 1`)."),
    ("kernel.unprivileged_bpf_disabled", "ge", 1, "medium", "Restrict unprivileged eBPF (`kernel.unprivileged_bpf_disabled >= 1`)."),
    ("fs.protected_hardlinks", "eq", 1, "medium", "Protect hardlinks (`fs.protected_hardlinks = 1`)."),
    ("fs.protected_symlinks", "eq", 1, "medium", "Protect symlinks (`fs.protected_symlinks = 1`)."),
)


def _which_sbin(name: str) -> str | None:
    extra = "/usr/local/sbin:/usr/sbin:/sbin"
    base = os.environ.get("PATH", "")
    return shutil.which(name, path=f"{base}:{extra}" if base else extra)


def _run_cmd(cmd: list[str], timeout: int = 5) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def audit_sshd_text(sshd_t_output: str, host: str = "localhost") -> list[Finding]:
    """Evaluate effective `sshd -T` settings for weak auth/forwarding defaults."""
    cfg: dict[str, str] = {}
    for line in sshd_t_output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip().lower()

    if not cfg:
        return []

    findings: list[Finding] = []
    artifact = f"host:{redact_text(host)}:/etc/ssh/sshd_config"

    root_login = cfg.get("permitrootlogin", "")
    if root_login and root_login not in _SAFE_ROOT_LOGIN_MODES:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-PERMIT-ROOT-LOGIN",
                title="OpenSSH permits root password/unrestricted login",
                message=f"Effective `PermitRootLogin` is `{root_login}`.",
                category="host-hardening",
                raw_severity="high",
                artifact=artifact,
                remediation_hint="Set `PermitRootLogin prohibit-password` (or `no` if cluster sync is not required) and validate with `sshd -t`.",
                tags=["ssh", "openssh"],
            )
        )

    if cfg.get("passwordauthentication") == "yes":
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-PASSWORD-AUTH",
                title="OpenSSH PasswordAuthentication is enabled",
                message="Effective `PasswordAuthentication` is `yes`.",
                category="host-hardening",
                raw_severity="high",
                artifact=artifact,
                remediation_hint="Disable password auth (`PasswordAuthentication no`) after verifying Ed25519/RSA key login.",
                tags=["ssh", "auth"],
            )
        )

    if cfg.get("kbdinteractiveauthentication") == "yes":
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-KBD-INTERACTIVE",
                title="OpenSSH KbdInteractiveAuthentication is enabled",
                message="Effective `KbdInteractiveAuthentication` is `yes`.",
                category="host-hardening",
                raw_severity="medium",
                artifact=artifact,
                remediation_hint="Set `KbdInteractiveAuthentication no` unless hardware MFA PAM requires it.",
                tags=["ssh", "auth"],
            )
        )

    if cfg.get("permitemptypasswords") == "yes":
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-EMPTY-PASSWORDS",
                title="OpenSSH PermitEmptyPasswords is enabled",
                message="Effective `PermitEmptyPasswords` is `yes`.",
                category="host-hardening",
                raw_severity="critical",
                artifact=artifact,
                remediation_hint="Set `PermitEmptyPasswords no` immediately.",
                tags=["ssh", "auth"],
            )
        )

    try:
        max_tries = int(cfg.get("maxauthtries", "0"))
    except ValueError:
        max_tries = 0
    if max_tries > 4:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-MAX-AUTH-TRIES",
                title="OpenSSH MaxAuthTries exceeds baseline",
                message=f"Effective `MaxAuthTries` is `{max_tries}` (recommended <= 4).",
                category="host-hardening",
                raw_severity="low",
                artifact=artifact,
                remediation_hint="Set `MaxAuthTries 3` or `4` in `/etc/ssh/sshd_config.d/99-hardening.conf`.",
                tags=["ssh"],
            )
        )

    if cfg.get("x11forwarding") == "yes":
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-X11-FORWARDING",
                title="OpenSSH X11Forwarding is enabled",
                message="Effective `X11Forwarding` is `yes` on server host.",
                category="host-hardening",
                raw_severity="low",
                artifact=artifact,
                remediation_hint="Set `X11Forwarding no` on headless servers.",
                tags=["ssh"],
            )
        )

    if cfg.get("gatewayports") == "yes":
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="SSH-GATEWAY-PORTS",
                title="OpenSSH GatewayPorts allows wildcard remote port binds",
                message="Effective `GatewayPorts` is `yes`.",
                category="host-hardening",
                raw_severity="medium",
                artifact=artifact,
                remediation_hint="Set `GatewayPorts no` to restrict forwarded ports to loopback.",
                tags=["ssh", "exposure"],
            )
        )

    return findings


def audit_sysctl_map(values: dict[str, str], host: str = "localhost") -> list[Finding]:
    """Evaluate kernel sysctl hardening parameters (skipping multi-homed rp_filter traps)."""
    findings: list[Finding] = []
    artifact = f"host:{redact_text(host)}:/etc/sysctl.d/"

    for key, op, target, sev, hint in _SYSCTL_CHECKS:
        raw_val = values.get(key)
        if raw_val is None:
            continue
        try:
            num = int(str(raw_val).strip().split()[0])
        except ValueError:
            continue
        passed = (num == target) if op == "eq" else (num >= target)
        if not passed:
            findings.append(
                Finding(
                    tool="kavach-host",
                    rule_id=f"SYSCTL-{key.upper().replace('.', '-')}",
                    title=f"Kernel sysctl `{key}` below hardening baseline",
                    message=f"Observed `{key}={num}` (expected {op} {target}).",
                    category="host-hardening",
                    raw_severity=sev,
                    artifact=artifact,
                    remediation_hint=hint,
                    tags=["sysctl", "kernel"],
                )
            )
    return findings


def audit_pveproxy_text(text: str, host: str = "localhost") -> list[Finding]:
    """Audit `/etc/default/pveproxy` for exposure and the `POLICY=deny` lockout trap."""
    cfg: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        cfg[k.strip().upper()] = v.strip().strip("\"'")

    findings: list[Finding] = []
    artifact = f"host:{redact_text(host)}:/etc/default/pveproxy"
    policy = cfg.get("POLICY", "").lower()
    deny_from = cfg.get("DENY_FROM", "").lower()
    allow_from = cfg.get("ALLOW_FROM", "")
    listen_ip = cfg.get("LISTEN_IP", "")

    if policy == "deny" and deny_from == "all":
        findings.append(
            Finding(
                tool="kavach-proxmox",
                rule_id="PVE-PROXY-POLICY-TRAP",
                title="Proxmox pveproxy POLICY=deny with DENY_FROM=all blocks all traffic",
                message="Per pveproxy(8), matching ALLOW_FROM and DENY_FROM='all' under POLICY='deny' denies access.",
                category="host-hardening",
                raw_severity="high",
                artifact=artifact,
                remediation_hint="Set `ALLOW_FROM=\"<trusted-cidrs>\"`, `DENY_FROM=\"all\"`, `POLICY=\"allow\"`.",
                tags=["proxmox", "pveproxy"],
            )
        )

    if not allow_from and not listen_ip:
        findings.append(
            Finding(
                tool="kavach-proxmox",
                rule_id="PVE-PROXY-UNRESTRICTED",
                title="Proxmox web UI (:8006) has no ALLOW_FROM or LISTEN_IP restriction",
                message="`/etc/default/pveproxy` does not restrict `LISTEN_IP` or `ALLOW_FROM`.",
                category="host-hardening",
                raw_severity="medium",
                artifact=artifact,
                remediation_hint="Restrict `LISTEN_IP` to management/VPN interface or set `ALLOW_FROM` + `POLICY=\"allow\"`.",
                tags=["proxmox", "pveproxy", "exposure"],
            )
        )

    return findings


def audit_pct_configs(configs: dict[str, str], host: str = "localhost") -> list[Finding]:
    """Flag privileged Proxmox LXC guests (`unprivileged: 0` or missing `unprivileged: 1`)."""
    findings: list[Finding] = []
    for vmid, cfg_text in sorted(configs.items()):
        unpriv_val = ""
        hostname_val = vmid
        for line in cfg_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("unprivileged:"):
                unpriv_val = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("hostname:"):
                hostname_val = stripped.split(":", 1)[1].strip()
        if unpriv_val != "1":
            findings.append(
                Finding(
                    tool="kavach-proxmox",
                    rule_id="PVE-LXC-PRIVILEGED",
                    title=f"Proxmox LXC {vmid} ({redact_text(hostname_val)}) runs privileged",
                    message=f"Container `{vmid}` lacks `unprivileged: 1` (observed `{unpriv_val or 'unset'}`).",
                    category="host-hardening",
                    raw_severity="medium",
                    artifact=f"host:{redact_text(host)}:pct/{vmid}",
                    remediation_hint="Prefer unprivileged LXC (`unprivileged: 1`) for workloads handling untrusted input.",
                    tags=["proxmox", "lxc", "isolation"],
                )
            )
    return findings


def audit_apt_upgrades(sim_output: str, host: str = "localhost") -> tuple[list[Finding], dict[str, int]]:
    """Parse `apt-get -s upgrade` dry-run output for pending and security-tagged updates."""
    inst_lines = [line.strip() for line in sim_output.splitlines() if line.strip().startswith("Inst ")]
    total = len(inst_lines)
    security = sum(1 for line in inst_lines if "security" in line.lower())
    stats = {"apt_pending_total": total, "apt_pending_security": security}
    findings: list[Finding] = []
    resolved = redact_text(host)

    if security > 0:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="PATCH-PENDING-SECURITY",
                title=f"{security} pending security-origin package upgrade(s)",
                message=f"`apt-get -s upgrade` shows {security} security-tagged upgrade(s) ({total} total; depends on local apt cache freshness).",
                category="host-hardening",
                raw_severity="high",
                artifact=f"host:{resolved}:apt",
                remediation_hint="Run `apt-get update && apt-get upgrade` in a maintenance window and verify reboot needs.",
                tags=["patching", "apt"],
            )
        )
    elif total >= 25:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="PATCH-PENDING-UPDATES",
                title=f"{total} pending package upgrade(s) in apt cache",
                message=f"`apt-get -s upgrade` shows {total} non-security package upgrade(s) pending.",
                category="host-hardening",
                raw_severity="low",
                artifact=f"host:{resolved}:apt",
                remediation_hint="Review pending upgrades and verify `apt-daily-upgrade.timer`.",
                tags=["patching", "apt"],
            )
        )
    return findings, stats


def audit_auditctl_rules(output: str, returncode: int, host: str = "localhost") -> tuple[list[Finding], int]:
    """Evaluate `auditctl -l` output only when returncode == 0 (skips gracefully if non-root)."""
    if returncode != 0:
        return [], -1
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines or any("no rules" in line.lower() for line in lines):
        return [
            Finding(
                tool="kavach-host",
                rule_id="RT-AUDITD-NO-RULES",
                title="Linux auditd is active without active watch/syscall rules",
                message="`auditctl -l` returned `No rules`.",
                category="runtime-defense",
                raw_severity="medium",
                artifact=f"host:{redact_text(host)}:/etc/audit/rules.d/",
                remediation_hint="Add watches for identity, sudoers, SSH, and firewall configs with disk-full safeguards.",
                tags=["auditd", "runtime-defense"],
            )
        ], 0
    rule_count = sum(1 for line in lines if line.startswith(("-w ", "-a ")))
    return [], rule_count


def _check_file_mode(path: Path, max_mode: int, rule_id: str, host: str) -> Finding | None:
    try:
        st = path.stat()
    except OSError:
        return None
    actual_mode = stat.S_IMODE(st.st_mode)
    if (actual_mode & ~max_mode) != 0:
        return Finding(
            tool="kavach-host",
            rule_id=rule_id,
            title=f"Over-permissive file mode on {path.name}",
            message=f"File `{path}` has mode `{oct(actual_mode)}` (expected <= `{oct(max_mode)}`).",
            category="host-hardening",
            raw_severity="high",
            artifact=f"host:{redact_text(host)}:{path}",
            remediation_hint=f"Tighten permissions with `chmod {oct(max_mode)[2:]} {path}`.",
            tags=["permissions"],
        )
    return None


def collect_host_findings(
    host: str | None = None,
    include_udp: bool = False,
) -> tuple[list[Finding], ExposureProfile, dict[str, Any]]:
    """Run strictly read-only Linux + conditional Proxmox VE audit checks on this host."""
    resolved_host = redact_text(host or socket.gethostname() or "localhost")
    exposure = capture_local_exposure(host=resolved_host, include_udp=include_udp)
    findings: list[Finding] = []
    host_meta: dict[str, Any] = {
        "firewall_summary": exposure.firewall_summary,
        "proxmox_detected": False,
    }

    # 1. Firewall & IPv4/IPv6 parity
    fw = exposure.firewall_summary
    if fw:
        if not fw.get("ipv4_protected") and not fw.get("ipv6_protected"):
            findings.append(
                Finding(
                    tool="kavach-host",
                    rule_id="FIRE-NO-HOST-FIREWALL",
                    title="No active default-drop inbound host firewall detected",
                    message="Neither nftables input drop/reject, pve-firewall, ufw, nor iptables INPUT DROP/REJECT was detected.",
                    category="host-hardening",
                    raw_severity="high",
                    artifact=f"host:{resolved_host}:firewall",
                    remediation_hint="Configure default-drop inbound firewall rules (nftables inet or pve-firewall) after allowlisting admin CIDRs.",
                    tags=["firewall", "exposure"],
                )
            )
        elif fw.get("ipv6_parity_gap"):
            findings.append(
                Finding(
                    tool="kavach-host",
                    rule_id="FIRE-IPV6-PARITY-GAP",
                    title="IPv6 inbound firewall parity gap detected",
                    message="IPv4 input filtering is active, but IPv6 lacks an input drop/reject policy.",
                    category="host-hardening",
                    raw_severity="high",
                    artifact=f"host:{resolved_host}:ip6tables",
                    remediation_hint="Use `inet` nftables family or mirror IPv4 drop rules in `ip6tables`.",
                    tags=["firewall", "ipv6"],
                )
            )

    # 2. Effective OpenSSH configuration
    sshd_bin = _which_sbin("sshd")
    if sshd_bin:
        rc, out = _run_cmd([sshd_bin, "-T"])
        if rc == 0 and out:
            findings.extend(audit_sshd_text(out, host=resolved_host))

    # 3. Kernel sysctl parameters
    sysctl_bin = _which_sbin("sysctl")
    if sysctl_bin:
        keys = [item[0] for item in _SYSCTL_CHECKS]
        rc, out = _run_cmd([sysctl_bin, "-n", *keys])
        if rc == 0 and out:
            lines = out.splitlines()
            if len(lines) == len(keys):
                findings.extend(audit_sysctl_map(dict(zip(keys, lines)), host=resolved_host))

    # 4. Identity & core file permissions (never inspect hashes or key contents)
    passwd_path = Path("/etc/passwd")
    if passwd_path.is_file():
        try:
            uid0_users = [
                line.split(":", 1)[0]
                for line in passwd_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line and not line.startswith("#") and len(line.split(":")) >= 3 and line.split(":")[2] == "0"
            ]
            non_root_uid0 = [u for u in uid0_users if u != "root"]
            if non_root_uid0:
                findings.append(
                    Finding(
                        tool="kavach-host",
                        rule_id="AUTH-EXTRA-UID0",
                        title="Non-root UID 0 accounts present in /etc/passwd",
                        message=f"UID 0 assigned to additional account(s): {', '.join(non_root_uid0)}.",
                        category="host-hardening",
                        raw_severity="critical",
                        artifact=f"host:{resolved_host}:/etc/passwd",
                        remediation_hint="Remove or reassign UID 0 from non-root accounts and use scoped `sudo`.",
                        tags=["identity"],
                    )
                )
        except OSError:
            pass

    for path, max_mode, rid in (
        (Path("/etc/shadow"), 0o640, "FILE-SHADOW-MODE"),
        (Path("/etc/ssh/sshd_config"), 0o600, "FILE-SSHD-CONFIG-MODE"),
    ):
        found = _check_file_mode(path, max_mode, rid, resolved_host)
        if found:
            findings.append(found)

    ssh_dir = Path("/etc/ssh")
    if ssh_dir.is_dir():
        for key_file in sorted(ssh_dir.glob("ssh_host_*_key")):
            found = _check_file_mode(key_file, 0o600, "FILE-SSH-HOSTKEY-MODE", resolved_host)
            if found:
                findings.append(found)

    # 5. Patch lifecycle & runtime defense posture
    apt_bin = _which_sbin("apt-get")
    if apt_bin:
        rc, out = _run_cmd([apt_bin, "-s", "upgrade"], timeout=10)
        if rc == 0 and out:
            apt_findings, apt_stats = audit_apt_upgrades(out, host=resolved_host)
            findings.extend(apt_findings)
            host_meta.update(apt_stats)

    if Path("/var/run/reboot-required").exists():
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="PATCH-REBOOT-REQUIRED",
                title="Host requires reboot to apply kernel/security updates",
                message="`/var/run/reboot-required` is present on host.",
                category="host-hardening",
                raw_severity="medium",
                artifact=f"host:{resolved_host}:kernel",
                remediation_hint="Schedule a maintenance window reboot and verify running kernel with `uname -r`.",
                tags=["patching"],
            )
        )

    if not Path("/var/log/journal").is_dir():
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="LOG-VOLATILE-JOURNALD",
                title="Persistent systemd journal directory not present",
                message="`/var/log/journal` missing; logs may not survive reboot.",
                category="runtime-defense",
                raw_severity="low",
                artifact=f"host:{resolved_host}:/etc/systemd/journald.conf",
                remediation_hint="Set `Storage=persistent` in `/etc/systemd/journald.conf` and restart `systemd-journald`.",
                tags=["logging", "journald"],
            )
        )

    has_bruteforce = bool(_which_sbin("fail2ban-client") or _which_sbin("cscli") or _which_sbin("sshguard"))
    if not has_bruteforce:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="RT-NO-BRUTEFORCE-GUARD",
                title="No brute-force IPS (CrowdSec / fail2ban / sshguard) detected",
                message="Neither `cscli`, `fail2ban-client`, nor `sshguard` found on PATH.",
                category="runtime-defense",
                raw_severity="medium",
                artifact=f"host:{resolved_host}:runtime",
                remediation_hint="Deploy CrowdSec (observe-first with admin allowlists) or fail2ban with nftables banaction.",
                tags=["runtime-defense"],
            )
        )

    auditctl_bin = _which_sbin("auditctl")
    if auditctl_bin:
        rc, out = _run_cmd([auditctl_bin, "-l"])
        actl_findings, rule_count = audit_auditctl_rules(out, rc, host=resolved_host)
        findings.extend(actl_findings)
        if rule_count >= 0:
            host_meta["auditctl_rules_count"] = rule_count

    has_fim_or_edr = bool(_which_sbin("aide") or _which_sbin("falco") or auditctl_bin)
    if not has_fim_or_edr:
        findings.append(
            Finding(
                tool="kavach-host",
                rule_id="RT-NO-FIM-AUDITD",
                title="No file integrity or kernel audit daemon (AIDE / auditd / Falco) detected",
                message="Neither `aide`, `auditctl`, nor `falco` found on host.",
                category="runtime-defense",
                raw_severity="low",
                artifact=f"host:{resolved_host}:runtime",
                remediation_hint="Enable `auditd` (with disk-full safeguards) or AIDE baseline integrity checks.",
                tags=["runtime-defense", "fim"],
            )
        )

    # 6. Conditional Proxmox VE module
    if _which_sbin("pveversion"):
        host_meta["proxmox_detected"] = True
        pveproxy_file = Path("/etc/default/pveproxy")
        if pveproxy_file.is_file():
            try:
                findings.extend(
                    audit_pveproxy_text(pveproxy_file.read_text(encoding="utf-8", errors="replace"), host=resolved_host)
                )
            except OSError:
                pass
        else:
            findings.extend(audit_pveproxy_text("", host=resolved_host))

        pve_fw_bin = _which_sbin("pve-firewall")
        if pve_fw_bin:
            rc, out = _run_cmd([pve_fw_bin, "status"])
            if rc == 0 and "running" not in out.lower():
                findings.append(
                    Finding(
                        tool="kavach-proxmox",
                        rule_id="PVE-FIREWALL-DISABLED",
                        title="Proxmox cluster/host firewall is not running",
                        message=f"`pve-firewall status` reported: {out.strip() or 'disabled'}",
                        category="host-hardening",
                        raw_severity="high",
                        artifact=f"host:{resolved_host}:/etc/pve/firewall/",
                        remediation_hint="Allow management port 8006 + SSH 22 in `cluster.fw` before enabling `pve-firewall`.",
                        tags=["proxmox", "firewall"],
                    )
                )

        pct_bin = _which_sbin("pct")
        if pct_bin:
            rc, list_out = _run_cmd([pct_bin, "list"])
            if rc == 0 and list_out:
                vmids = [row.split()[0] for row in list_out.splitlines()[1:] if row.split() and row.split()[0].isdigit()]
                pct_configs: dict[str, str] = {}
                if vmids:
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        futs = {vmid: pool.submit(_run_cmd, [pct_bin, "config", vmid]) for vmid in vmids}
                        for vmid, fut in futs.items():
                            c_rc, c_out = fut.result()
                            if c_rc == 0 and c_out:
                                pct_configs[vmid] = c_out
                findings.extend(audit_pct_configs(pct_configs, host=resolved_host))

    os_rel = ""
    os_rel_p = Path("/etc/os-release")
    if os_rel_p.is_file():
        try:
            os_rel = os_rel_p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    host_meta["host_infra"] = detect_host_infra(
        os_release=os_rel,
        proxmox_detected=bool(host_meta.get("proxmox_detected")),
        firewall_summary=exposure.firewall_summary,
        listening_processes=[e.process for e in exposure.entries if e.process],
    )

    return findings, exposure, host_meta
