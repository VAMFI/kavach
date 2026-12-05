"""Zero-dependency, strictly read-only Linux and conditional Proxmox VE host auditor."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

from kavach.adapters.exposure import parse_pve_cluster_fw, parse_ss_output
from kavach.infra import detect_host_infra
from kavach.models import ExposureProfile, Finding
from kavach.redact import redact_text
from kavach.runner import capture_local_exposure

_SAFE_ROOT_LOGIN_MODES = frozenset(
    {"no", "prohibit-password", "without-password", "forced-commands-only"}
)

_SECRET_SKIP_SUFFIXES = (".example", ".sample", ".template", ".dist", ".pub", ".crt", ".cer", ".bak")
_SECRET_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"})
_NIC_LINE_RE = re.compile(r"^(net\d+):\s*(.+)$", re.IGNORECASE)
_SUDOERS_NOPASSWD_ALL_RE = re.compile(r"\bNOPASSWD\s*:\s*.*\bALL\b")
_ALWAYS_FLAG_WILDCARD_PORTS = frozenset({2019, 3306, 5432, 6379, 9090, 9100, 9200, 11434, 20241, 27017})
_EXPECTED_SERVICE_PORTS = frozenset({22, 53, 80, 443})
_ACTIVE_TFA_TYPES = frozenset({"totp", "webauthn", "yubico", "u2f"})
_PVEUM_TFA_LINE_RE = re.compile(r"^(totp|webauthn|yubico|u2f|recovery)\s*:\s*(\S+)", re.IGNORECASE)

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
    """Flag privileged Proxmox LXC guests and guest NICs lacking `firewall=1`."""
    findings: list[Finding] = []
    resolved = redact_text(host)
    for vmid, cfg_text in sorted(configs.items()):
        unpriv_val = ""
        hostname_val = vmid
        unprotected_nics: list[str] = []
        for line in cfg_text.splitlines():
            stripped = line.strip()
            if stripped.startswith("unprivileged:"):
                unpriv_val = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("hostname:"):
                hostname_val = stripped.split(":", 1)[1].strip()
            else:
                nic_m = _NIC_LINE_RE.match(stripped)
                if nic_m:
                    nic_name, nic_val = nic_m.group(1), nic_m.group(2)
                    tokens = {part.strip().lower() for part in nic_val.split(",")}
                    if "firewall=1" not in tokens:
                        unprotected_nics.append(nic_name)

        safe_name = redact_text(hostname_val)
        if unpriv_val != "1":
            findings.append(
                Finding(
                    tool="kavach-proxmox",
                    rule_id="PVE-LXC-PRIVILEGED",
                    title=f"Proxmox LXC {vmid} ({safe_name}) runs privileged",
                    message=f"Container `{vmid}` lacks `unprivileged: 1` (observed `{unpriv_val or 'unset'}`).",
                    category="host-hardening",
                    raw_severity="medium",
                    artifact=f"host:{resolved}:pct/{vmid}",
                    remediation_hint="Prefer unprivileged LXC (`unprivileged: 1`) for workloads handling untrusted input.",
                    tags=["proxmox", "lxc", "isolation"],
                    verify_target={"probe": "host_pve_lxc_config", "vmid": vmid},
                )
            )
        if unprotected_nics:
            nics_s = ", ".join(unprotected_nics)
            findings.append(
                Finding(
                    tool="kavach-proxmox",
                    rule_id="PVE-LXC-NO-FIREWALL",
                    title=f"Proxmox LXC {vmid} ({safe_name}) lacks `firewall=1` on {nics_s}",
                    message=f"Container `{vmid}` network interface(s) ({nics_s}) omit `firewall=1`, bypassing Proxmox guest isolation.",
                    category="host-hardening",
                    raw_severity="medium",
                    artifact=f"host:{resolved}:pct/{vmid}",
                    remediation_hint=(
                        f"Create `/etc/pve/firewall/{vmid}.fw` with scoped inbound rules first, then enable `firewall=1` on `{nics_s}`."
                    ),
                    tags=["proxmox", "lxc", "firewall"],
                    verify_target={"probe": "host_pve_lxc_config", "vmid": vmid},
                )
            )
    return findings


def audit_pve_firewall_config(
    cluster_fw_text: str,
    firewall_summary: dict[str, Any] | None = None,
    host: str = "localhost",
) -> list[Finding]:
    """Flag Proxmox cluster firewall when `policy_in` defaults to ACCEPT."""
    if not cluster_fw_text.strip():
        return []
    parsed = parse_pve_cluster_fw(cluster_fw_text)
    if not parsed.get("enable") or parsed.get("policy_in") != "ACCEPT":
        return []

    fw = firewall_summary or {}
    other_drop = bool(fw.get("ipv4_protected") and fw.get("ipv6_protected"))
    sev = "medium" if other_drop else "high"
    resolved = redact_text(host)
    return [
        Finding(
            tool="kavach-proxmox",
            rule_id="PVE-FIREWALL-OPEN-POLICY",
            title="Proxmox cluster firewall has `policy_in: ACCEPT`",
            message=(
                "`/etc/pve/firewall/cluster.fw` enables `pve-firewall` with `policy_in: ACCEPT`"
                + (" (compensated by nftables host input drops)." if other_drop else " with no default inbound drop.")
            ),
            category="host-hardening",
            raw_severity=sev,
            artifact=f"host:{resolved}:/etc/pve/firewall/cluster.fw",
            remediation_hint=(
                "Keep explicit anti-lockout IN ACCEPT rules for SSH (22) and UI (8006) from trusted admin CIDRs, "
                "set `policy_in: DROP` in `cluster.fw` (or `host.fw`), and validate with `pve-firewall compile`."
            ),
            tags=["proxmox", "firewall"],
            verify_target={"probe": "host_pve_firewall"},
        )
    ]


def _has_active_tfa(entries: list[Any]) -> bool:
    """Return True if at least one enabled active 2FA factor (excluding recovery-only) exists."""
    for item in entries:
        if isinstance(item, dict):
            if item.get("enable") in (False, 0, "0"):
                continue
            kind = str(item.get("type") or "").strip().lower()
            if not kind or kind in _ACTIVE_TFA_TYPES:
                return True
        elif item and str(item).strip().lower() != "recovery":
            return True
    return False


def parse_pve_tfa_list(
    pvesh_json: str = "",
    pveum_text: str = "",
    userid: str = "",
) -> dict[str, list[dict[str, Any]]]:
    """Parse Proxmox TFA factors from `pvesh get /access/tfa --output-format json` or `pveum user tfa list`."""
    result: dict[str, list[dict[str, Any]]] = {}
    if pvesh_json.strip():
        try:
            parsed = json.loads(pvesh_json)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                if "entries" in item or "userid" in item:
                    uid = str(item.get("userid") or userid).strip()
                    if not uid:
                        continue
                    bucket = result.setdefault(uid, [])
                    for entry in item.get("entries") or []:
                        if isinstance(entry, dict) and entry.get("enable") not in (False, 0, "0"):
                            bucket.append(entry)
                elif userid and item.get("enable") not in (False, 0, "0"):
                    result.setdefault(userid, []).append(item)

    if pveum_text.strip() and userid:
        bucket = result.setdefault(userid, [])
        for raw_line in pveum_text.splitlines():
            if not raw_line.strip() or raw_line.startswith((" ", "\t")):
                continue
            match = _PVEUM_TFA_LINE_RE.match(raw_line.strip())
            if match:
                bucket.append({"type": match.group(1).lower(), "id": match.group(2).strip()})
    return result


def collect_pve_tfa_map(
    users: list[dict[str, Any]],
    *,
    pvesh_bin: str | None = None,
    pveum_bin: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Collect Proxmox user TFA entries via `pvesh` JSON first, falling back to plain-text `pveum`."""
    if pvesh_bin:
        rc, out = _run_cmd([pvesh_bin, "get", "/access/tfa", "--output-format", "json"], timeout=8)
        if rc == 0 and out.strip():
            try:
                parsed = json.loads(out)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list):
                return parse_pve_tfa_list(pvesh_json=out)

    tfa_map: dict[str, list[dict[str, Any]]] = {}
    if not pveum_bin:
        return tfa_map
    for user in users:
        if not isinstance(user, dict):
            continue
        uid = str(user.get("userid") or "").strip()
        if not uid:
            continue
        trc, tout = _run_cmd([pveum_bin, "user", "tfa", "list", uid], timeout=5)
        if trc == 0 and tout.strip():
            tfa_map.update(parse_pve_tfa_list(pveum_text=tout, userid=uid))
    return tfa_map


def audit_pve_users_and_tokens(
    users: list[dict[str, Any]],
    tfa_map: dict[str, list[Any]],
    tokens_map: dict[str, list[dict[str, Any]]],
    host: str = "localhost",
    now_ts: float | None = None,
) -> list[Finding]:
    """Audit enabled Proxmox users for missing TFA and API tokens for privsep/expiry hygiene."""
    findings: list[Finding] = []
    resolved = redact_text(host)
    now = now_ts if now_ts is not None else time.time()

    for user in users:
        if not isinstance(user, dict):
            continue
        uid = str(user.get("userid") or "").strip()
        if not uid or user.get("enable") in (0, False, "0"):
            continue
        exp = user.get("expire") or 0
        if isinstance(exp, (int, float)) and exp > 0 and exp < now:
            continue
        if uid.endswith(("@pam", "@pve")) and not _has_active_tfa(tfa_map.get(uid) or []):
            findings.append(
                Finding(
                    tool="kavach-proxmox",
                    rule_id="PVE-USER-NO-TFA",
                    title=f"Proxmox privileged user `{redact_text(uid)}` lacks Two-Factor Authentication",
                    message=f"Enabled Proxmox account `{redact_text(uid)}` has no enrolled TOTP/WebAuthn TFA factor.",
                    category="host-hardening",
                    raw_severity="high",
                    artifact=f"host:{resolved}:pveum/{redact_text(uid)}",
                    remediation_hint=f"Enroll TOTP or hardware WebAuthn TFA for `{uid}` via Proxmox UI (`Datacenter -> Permissions -> Two Factor`) and store recovery keys offline.",
                    tags=["proxmox", "identity", "tfa"],
                    verify_target={"probe": "host_pve_tfa"},
                )
            )

    for uid, toks in sorted(tokens_map.items()):
        for tok in toks or []:
            if not isinstance(tok, dict):
                continue
            tid = redact_text(str(tok.get("tokenid") or tok.get("id") or "token"))
            tok_ref = f"{redact_text(uid)}!{tid}"
            if tok.get("privsep") in (0, False, "0"):
                findings.append(
                    Finding(
                        tool="kavach-proxmox",
                        rule_id="PVE-TOKEN-PRIVSEP-DISABLED",
                        title=f"Proxmox API token `{tok_ref}` disables privilege separation",
                        message=f"API token `{tok_ref}` has `privsep=0`, inheriting full user ACLs.",
                        category="host-hardening",
                        raw_severity="high",
                        artifact=f"host:{resolved}:pveum/{tok_ref}",
                        remediation_hint="Recreate or update token with `--privsep 1` and assign least-privilege ACLs.",
                        tags=["proxmox", "identity", "api-token"],
                        verify_target={"probe": "host_pve_tfa"},
                    )
                )
            if tok.get("expire", 0) in (0, None, "0"):
                findings.append(
                    Finding(
                        tool="kavach-proxmox",
                        rule_id="PVE-TOKEN-NO-EXPIRY",
                        title=f"Proxmox API token `{tok_ref}` has no expiration timestamp",
                        message=f"API token `{tok_ref}` is configured with `expire=0` (non-expiring).",
                        category="host-hardening",
                        raw_severity="low",
                        artifact=f"host:{resolved}:pveum/{tok_ref}",
                        remediation_hint="Set a finite expiration timestamp (`pveum user token modify ... --expire <unix-ts>`).",
                        tags=["proxmox", "identity", "api-token"],
                        verify_target={"probe": "host_pve_tfa"},
                    )
                )
    return findings


def audit_pve_certs(
    certs: list[dict[str, Any]],
    host: str = "localhost",
    now_ts: float | None = None,
) -> list[Finding]:
    """Flag expiring Proxmox TLS node certificates (`pvenode cert info`)."""
    findings: list[Finding] = []
    resolved = redact_text(host)
    now = now_ts if now_ts is not None else time.time()

    for cert in certs:
        if not isinstance(cert, dict):
            continue
        fname = redact_text(str(cert.get("filename") or "cert.pem"))
        notafter = cert.get("notafter")
        if not isinstance(notafter, (int, float)):
            continue
        days_rem = int((float(notafter) - now) // 86400)
        if days_rem >= 30:
            continue
        sev = "critical" if days_rem < 0 else ("high" if days_rem < 7 else "medium")
        state = f"expired {abs(days_rem)} day(s) ago" if days_rem < 0 else f"expires in {days_rem} day(s)"
        findings.append(
            Finding(
                tool="kavach-proxmox",
                rule_id="PVE-CERT-EXPIRING",
                title=f"Proxmox certificate `{fname}` {state}",
                message=f"Proxmox node certificate `{fname}` {state}.",
                category="tls-http",
                raw_severity=sev,
                exposure_tier="lan-vpn",
                artifact=f"host:{resolved}:pve/cert/{fname}",
                remediation_hint="Renew Proxmox node TLS certificate (`pvenode acme cert renew` or `pvecm updatecerts`) cleanly.",
                tags=["proxmox", "tls", "certificate"],
                verify_target={"probe": "host_pve_cert"},
            )
        )
    return findings


def audit_sudoers_text(text: str, source_path: str = "/etc/sudoers", host: str = "localhost") -> list[Finding]:
    """Flag wildcard `NOPASSWD: ... ALL` rules in sudoers configurations."""
    findings: list[Finding] = []
    resolved = redact_text(host)
    clean_src = redact_text(source_path)
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _SUDOERS_NOPASSWD_ALL_RE.search(line):
            findings.append(
                Finding(
                    tool="kavach-host",
                    rule_id="AUTH-SUDOERS-NOPASSWD-ALL",
                    title=f"Unrestricted `NOPASSWD` sudo rule in {Path(source_path).name}",
                    message=f"`{clean_src}:{idx}` grants passwordless `ALL` command privileges.",
                    category="host-hardening",
                    raw_severity="high",
                    artifact=f"host:{resolved}:{clean_src}",
                    line=idx,
                    remediation_hint="Scope sudoers `NOPASSWD` entries to exact read-only binaries or require authentication.",
                    tags=["identity", "sudoers"],
                    verify_target={"probe": "host_sudoers"},
                )
            )
            break
    return findings


def _is_secret_filename(name: str) -> bool:
    low = name.lower()
    if low.endswith(_SECRET_SKIP_SUFFIXES):
        return False
    return low == ".env" or low.startswith(".env.") or low.endswith((".key", ".pem"))


def scan_loose_secret_file_modes(
    search_roots: list[Path],
    host: str = "localhost",
    max_depth: int = 3,
) -> list[Finding]:
    """Check secret file metadata permissions (never reads file contents)."""
    findings: list[Finding] = []
    resolved = redact_text(host)
    for root in search_roots:
        if not root.is_dir():
            continue
        base_depth = len(root.parts)
        for cur_dir, dirs, files in os.walk(root, topdown=True, followlinks=False):
            cur_p = Path(cur_dir)
            dirs[:] = [d for d in dirs if d not in _SECRET_SKIP_DIRS]
            if len(cur_p.parts) - base_depth >= max_depth:
                dirs[:] = []
            for fname in sorted(files):
                if not _is_secret_filename(fname):
                    continue
                fp = cur_p / fname
                try:
                    if fp.is_symlink():
                        continue
                    mode = stat.S_IMODE(fp.stat().st_mode)
                except OSError:
                    continue
                if (mode & 0o077) != 0:
                    clean_path = redact_text(str(fp))
                    findings.append(
                        Finding(
                            tool="kavach-host",
                            rule_id="FILE-SECRET-PERMS",
                            title=f"Over-permissive secret file mode ({oct(mode)[2:]}) on {fname}",
                            message=f"File `{clean_path}` has mode `{oct(mode)}` (expected `<= 0o600`).",
                            category="host-hardening",
                            raw_severity="high",
                            artifact=f"host:{resolved}:{clean_path}",
                            remediation_hint=f"Restrict permissions to owner-only (`chmod 600 {clean_path}`).",
                            tags=["permissions", "secrets-hygiene"],
                            verify_target={"probe": "host_file_mode", "path": str(fp)},
                        )
                    )
                    if len(findings) >= 25:
                        return findings
    return findings


def audit_lxc_guest_snapshot(
    vmid: str,
    hostname: str,
    os_name: str,
    sshd_t: str,
    apt_sim: str,
    ss_out: str,
    loose_perms_lines: list[str],
    has_nic_firewall: bool = False,
    host: str = "localhost",
) -> list[Finding]:
    """Evaluate a strictly read-only Proxmox LXC guest snapshot without mutating the guest."""
    findings: list[Finding] = []
    safe_name = redact_text(hostname or vmid)
    infra = f"{redact_text(os_name or 'Linux')} (proxmox-lxc-{vmid})"
    resolved = redact_text(host)

    # 1. Guest SSH hardening (only high-impact auth rules to avoid noise)
    ssh_map = {
        "SSH-PASSWORD-AUTH": ("LXC-SSH-PASSWORD-AUTH", "high"),
        "SSH-PERMIT-ROOT-LOGIN": ("LXC-SSH-PERMIT-ROOT-LOGIN", "high"),
        "SSH-EMPTY-PASSWORDS": ("LXC-SSH-EMPTY-PASSWORDS", "critical"),
        "SSH-KBD-INTERACTIVE": ("LXC-SSH-KBD-INTERACTIVE", "medium"),
    }
    for sf in audit_sshd_text(sshd_t, host=f"lxc-{vmid}"):
        if sf.rule_id in ssh_map:
            new_rule, sev = ssh_map[sf.rule_id]
            findings.append(
                Finding(
                    tool="kavach-lxc",
                    rule_id=new_rule,
                    title=f"LXC {vmid} ({safe_name}): {sf.title}",
                    message=f"Container `{vmid}` ({safe_name}): {sf.message}",
                    category="host-hardening",
                    raw_severity=sev,
                    exposure_tier="lan-vpn",
                    artifact=f"lxc:{vmid}({safe_name}):/etc/ssh/sshd_config",
                    remediation_hint=f"Stage `/etc/ssh/sshd_config.d/00-kavach-sshd.conf` inside LXC `{vmid}`, verify `sshd -t`, and keep Proxmox console recovery ready.",
                    tags=["lxc", "ssh", "openssh"],
                    detected_infra=infra,
                    verify_target={"probe": "lxc_guest", "vmid": vmid, "check": "sshd"},
                )
            )

    # 2. Guest pending security apt updates
    apt_f, apt_stats = audit_apt_upgrades(apt_sim, host=f"lxc-{vmid}")
    sec_cnt = int(apt_stats.get("apt_pending_security", 0))
    if sec_cnt > 0 and apt_f:
        findings.append(
            Finding(
                tool="kavach-lxc",
                rule_id="LXC-PATCH-PENDING-SECURITY",
                title=f"LXC {vmid} ({safe_name}): {sec_cnt} pending security upgrade(s)",
                message=f"Container `{vmid}` ({safe_name}) `apt-get -s upgrade` shows {sec_cnt} security-tagged package(s) pending.",
                category="host-hardening",
                raw_severity="high",
                exposure_tier="lan-vpn",
                artifact=f"lxc:{vmid}({safe_name}):apt",
                remediation_hint=f"Snapshot LXC `{vmid}` (`vzdump`), then run `pct exec {vmid} -- sh -c 'apt-get update && apt-get upgrade'` and verify service health.",
                tags=["lxc", "patching", "apt"],
                detected_infra=infra,
                verify_target={"probe": "lxc_guest", "vmid": vmid, "check": "apt"},
            )
        )

    # 3. Unprotected wildcard listeners inside guest
    exp = parse_ss_output(ss_out, host=safe_name, include_udp=False)
    flagged_sockets: list[str] = []
    for entry in exp.entries:
        if entry.exposure_tier != "public-internet":
            continue
        is_metrics_or_db = entry.port in _ALWAYS_FLAG_WILDCARD_PORTS
        is_unprotected_app = (not has_nic_firewall) and (entry.port not in _EXPECTED_SERVICE_PORTS)
        if is_metrics_or_db or is_unprotected_app:
            proc_label = entry.process or "unknown"
            flagged_sockets.append(f"{entry.bind_address}:{entry.port}({proc_label})")
    if flagged_sockets:
        unique_socks = sorted(set(flagged_sockets))
        findings.append(
            Finding(
                tool="kavach-lxc",
                rule_id="LXC-WILDCARD-LISTENER",
                title=f"LXC {vmid} ({safe_name}) exposes wildcard TCP socket(s) without NIC firewall",
                message=f"Container `{vmid}` ({safe_name}) listens on non-loopback wildcard address(es): {', '.join(unique_socks[:8])}.",
                category="exposure",
                raw_severity="medium",
                exposure_tier="lan-vpn",
                artifact=f"lxc:{vmid}({safe_name}):sockets",
                remediation_hint=(
                    f"Bind internal app/metrics listeners (e.g. cloudflared `:20241` or upstream ports behind Cloudflared) "
                    f"to `127.0.0.1` or enforce `firewall=1` + `/etc/pve/firewall/{vmid}.fw` allowlists."
                ),
                tags=["lxc", "exposure", "firewall"],
                detected_infra=infra,
                verify_target={"probe": "lxc_guest", "vmid": vmid, "check": "sockets"},
            )
        )

    # 4. Loose permissions on real .env / .key / .pem inside guest (metadata only)
    for raw_line in loose_perms_lines:
        parts = raw_line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        mode_str, fpath = parts
        if not _is_secret_filename(Path(fpath).name):
            continue
        clean_p = redact_text(fpath)
        findings.append(
            Finding(
                tool="kavach-lxc",
                rule_id="LXC-FILE-SECRET-PERMS",
                title=f"LXC {vmid} ({safe_name}): loose mode `{mode_str}` on {Path(fpath).name}",
                message=f"Container `{vmid}` file `{clean_p}` has mode `{mode_str}` (expected `<= 600`).",
                category="host-hardening",
                raw_severity="high",
                exposure_tier="lan-vpn",
                artifact=f"lxc:{vmid}({safe_name}):{clean_p}",
                remediation_hint=f"Tighten mode with `pct exec {vmid} -- chmod 600 {clean_p}`.",
                tags=["lxc", "permissions", "secrets-hygiene"],
                detected_infra=infra,
                verify_target={"probe": "lxc_guest", "vmid": vmid, "check": "perms", "path": fpath},
            )
        )

    _ = resolved
    return findings


def _parse_guest_snapshot_sections(raw: str) -> dict[str, str]:
    markers = ("__KAVACH_OS__", "__KAVACH_SSHD__", "__KAVACH_APT__", "__KAVACH_SS__", "__KAVACH_PERMS__")
    sections: dict[str, list[str]] = {m: [] for m in markers}
    cur = ""
    for line in raw.splitlines():
        s = line.strip()
        if s in sections:
            cur = s
        elif cur:
            sections[cur].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def _has_lxc_nic_firewall(cfg_text: str) -> bool:
    nics = []
    for line in cfg_text.splitlines():
        m = _NIC_LINE_RE.match(line.strip())
        if m:
            tokens = {part.strip().lower() for part in m.group(2).split(",")}
            nics.append("firewall=1" in tokens)
    return bool(nics) and all(nics)


_GUEST_SNAPSHOT_SH = (
    "printf '__KAVACH_OS__\\n'; "
    "grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '\"' || true; "
    "printf '__KAVACH_SSHD__\\n'; "
    "command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null || true; "
    "printf '__KAVACH_APT__\\n'; "
    "command -v apt-get >/dev/null 2>&1 && apt-get -s upgrade 2>/dev/null | grep '^Inst ' | head -n 400 || true; "
    "printf '__KAVACH_SS__\\n'; "
    "command -v ss >/dev/null 2>&1 && ss -tlnp 2>/dev/null || true; "
    "printf '__KAVACH_PERMS__\\n'; "
    "for d in /root /opt /srv /home /var/www; do "
    "[ -d \"$d\" ] && find \"$d\" -maxdepth 3 -xdev -type f "
    "\\( -name '.env' -o -name '.env.*' -o -name '*.key' -o -name '*.pem' \\) "
    "! -perm 600 ! -perm 400 -printf '%m %p\\n' 2>/dev/null; "
    "done | head -n 40"
)


def collect_proxmox_guest_findings(
    pct_bin: str,
    pct_configs: dict[str, str],
    running_vmids: list[str],
    host: str = "localhost",
) -> tuple[list[Finding], dict[str, Any]]:
    """Run bounded parallel read-only checks inside running Proxmox LXC guests."""
    valid_vmids = [v for v in running_vmids if v.isdigit()]
    if not valid_vmids:
        return [], {"guests_checked": 0, "guest_findings": 0}

    def _inspect_one(vmid: str) -> list[Finding]:
        rc, out = _run_cmd([pct_bin, "exec", vmid, "--", "sh", "-c", _GUEST_SNAPSHOT_SH], timeout=12)
        if rc != 0 or not out:
            return []
        sec = _parse_guest_snapshot_sections(out)
        cfg_text = pct_configs.get(vmid, "")
        hostname = vmid
        for line in cfg_text.splitlines():
            if line.strip().startswith("hostname:"):
                hostname = line.strip().split(":", 1)[1].strip()
                break
        perms_lines = [l for l in sec["__KAVACH_PERMS__"].splitlines() if l.strip()]
        return audit_lxc_guest_snapshot(
            vmid=vmid,
            hostname=hostname,
            os_name=sec["__KAVACH_OS__"],
            sshd_t=sec["__KAVACH_SSHD__"],
            apt_sim=sec["__KAVACH_APT__"],
            ss_out=sec["__KAVACH_SS__"],
            loose_perms_lines=perms_lines,
            has_nic_firewall=_has_lxc_nic_firewall(cfg_text),
            host=host,
        )

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for res in pool.map(_inspect_one, valid_vmids):
            findings.extend(res)

    return findings, {
        "guests_checked": len(valid_vmids),
        "guest_vmids": valid_vmids,
        "guest_findings": len(findings),
    }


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
                verify_target={"probe": "host_apt"},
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
                verify_target={"probe": "host_apt"},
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
                verify_target={"probe": "host_auditd"},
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
            verify_target={"probe": "host_file_mode", "path": str(path)},
        )
    return None


def collect_host_findings(
    host: str | None = None,
    include_udp: bool = False,
    include_guests: bool = False,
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

    sudo_paths = [Path("/etc/sudoers")]
    sudo_dir = Path("/etc/sudoers.d")
    if sudo_dir.is_dir():
        try:
            sudo_paths.extend(sorted(p for p in sudo_dir.iterdir() if p.is_file()))
        except OSError:
            pass
    for sp in sudo_paths:
        if sp.is_file():
            try:
                findings.extend(audit_sudoers_text(sp.read_text(encoding="utf-8", errors="replace"), str(sp), host=resolved_host))
            except OSError:
                pass

    findings.extend(scan_loose_secret_file_modes([Path("/opt"), Path("/srv")], host=resolved_host, max_depth=3))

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
                verify_target={"probe": "host_runtime"},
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
                verify_target={"probe": "host_runtime"},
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
                verify_target={"probe": "host_runtime"},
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
                verify_target={"probe": "host_runtime"},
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
                        verify_target={"probe": "host_pve_firewall"},
                    )
                )
            elif rc == 0:
                cluster_fw = Path("/etc/pve/firewall/cluster.fw")
                if cluster_fw.is_file():
                    try:
                        findings.extend(
                            audit_pve_firewall_config(
                                cluster_fw.read_text(encoding="utf-8", errors="replace"),
                                firewall_summary=exposure.firewall_summary,
                                host=resolved_host,
                            )
                        )
                    except OSError:
                        pass

        pveum_bin = _which_sbin("pveum")
        if pveum_bin:
            rc, u_out = _run_cmd([pveum_bin, "user", "list", "--output-format", "json"], timeout=8)
            if rc == 0 and u_out.strip():
                try:
                    users = json.loads(u_out)
                except json.JSONDecodeError:
                    users = []
                if isinstance(users, list):
                    tfa_map = collect_pve_tfa_map(users, pvesh_bin=_which_sbin("pvesh"), pveum_bin=pveum_bin)
                    tokens_map: dict[str, list[dict[str, Any]]] = {}
                    for u in users:
                        if not isinstance(u, dict):
                            continue
                        uid = str(u.get("userid") or "").strip()
                        if not uid:
                            continue
                        krc, kout = _run_cmd([pveum_bin, "user", "token", "list", uid, "--output-format", "json"], timeout=5)
                        if krc == 0 and kout.strip():
                            try:
                                parsed_toks = json.loads(kout)
                                tokens_map[uid] = parsed_toks if isinstance(parsed_toks, list) else []
                            except json.JSONDecodeError:
                                tokens_map[uid] = []
                    findings.extend(audit_pve_users_and_tokens(users, tfa_map, tokens_map, host=resolved_host))

        pvenode_bin = _which_sbin("pvenode")
        if pvenode_bin:
            rc, c_out = _run_cmd([pvenode_bin, "cert", "info", "--output-format", "json"], timeout=8)
            if rc == 0 and c_out.strip():
                try:
                    certs = json.loads(c_out)
                    if isinstance(certs, list):
                        findings.extend(audit_pve_certs(certs, host=resolved_host))
                except json.JSONDecodeError:
                    pass

        pct_bin = _which_sbin("pct")
        if pct_bin:
            rc, list_out = _run_cmd([pct_bin, "list"])
            if rc == 0 and list_out:
                vmids: list[str] = []
                running_vmids: list[str] = []
                for row in list_out.splitlines()[1:]:
                    cols = row.split()
                    if cols and cols[0].isdigit():
                        vmids.append(cols[0])
                        if len(cols) >= 2 and cols[1].lower() == "running":
                            running_vmids.append(cols[0])
                pct_configs: dict[str, str] = {}
                if vmids:
                    with ThreadPoolExecutor(max_workers=4) as pool:
                        futs = {vmid: pool.submit(_run_cmd, [pct_bin, "config", vmid]) for vmid in vmids}
                        for vmid, fut in futs.items():
                            c_rc, c_out = fut.result()
                            if c_rc == 0 and c_out:
                                pct_configs[vmid] = c_out
                findings.extend(audit_pct_configs(pct_configs, host=resolved_host))
                if include_guests and running_vmids:
                    guest_findings, guest_meta = collect_proxmox_guest_findings(
                        pct_bin=pct_bin,
                        pct_configs=pct_configs,
                        running_vmids=running_vmids,
                        host=resolved_host,
                    )
                    findings.extend(guest_findings)
                    host_meta["lxc_guests_audited"] = guest_meta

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
