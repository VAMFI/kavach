"""Passive infrastructure fingerprinting and research-ready finding contracts."""

from __future__ import annotations

from typing import Any

from kavach.models import Finding
from kavach.redact import redact_text

_KNOWN_PROXIES = ("nginx", "caddy", "traefik", "haproxy", "apache2", "httpd")

_RULE_CONTRACTS: dict[str, dict[str, Any]] = {
    "HTTP-MISSING-HSTS": {
        "expected": "HTTPS responses emit `Strict-Transport-Security` with `max-age >= 31536000`.",
        "standards_refs": ["RFC 6797", "OWASP Secure Headers Project"],
        "topic": "Strict-Transport-Security HSTS header configuration",
        "probe": "web_header",
    },
    "HTTP-MISSING-CSP": {
        "expected": "Responses emit `Content-Security-Policy` or staged `Content-Security-Policy-Report-Only`.",
        "standards_refs": ["W3C CSP Level 3", "OWASP Secure Headers Project"],
        "topic": "Content-Security-Policy header configuration",
        "probe": "web_header",
    },
    "HTTP-MISSING-NOSNIFF": {
        "expected": "Responses emit `X-Content-Type-Options: nosniff`.",
        "standards_refs": ["OWASP Secure Headers Project", "RFC 9110"],
        "topic": "X-Content-Type-Options nosniff header",
        "probe": "web_header",
    },
    "HTTP-MISSING-REFERRER-POLICY": {
        "expected": "Responses emit `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
        "standards_refs": ["OWASP Secure Headers Project"],
        "topic": "Referrer-Policy header configuration",
        "probe": "web_header",
    },
    "HTTP-MISSING-PERMISSIONS-POLICY": {
        "expected": "Responses emit `Permissions-Policy` disabling unused browser capabilities.",
        "standards_refs": ["OWASP Secure Headers Project"],
        "topic": "Permissions-Policy HTTP header configuration",
        "probe": "web_header",
    },
    "HTTP-COOKIE-FLAGS": {
        "expected": "Session cookies set `Secure; HttpOnly; SameSite=Lax` (or `Strict`).",
        "standards_refs": ["RFC 6265bis", "OWASP ASVS V3.4"],
        "topic": "Set-Cookie Secure HttpOnly SameSite configuration",
        "probe": "web_header",
    },
    "HTTP-CORS-CREDENTIAL-REFLECTION": {
        "expected": "Never pair `Access-Control-Allow-Credentials: true` with `*` or reflected untrusted `Origin`.",
        "standards_refs": ["OWASP API Security Top 10", "Fetch CORS Spec"],
        "topic": "CORS allowlist credentials safety",
        "probe": "web_header",
    },
    "TLS-LEGACY-PROTOCOL": {
        "expected": "TLS listener negotiates `TLSv1.2` or `TLSv1.3` only.",
        "standards_refs": ["RFC 8446", "Mozilla Server Side TLS"],
        "topic": "disable TLS 1.0 TLS 1.1 enable TLS 1.2 1.3",
        "probe": "web_tls",
    },
    "SSH-PASSWORD-AUTH": {
        "expected": "Effective `sshd -T` reports `passwordauthentication no`.",
        "standards_refs": ["CIS Linux Benchmark", "OpenBSD sshd_config(5)"],
        "topic": "OpenSSH PasswordAuthentication no drop-in 00 precedence",
        "probe": "host_sshd",
    },
    "SSH-PERMIT-ROOT-LOGIN": {
        "expected": "Effective `sshd -T` reports `permitrootlogin prohibit-password` or `no`.",
        "standards_refs": ["CIS Linux Benchmark", "OpenBSD sshd_config(5)"],
        "topic": "OpenSSH PermitRootLogin hardening",
        "probe": "host_sshd",
    },
    "FIRE-NO-HOST-FIREWALL": {
        "expected": "Host enforces default-drop/reject inbound filtering across both IPv4 and IPv6.",
        "standards_refs": ["CIS Linux Benchmark", "nftables inet ruleset"],
        "topic": "nftables dual-stack default drop inbound firewall",
        "probe": "host_firewall",
    },
    "FIRE-IPV6-PARITY-GAP": {
        "expected": "IPv6 inbound policy matches IPv4 default-drop protection.",
        "standards_refs": ["CIS Linux Benchmark", "nftables inet"],
        "topic": "IPv6 firewall parity nftables inet",
        "probe": "host_firewall",
    },
    "PATCH-PENDING-SECURITY": {
        "expected": "Zero pending security-origin updates in `apt-get -s upgrade`.",
        "standards_refs": ["CIS Linux Benchmark"],
        "topic": "Debian unattended-upgrades security patching",
        "probe": "host_apt",
    },
    "PATCH-PENDING-UPDATES": {
        "expected": "Package backlog below threshold (`< 25`) and `apt-daily-upgrade.timer` active.",
        "standards_refs": ["CIS Linux Benchmark"],
        "topic": "Debian unattended-upgrades package lifecycle",
        "probe": "host_apt",
    },
    "PVE-FIREWALL-OPEN-POLICY": {
        "expected": "`/etc/pve/firewall/cluster.fw` sets `policy_in: DROP` with explicit anti-lockout admin allow rules.",
        "standards_refs": ["Proxmox VE Firewall Guide", "CIS Linux Benchmark"],
        "topic": "Proxmox pve-firewall policy_in DROP anti-lockout",
        "probe": "host_pve_firewall",
    },
    "PVE-USER-NO-TFA": {
        "expected": "All enabled `@pam`/`@pve` users have TOTP or WebAuthn TFA enrolled.",
        "standards_refs": ["Proxmox VE Security Guide", "NIST SP 800-63B"],
        "topic": "Proxmox VE pveum Two-Factor Authentication TOTP WebAuthn",
        "probe": "host_pve_tfa",
    },
    "PVE-LXC-NO-FIREWALL": {
        "expected": "All production LXC network interfaces set `firewall=1` backed by `/etc/pve/firewall/<vmid>.fw`.",
        "standards_refs": ["Proxmox VE Firewall Guide"],
        "topic": "Proxmox LXC NIC firewall=1 vmid.fw rules",
        "probe": "host_pve_lxc_config",
    },
    "LXC-SSH-PASSWORD-AUTH": {
        "expected": "Inside guest LXC, effective `sshd -T` reports `passwordauthentication no`.",
        "standards_refs": ["CIS Linux Benchmark", "OpenBSD sshd_config(5)"],
        "topic": "Proxmox LXC OpenSSH PasswordAuthentication no drop-in",
        "probe": "lxc_guest",
    },
    "LXC-PATCH-PENDING-SECURITY": {
        "expected": "Guest LXC reports `0` pending security-origin upgrades.",
        "standards_refs": ["CIS Linux Benchmark"],
        "topic": "Proxmox LXC Debian unattended-upgrades security patching",
        "probe": "lxc_guest",
    },
    "LXC-WILDCARD-LISTENER": {
        "expected": "Internal metrics/app listeners bind loopback (`127.0.0.1`) or run behind `firewall=1` allowlists.",
        "standards_refs": ["CIS Linux Benchmark"],
        "topic": "cloudflared metrics localhost bind Proxmox LXC firewall=1",
        "probe": "lxc_guest",
    },
}


def detect_web_edge(headers: list[tuple[str, str]]) -> dict[str, Any]:
    """Passively fingerprint CDN / reverse-proxy edge from HTTP response headers."""
    hdr_map: dict[str, str] = {}
    for k, v in headers:
        lk = k.strip().lower()
        hdr_map[lk] = f"{hdr_map.get(lk, '')} {v.strip()}".strip()

    server = hdr_map.get("server", "").lower()
    via = hdr_map.get("via", "").lower()

    if "cf-ray" in hdr_map or "cloudflare" in server:
        return {
            "edge": "cloudflare",
            "origin_may_be_masked": True,
            "hint": "Cloudflare edge detected (`cf-ray`/`server`); configure edge headers via Cloudflare Transform Rules or Pages `_headers`.",
        }
    if "x-amz-cf-id" in hdr_map or "cloudfront" in via or "awselb" in server:
        return {
            "edge": "aws-cloudfront",
            "origin_may_be_masked": True,
            "hint": "AWS CloudFront/ALB edge detected; configure Response Headers Policy in AWS.",
        }
    if "x-vercel-id" in hdr_map or "vercel" in server:
        return {
            "edge": "vercel",
            "origin_may_be_masked": True,
            "hint": "Vercel edge detected; configure headers in `vercel.json` or Next.js `headers()`.",
        }
    if "x-nf-request-id" in hdr_map or "netlify" in server:
        return {
            "edge": "netlify",
            "origin_may_be_masked": True,
            "hint": "Netlify edge detected; configure headers in `_headers` or `netlify.toml`.",
        }
    if "nginx" in server:
        return {
            "edge": "nginx",
            "origin_may_be_masked": False,
            "hint": "Nginx detected; place security headers snippet in `/etc/nginx/snippets/` and validate with `nginx -t`.",
        }
    if "caddy" in server:
        return {
            "edge": "caddy",
            "origin_may_be_masked": False,
            "hint": "Caddy detected; add `header { ... }` block and validate with `caddy validate`.",
        }
    if "traefik" in server:
        return {
            "edge": "traefik",
            "origin_may_be_masked": False,
            "hint": "Traefik detected; configure `headers` HTTP middleware.",
        }
    if "apache" in server:
        return {
            "edge": "apache",
            "origin_may_be_masked": False,
            "hint": "Apache httpd detected; configure `Header always set` and validate with `apachectl configtest`.",
        }
    return {
        "edge": "unknown",
        "origin_may_be_masked": False,
        "hint": "Edge proxy unknown; configure headers at the authoritative TLS/reverse-proxy layer.",
    }


def detect_host_infra(
    os_release: str = "",
    proxmox_detected: bool = False,
    firewall_summary: dict[str, Any] | None = None,
    listening_processes: list[str] | None = None,
) -> dict[str, Any]:
    """Build a compact structured host infrastructure fingerprint."""
    os_name = "linux"
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip("\"'")
            break

    engines = list((firewall_summary or {}).get("active_engines") or [])
    proxies = sorted(
        {
            proc.lower()
            for proc in (listening_processes or [])
            if any(known in proc.lower() for known in _KNOWN_PROXIES)
        }
    )
    return {
        "os": redact_text(os_name),
        "hypervisor": "proxmox-ve" if proxmox_detected else "linux-host",
        "firewall_engines": engines,
        "local_proxies": proxies,
    }


def _infer_verify_target(finding: Finding) -> dict[str, str]:
    rule_up = finding.rule_id.upper()
    if finding.tool == "kavach-web":
        if rule_up.startswith("TLS-"):
            return {"probe": "web_tls", "url": finding.artifact}
        return {"probe": "web_header", "url": finding.artifact}
    if finding.tool == "kavach-lxc":
        vmid = ""
        if finding.artifact.startswith("lxc:"):
            rest = finding.artifact.split(":", 1)[1]
            vmid = rest.split("(", 1)[0].split(":", 1)[0]
        check = "sshd"
        if "PATCH" in rule_up:
            check = "apt"
        elif "WILDCARD" in rule_up:
            check = "sockets"
        elif "PERMS" in rule_up:
            check = "perms"
        return {"probe": "lxc_guest", "vmid": vmid, "check": check}
    if finding.tool in ("kavach-host", "kavach-proxmox"):
        if rule_up.startswith("SSH-"):
            return {"probe": "host_sshd"}
        if rule_up.startswith("SYSCTL-"):
            return {"probe": "host_sysctl"}
        if rule_up.startswith("FIRE-"):
            return {"probe": "host_firewall"}
        if rule_up.startswith("PATCH-PENDING-"):
            return {"probe": "host_apt"}
        if rule_up.startswith("FILE-"):
            parts = finding.artifact.split(":", 2)
            return {"probe": "host_file_mode", "path": parts[2] if len(parts) >= 3 else ""}
        if rule_up == "RT-AUDITD-NO-RULES":
            return {"probe": "host_auditd"}
        if rule_up in ("RT-NO-BRUTEFORCE-GUARD", "RT-NO-FIM-AUDITD", "LOG-VOLATILE-JOURNALD", "PATCH-REBOOT-REQUIRED"):
            return {"probe": "host_runtime"}
        if rule_up.startswith("AUTH-SUDOERS-"):
            return {"probe": "host_sudoers"}
        if rule_up == "AUTH-EXTRA-UID0":
            return {"probe": "host_passwd"}
        if rule_up.startswith("PVE-PROXY-"):
            return {"probe": "host_pveproxy"}
        if rule_up.startswith("PVE-FIREWALL-"):
            return {"probe": "host_pve_firewall"}
        if rule_up.startswith(("PVE-USER-", "PVE-TOKEN-")):
            return {"probe": "host_pve_tfa"}
        if rule_up.startswith("PVE-CERT-"):
            return {"probe": "host_pve_cert"}
        if rule_up.startswith("PVE-LXC-"):
            vmid = finding.artifact.rsplit("/", 1)[-1] if "/pct/" in finding.artifact or "pct/" in finding.artifact else ""
            return {"probe": "host_pve_lxc_config", "vmid": vmid}
    if finding.tool == "kavach-agent":
        return {"probe": "agent_workspace", "artifact": finding.artifact}
    return {}


def enrich_finding_contract(
    finding: Finding,
    infra_context: dict[str, Any] | None = None,
) -> Finding:
    """Populate research-ready contract fields (detected_infra, observed, expected, research_query, verify_target)."""
    ctx = infra_context or {}
    rule_up = finding.rule_id.upper()
    contract = _RULE_CONTRACTS.get(rule_up, {})

    if not finding.detected_infra:
        if finding.category == "tls-http":
            edge_map = ctx.get("web_edges") or {}
            edge = edge_map.get(finding.artifact) or ctx.get("default_web_edge") or "unknown"
            finding.detected_infra = str(edge)
        elif finding.category in ("host-hardening", "runtime-defense", "exposure"):
            host_inf = ctx.get("host_infra") or {}
            hyp = host_inf.get("hypervisor") or ("proxmox-ve" if finding.tool == "kavach-proxmox" else "linux-host")
            os_label = host_inf.get("os") or "linux"
            finding.detected_infra = f"{os_label} ({hyp})"
        elif finding.category == "agent-mcp":
            finding.detected_infra = "mcp-agent-workspace"
        elif finding.category == "cloud-k8s":
            finding.detected_infra = "cloud-k8s"
        else:
            finding.detected_infra = "application-repo"

    if not finding.observed:
        finding.observed = redact_text(finding.message)

    if not finding.expected:
        finding.expected = redact_text(
            str(
                contract.get("expected")
                or finding.remediation_hint
                or f"Resolve `{finding.tool}/{finding.rule_id}` cleanly and verify zero regression."
            )
        )

    if not finding.standards_refs:
        refs = list(contract.get("standards_refs") or [])
        for t in finding.tags:
            up = t.upper()
            if up.startswith(("CWE-", "CVE-", "CIS", "OWASP", "RFC")):
                refs.append(t)
        finding.standards_refs = sorted(set(refs))

    if not finding.research_query:
        topic = str(contract.get("topic") or finding.title or finding.rule_id)
        infra_hint = finding.detected_infra if finding.detected_infra not in ("unknown", "") else ""
        finding.research_query = redact_text(f"{infra_hint} {topic} best practices remediation".strip())

    if not finding.verify_target:
        finding.verify_target = _infer_verify_target(finding)

    return finding
