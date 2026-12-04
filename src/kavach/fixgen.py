"""Infra-aware, non-destructive drop-in hardening patch generator for Kavach."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from kavach.redact import redact_text

_SAFE_SYSCTL_LINES: dict[str, str] = {
    "SYSCTL-NET-IPV4-TCP_SYNCOOKIES": "net.ipv4.tcp_syncookies = 1",
    "SYSCTL-NET-IPV4-CONF-ALL-ACCEPT_REDIRECTS": "net.ipv4.conf.all.accept_redirects = 0",
    "SYSCTL-NET-IPV4-CONF-ALL-SEND_REDIRECTS": "net.ipv4.conf.all.send_redirects = 0",
    "SYSCTL-NET-IPV4-CONF-ALL-ACCEPT_SOURCE_ROUTE": "net.ipv4.conf.all.accept_source_route = 0",
    "SYSCTL-NET-IPV6-CONF-ALL-ACCEPT_REDIRECTS": "net.ipv6.conf.all.accept_redirects = 0",
    "SYSCTL-KERNEL-KPTR_RESTRICT": "kernel.kptr_restrict = 1",
    "SYSCTL-KERNEL-DMESG_RESTRICT": "kernel.dmesg_restrict = 1",
    "SYSCTL-KERNEL-UNPRIVILEGED_BPF_DISABLED": "kernel.unprivileged_bpf_disabled = 1",
    "SYSCTL-FS-PROTECTED_HARDLINKS": "fs.protected_hardlinks = 1",
    "SYSCTL-FS-PROTECTED_SYMLINKS": "fs.protected_symlinks = 1",
}


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _resolve_edge_format(posture: dict[str, Any], findings: list[dict[str, Any]], requested: str) -> str:
    req = (requested or "auto").strip().lower()
    if req != "auto":
        return req
    for f in findings:
        if f.get("category") == "tls-http":
            inf = str(f.get("detected_infra") or "").lower()
            if "cloudflare" in inf:
                return "cloudflare"
            if "nginx" in inf:
                return "nginx"
            if "caddy" in inf:
                return "caddy"
    meta = posture.get("metadata") if isinstance(posture.get("metadata"), dict) else {}
    for w in meta.get("web_audits") or []:
        if isinstance(w, dict):
            edge = str((w.get("detected_edge") or {}).get("edge") or "").lower()
            if edge in ("cloudflare", "nginx", "caddy"):
                return edge
    return "unknown"


def generate_fix_patches(
    posture: dict[str, Any],
    out_dir: Path,
    edge_format: str = "auto",
) -> list[dict[str, str]]:
    """Emit reviewable infra-matched drop-in hardening files into `out_dir` (never mutates `/etc/`)."""
    _ensure_private_dir(out_dir)
    findings = [f for f in posture.get("findings", []) if isinstance(f, dict)]
    rule_ids = {str(f.get("rule_id") or "").upper() for f in findings}
    emitted: list[dict[str, str]] = []

    # 1. OpenSSH drop-in (`00-` first-match-wins precedence per sshd_config(5))
    ssh_rules = {r for r in rule_ids if r.startswith(("SSH-", "LXC-SSH-"))}
    if ssh_rules:
        has_lxc_ssh = any(r.startswith("LXC-SSH-") for r in ssh_rules)
        ssh_lines = [
            "# Kavach drop-in OpenSSH hardening (uses 00- first-match-wins precedence).",
            "# Review carefully, keep active SSH session open, and test BEFORE reloading:",
            "#   sudo sshd -t",
            "#   sudo systemd-run --on-active=120s /bin/sh -c 'rm -f /etc/ssh/sshd_config.d/00-kavach-sshd.conf && systemctl reload ssh'",
        ]
        if has_lxc_ssh:
            ssh_lines.append("# For Proxmox LXC guests: pct push <vmid> 00-kavach-sshd.conf /etc/ssh/sshd_config.d/00-kavach-sshd.conf && pct exec <vmid> -- sshd -t")
        ssh_lines.append("")
        if "SSH-PERMIT-ROOT-LOGIN" in ssh_rules or "LXC-SSH-PERMIT-ROOT-LOGIN" in ssh_rules:
            ssh_lines.append("PermitRootLogin prohibit-password")
        if "SSH-PASSWORD-AUTH" in ssh_rules or "LXC-SSH-PASSWORD-AUTH" in ssh_rules:
            ssh_lines.append("PasswordAuthentication no")
        if "SSH-KBD-INTERACTIVE" in ssh_rules or "LXC-SSH-KBD-INTERACTIVE" in ssh_rules:
            ssh_lines.append("KbdInteractiveAuthentication no")
        if "SSH-EMPTY-PASSWORDS" in ssh_rules or "LXC-SSH-EMPTY-PASSWORDS" in ssh_rules:
            ssh_lines.append("PermitEmptyPasswords no")
        if "SSH-MAX-AUTH-TRIES" in ssh_rules:
            ssh_lines.append("MaxAuthTries 3")
        if "SSH-X11-FORWARDING" in ssh_rules:
            ssh_lines.append("X11Forwarding no")
        if "SSH-GATEWAY-PORTS" in ssh_rules:
            ssh_lines.append("GatewayPorts no")
        ssh_lines.append("")

        p = out_dir / "00-kavach-sshd.conf"
        p.write_text("\n".join(ssh_lines), encoding="utf-8")
        emitted.append(
            {
                "file": str(p),
                "target": "/etc/ssh/sshd_config.d/00-kavach-sshd.conf" + (" (and LXC guests)" if has_lxc_ssh else ""),
                "verify_cmd": "sshd -t && sshd -T | grep -E '^(permitrootlogin|passwordauthentication|maxauthtries) '",
            }
        )

    # 2. Safe non-routing kernel sysctl drop-in (never alters rp_filter or ip_forward)
    sysctl_lines = [_SAFE_SYSCTL_LINES[r] for r in sorted(rule_ids) if r in _SAFE_SYSCTL_LINES]
    if sysctl_lines:
        header = [
            "# Kavach safe kernel sysctl drop-in (routing/bridge parameters intentionally excluded).",
            "# Apply preview: sudo sysctl --system",
            "",
        ]
        p = out_dir / "99-kavach-sysctl.conf"
        p.write_text("\n".join(header + sysctl_lines + [""]), encoding="utf-8")
        emitted.append(
            {
                "file": str(p),
                "target": "/etc/sysctl.d/99-kavach-sysctl.conf",
                "verify_cmd": "sysctl --system",
            }
        )

    # 3. Infra-matched Web Edge security headers snippet
    http_rules = {r for r in rule_ids if r.startswith("HTTP-MISSING-") or r.startswith("HTTP-BANNER-")}
    resolved_edge = _resolve_edge_format(posture, findings, edge_format)
    skipped_edge_note = ""

    if http_rules:
        if resolved_edge == "cloudflare":
            cf_lines = [
                "# Cloudflare Pages / static edge `_headers` file (matched `detected_infra: cloudflare`).",
                "# NOTE: Cloudflare edge headers can mask an origin proxy; verify origin TLS/headers separately if proxied.",
                "/*",
            ]
            if "HTTP-MISSING-HSTS" in http_rules:
                cf_lines.append("  Strict-Transport-Security: max-age=31536000; includeSubDomains")
            if "HTTP-MISSING-CSP" in http_rules:
                cf_lines.append("  Content-Security-Policy-Report-Only: default-src 'self'; frame-ancestors 'none';")
            if "HTTP-MISSING-NOSNIFF" in http_rules:
                cf_lines.append("  X-Content-Type-Options: nosniff")
            if "HTTP-MISSING-REFERRER-POLICY" in http_rules:
                cf_lines.append("  Referrer-Policy: strict-origin-when-cross-origin")
            if "HTTP-MISSING-PERMISSIONS-POLICY" in http_rules:
                cf_lines.append("  Permissions-Policy: geolocation=(), microphone=(), camera=()")
            cf_lines.append("")
            p = out_dir / "_headers"
            p.write_text("\n".join(cf_lines), encoding="utf-8")
            emitted.append(
                {
                    "file": str(p),
                    "target": "<site-dist-or-public>/_headers (or Cloudflare Transform Rule)",
                    "verify_cmd": "kavach verify --posture posture.json --fingerprint <fp>",
                }
            )
        elif resolved_edge == "nginx":
            ngx = [
                "# Kavach Nginx security headers snippet (matched `detected_infra: nginx`).",
                "# Validate before reload: sudo nginx -t",
                "",
            ]
            if "HTTP-BANNER-SERVER" in http_rules:
                ngx.append("server_tokens off;")
            if "HTTP-MISSING-HSTS" in http_rules:
                ngx.append('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
            if "HTTP-MISSING-CSP" in http_rules:
                ngx.append(
                    'add_header Content-Security-Policy-Report-Only "default-src \'self\'; frame-ancestors \'none\';" always;'
                )
            if "HTTP-MISSING-NOSNIFF" in http_rules:
                ngx.append('add_header X-Content-Type-Options "nosniff" always;')
            if "HTTP-MISSING-REFERRER-POLICY" in http_rules:
                ngx.append('add_header Referrer-Policy "strict-origin-when-cross-origin" always;')
            if "HTTP-MISSING-PERMISSIONS-POLICY" in http_rules:
                ngx.append('add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;')
            ngx.append("")
            p = out_dir / "kavach-nginx-headers.conf"
            p.write_text("\n".join(ngx), encoding="utf-8")
            emitted.append(
                {
                    "file": str(p),
                    "target": "/etc/nginx/snippets/kavach-nginx-headers.conf",
                    "verify_cmd": "nginx -t",
                }
            )
        elif resolved_edge == "caddy":
            cad = [
                "# Kavach Caddy security headers snippet (matched `detected_infra: caddy`).",
                "# Validate before reload: caddy validate",
                "(kavach_security_headers) {",
                "    header {",
            ]
            if "HTTP-MISSING-HSTS" in http_rules:
                cad.append('        Strict-Transport-Security "max-age=31536000; includeSubDomains"')
            if "HTTP-MISSING-CSP" in http_rules:
                cad.append('        Content-Security-Policy-Report-Only "default-src \'self\'; frame-ancestors \'none\';"')
            if "HTTP-MISSING-NOSNIFF" in http_rules:
                cad.append('        X-Content-Type-Options "nosniff"')
            if "HTTP-MISSING-REFERRER-POLICY" in http_rules:
                cad.append('        Referrer-Policy "strict-origin-when-cross-origin"')
            if "HTTP-MISSING-PERMISSIONS-POLICY" in http_rules:
                cad.append('        Permissions-Policy "geolocation=(), microphone=(), camera=()"')
            cad.extend(["    }", "}", ""])
            p = out_dir / "Caddyfile.kavach-headers"
            p.write_text("\n".join(cad), encoding="utf-8")
            emitted.append(
                {
                    "file": str(p),
                    "target": "/etc/caddy/Caddyfile.kavach-headers",
                    "verify_cmd": "caddy validate",
                }
            )
        elif resolved_edge != "none":
            skipped_edge_note = (
                "Web edge type is `unknown`; Kavach skipped guessing a proxy config file. "
                "Use each finding's `research_query` and `expected` invariant via `kavach explain`, "
                "or pass `--edge-format cloudflare|nginx|caddy` explicitly."
            )

    host = redact_text(str(posture.get("host") or "localhost"))
    guide = [
        f"# Safely Applying Kavach Drop-In Patches (`{host}`)",
        "",
        "These files were generated **read-only** into this staging folder. Nothing on your server was modified.",
        "",
        "## Mandatory Safety Protocol",
        "",
        "1. **Review every line** of each generated file before applying.",
        "2. **Back up existing config** before applying.",
        "3. **Validate syntax** (`sshd -t`, `nginx -t`, `caddy validate`, `nft -c -f`) before reloading any daemon.",
        "4. **Keep your current SSH session open**, arm an auto-rollback timer (`systemd-run --on-active=120s ...`), and verify a **second** login before disarming.",
        "5. **Verify risk reduction:** run `kavach verify --posture posture.json --fingerprint <fp>` or `kavach diff`.",
        "",
    ]
    if skipped_edge_note:
        guide.extend([f"> **Note:** {skipped_edge_note}", ""])
    if emitted:
        guide.append("## Staged Files")
        guide.append("")
        for item in emitted:
            guide.append(f"- `{Path(item['file']).name}` -> suggested target `{item['target']}` (`{item['verify_cmd']}`)")
        guide.append("")
    else:
        guide.append("No stack-matched drop-in patches were emitted for the current findings.")
        guide.append("")

    readme_p = out_dir / "README-APPLY-SAFELY.md"
    readme_p.write_text("\n".join(guide), encoding="utf-8")
    return emitted
