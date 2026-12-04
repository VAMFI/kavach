"""Zero-dependency strictly passive TLS & HTTP security header auditor."""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from kavach.infra import detect_web_edge
from kavach.models import ExposureEntry, ExposureProfile, Finding
from kavach.redact import redact_text

_LEGACY_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})


def evaluate_tls_info(
    host: str,
    port: int,
    protocol_version: str,
    days_remaining: int | None,
    cert_error: str = "",
) -> list[Finding]:
    """Evaluate passive TLS handshake version and certificate expiry."""
    findings: list[Finding] = []
    artifact = f"{redact_text(host)}:{port}"

    if cert_error:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="TLS-CERT-VERIFY-FAILED",
                title="TLS certificate verification failed",
                message=redact_text(cert_error),
                category="tls-http",
                raw_severity="high",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Serve a valid full-chain CA certificate matching the requested hostname.",
                tags=["tls", "certificate"],
            )
        )

    if protocol_version in _LEGACY_PROTOCOLS:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="TLS-LEGACY-PROTOCOL",
                title=f"Legacy TLS protocol negotiated ({protocol_version})",
                message=f"Server negotiated deprecated `{protocol_version}` instead of TLSv1.2+.",
                category="tls-http",
                raw_severity="high",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Disable TLS 1.0/1.1 on the reverse proxy; allow TLSv1.2 and TLSv1.3 only.",
                tags=["tls"],
            )
        )

    if days_remaining is not None:
        if days_remaining < 0:
            findings.append(
                Finding(
                    tool="kavach-web",
                    rule_id="TLS-CERT-EXPIRED",
                    title="TLS certificate is expired",
                    message=f"Certificate expired {abs(days_remaining)} day(s) ago.",
                    category="tls-http",
                    raw_severity="critical",
                    exposure_tier="public-internet",
                    artifact=artifact,
                    remediation_hint="Renew and reload the TLS certificate immediately (check ACME/certbot timers).",
                    tags=["tls", "certificate"],
                )
            )
        elif days_remaining < 7:
            findings.append(
                Finding(
                    tool="kavach-web",
                    rule_id="TLS-CERT-EXPIRING-SOON",
                    title="TLS certificate expires in under 7 days",
                    message=f"Certificate has {days_remaining} day(s) remaining.",
                    category="tls-http",
                    raw_severity="critical",
                    exposure_tier="public-internet",
                    artifact=artifact,
                    remediation_hint="Renew certificate and verify automated ACME renewal.",
                    tags=["tls", "certificate"],
                )
            )
        elif days_remaining < 30:
            findings.append(
                Finding(
                    tool="kavach-web",
                    rule_id="TLS-CERT-EXPIRING-30D",
                    title="TLS certificate expires in under 30 days",
                    message=f"Certificate has {days_remaining} day(s) remaining.",
                    category="tls-http",
                    raw_severity="medium",
                    exposure_tier="public-internet",
                    artifact=artifact,
                    remediation_hint="Verify automated certificate renewal before expiry.",
                    tags=["tls", "certificate"],
                )
            )

    return findings


def evaluate_http_headers(
    url: str,
    headers: list[tuple[str, str]],
    probe_origin: str = "https://untrusted.example",
) -> list[Finding]:
    """Evaluate passive HTTP response headers for OWASP security posture & CORS/cookie hygiene."""
    parsed = urlparse(url)
    is_https = parsed.scheme.lower() == "https"
    artifact = redact_text(url)

    by_name: dict[str, list[str]] = {}
    for k, v in headers:
        by_name.setdefault(k.strip().lower(), []).append(v.strip())

    content_types = [v.lower() for v in by_name.get("content-type", [])]
    is_json_api = any("application/json" in ct or "application/problem+json" in ct for ct in content_types)

    findings: list[Finding] = []

    if is_https and "strict-transport-security" not in by_name:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-HSTS",
                title="Missing Strict-Transport-Security (HSTS) header",
                message="HTTPS endpoint did not emit `Strict-Transport-Security`.",
                category="tls-http",
                raw_severity="medium",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` once all subdomains use HTTPS.",
                tags=["http-headers", "hsts"],
            )
        )

    if "content-security-policy" not in by_name and "content-security-policy-report-only" not in by_name:
        csp_hint = (
            "For JSON/API responses, emit `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`."
            if is_json_api
            else "Stage a conservative `Content-Security-Policy-Report-Only` policy before enforcing."
        )
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-CSP",
                title="Missing Content-Security-Policy header",
                message="Response lacks `Content-Security-Policy` (or `Content-Security-Policy-Report-Only`).",
                category="tls-http",
                raw_severity="medium",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint=csp_hint,
                expected=(
                    "JSON API responses emit `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`."
                    if is_json_api
                    else ""
                ),
                tags=["http-headers", "csp"],
            )
        )

    xcto = [v.lower() for v in by_name.get("x-content-type-options", [])]
    if "nosniff" not in xcto:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-NOSNIFF",
                title="Missing X-Content-Type-Options: nosniff",
                message="Response lacks `X-Content-Type-Options: nosniff`.",
                category="tls-http",
                raw_severity="low",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Set `X-Content-Type-Options: nosniff` at the reverse proxy or app gateway.",
                tags=["http-headers"],
            )
        )

    if "referrer-policy" not in by_name:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-REFERRER-POLICY",
                title="Missing Referrer-Policy header",
                message="Response lacks `Referrer-Policy`.",
                category="tls-http",
                raw_severity="low",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Set `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).",
                tags=["http-headers"],
            )
        )

    if "permissions-policy" not in by_name:
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-PERMISSIONS-POLICY",
                title="Missing Permissions-Policy header",
                message=(
                    "JSON API response lacks `Permissions-Policy` (informational unless HTML is served)."
                    if is_json_api
                    else "Response lacks `Permissions-Policy`."
                ),
                category="tls-http",
                raw_severity="info" if is_json_api else "low",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Restrict unused browser capabilities via `Permissions-Policy`.",
                tags=["http-headers"],
            )
        )

    for banner_hdr in ("x-powered-by", "server"):
        vals = by_name.get(banner_hdr, [])
        for val in vals:
            if any(ch.isdigit() for ch in val):
                findings.append(
                    Finding(
                        tool="kavach-web",
                        rule_id=f"HTTP-BANNER-{banner_hdr.upper()}",
                        title=f"Verbose version disclosed in `{banner_hdr}` header",
                        message=f"`{banner_hdr}: {redact_text(val)}` discloses server/runtime version.",
                        category="tls-http",
                        raw_severity="low",
                        exposure_tier="public-internet",
                        artifact=artifact,
                        remediation_hint=f"Suppress version tokens (`server_tokens off;` or strip `{banner_hdr}`).",
                        tags=["http-headers"],
                    )
                )

    for cookie in by_name.get("set-cookie", []):
        low_c = cookie.lower()
        cookie_name = redact_text(cookie.split("=", 1)[0].strip() or "cookie")
        missing_flags: list[str] = []
        if is_https and "secure" not in low_c:
            missing_flags.append("Secure")
        if "httponly" not in low_c:
            missing_flags.append("HttpOnly")
        if "samesite" not in low_c:
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append(
                Finding(
                    tool="kavach-web",
                    rule_id="HTTP-COOKIE-FLAGS",
                    title=f"Cookie `{cookie_name}` missing protective attributes",
                    message=f"Set-Cookie `{cookie_name}` is missing: {', '.join(missing_flags)}.",
                    category="tls-http",
                    raw_severity="medium",
                    exposure_tier="public-internet",
                    artifact=artifact,
                    remediation_hint="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session cookies.",
                    tags=["cookies", "http-headers"],
                )
            )

    acao = [v.lower() for v in by_name.get("access-control-allow-origin", [])]
    acac = [v.lower() for v in by_name.get("access-control-allow-credentials", [])]
    if "true" in acac and ("*" in acao or probe_origin.lower() in acao):
        findings.append(
            Finding(
                tool="kavach-web",
                rule_id="HTTP-CORS-CREDENTIAL-REFLECTION",
                title="CORS allows credentials with wildcard or untrusted Origin",
                message="`Access-Control-Allow-Credentials: true` paired with wildcard or reflected untrusted `Origin`.",
                category="tls-http",
                raw_severity="high",
                exposure_tier="public-internet",
                artifact=artifact,
                remediation_hint="Enforce an exact origin allowlist and never pair `*` or arbitrary Origin reflection with `Access-Control-Allow-Credentials: true`.",
                tags=["cors", "http-headers"],
            )
        )

    return findings


def _inspect_tls(host: str, port: int, timeout: float) -> tuple[list[Finding], dict[str, Any]]:
    meta: dict[str, Any] = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                proto = ssock.version() or "unknown"
                cert = ssock.getpeercert() or {}
                meta["protocol"] = proto
                not_after = cert.get("notAfter")
                days_rem: int | None = None
                if isinstance(not_after, str) and not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_rem = int((exp_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
                    meta["cert_expires"] = exp_dt.isoformat().replace("+00:00", "Z")
                    meta["cert_days_remaining"] = days_rem
                return evaluate_tls_info(host, port, proto, days_rem), meta
    except ssl.SSLCertVerificationError as exc:
        meta["cert_error"] = str(exc)
        return evaluate_tls_info(host, port, "unknown", None, cert_error=str(exc)), meta
    except (OSError, ssl.SSLError, ValueError) as exc:
        meta["tls_error"] = str(exc)
        return [
            Finding(
                tool="kavach-web",
                rule_id="TLS-HANDSHAKE-ERROR",
                title="Passive TLS handshake failed",
                message=redact_text(str(exc)),
                category="tls-http",
                raw_severity="high",
                exposure_tier="public-internet",
                artifact=f"{redact_text(host)}:{port}",
                remediation_hint="Verify TLS listener availability and server certificate configuration.",
                tags=["tls"],
            )
        ], meta


def audit_web_url(
    url: str,
    timeout: float = 10.0,
) -> tuple[list[Finding], ExposureProfile, dict[str, Any]]:
    """Run a strictly passive TLS handshake and HEAD header check against an authorized URL."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Expected valid http:// or https:// URL, got: {url}")

    host = parsed.hostname
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    probe_origin = "https://untrusted.example"

    findings: list[Finding] = []
    meta: dict[str, Any] = {"url": redact_text(url), "scheme": scheme}

    if scheme == "https":
        tls_findings, tls_meta = _inspect_tls(host, port, timeout)
        findings.extend(tls_findings)
        meta["tls"] = tls_meta

    raw_headers: list[tuple[str, str]] = []
    status_code = 0
    final_url = url
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(
            url,
            method=method,
            headers={
                "User-Agent": "kavach-passive-audit/0.5",
                "Origin": probe_origin,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status_code = int(getattr(resp, "status", 200))
                final_url = redact_text(resp.geturl() or url)
                raw_headers = list(resp.headers.items())
                break
        except urllib.error.HTTPError as err:
            status_code = int(err.code)
            final_url = redact_text(getattr(err, "url", "") or url)
            raw_headers = list(err.headers.items()) if err.headers else []
            if method == "HEAD" and err.code == 405:
                continue
            break
        except urllib.error.URLError as exc:
            meta["http_error"] = redact_text(str(exc.reason))
            break

    meta["http_status"] = status_code
    meta["final_url"] = final_url
    ct_vals = [v for k, v in raw_headers if k.strip().lower() == "content-type"]
    if ct_vals:
        meta["content_type"] = ct_vals[0]
    edge_info = detect_web_edge(raw_headers) if raw_headers else {"edge": "unknown", "origin_may_be_masked": False, "hint": ""}
    meta["detected_edge"] = edge_info
    edge_name = str(edge_info.get("edge") or "unknown")
    if raw_headers:
        findings.extend(evaluate_http_headers(url, raw_headers, probe_origin=probe_origin))

    for f in findings:
        if not f.detected_infra:
            f.detected_infra = edge_name

    exposure = ExposureProfile(
        host=redact_text(host),
        default_inbound_policy="unknown",
        entries=[
            ExposureEntry(
                protocol="tcp",
                bind_address="0.0.0.0",
                port=port,
                process="http-edge",
                exposure_tier="public-internet",
                service=host,
            )
        ],
        public_endpoints=[redact_text(url)],
    )
    return findings, exposure, meta
