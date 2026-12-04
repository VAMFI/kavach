"""Tests for strictly passive TLS & HTTP security header auditor."""

from __future__ import annotations

import http.server
import threading
import unittest

from kavach.audit_web import audit_web_url, evaluate_http_headers, evaluate_tls_info


class _DummyHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "DemoServer/1.2.3")
        self.send_header("Set-Cookie", "sid=abc123; Path=/")
        self.send_header("Access-Control-Allow-Origin", "https://untrusted.example")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestAuditWeb(unittest.TestCase):
    def test_evaluate_tls_info(self) -> None:
        weak = evaluate_tls_info("api.example.com", 443, "TLSv1.1", 5)
        rules = {f.rule_id for f in weak}
        self.assertEqual(rules, {"TLS-LEGACY-PROTOCOL", "TLS-CERT-EXPIRING-SOON"})

        clean = evaluate_tls_info("api.example.com", 443, "TLSv1.3", 60)
        self.assertEqual(clean, [])

    def test_evaluate_http_headers_and_cors_cookie_checks(self) -> None:
        hdrs = [
            ("X-Content-Type-Options", "nosniff"),
            ("Set-Cookie", "session=xyz; Path=/"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
        ]
        findings = evaluate_http_headers("https://api.example.com", hdrs)
        rules = {f.rule_id for f in findings}
        self.assertIn("HTTP-MISSING-HSTS", rules)
        self.assertIn("HTTP-MISSING-CSP", rules)
        self.assertIn("HTTP-COOKIE-FLAGS", rules)
        self.assertIn("HTTP-CORS-CREDENTIAL-REFLECTION", rules)
        self.assertNotIn("HTTP-MISSING-NOSNIFF", rules)

    def test_audit_web_url_against_loopback_http_server(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DummyHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            findings, exposure, meta = audit_web_url(f"http://127.0.0.1:{port}/health", timeout=5.0)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(meta["http_status"], 200)
        self.assertEqual(exposure.entries[0].port, port)
        rules = {f.rule_id for f in findings}
        self.assertIn("HTTP-BANNER-SERVER", rules)
        self.assertIn("HTTP-COOKIE-FLAGS", rules)
        self.assertIn("HTTP-CORS-CREDENTIAL-REFLECTION", rules)

    def test_json_api_content_type_tailors_csp_and_permissions_policy(self) -> None:
        hdrs = [("Content-Type", "application/json; charset=utf-8")]
        findings = evaluate_http_headers("https://api.example.com/v1", hdrs)
        by_rule = {f.rule_id: f for f in findings}
        self.assertEqual(by_rule["HTTP-MISSING-PERMISSIONS-POLICY"].raw_severity, "info")
        self.assertIn("default-src 'none'", by_rule["HTTP-MISSING-CSP"].remediation_hint)


if __name__ == "__main__":
    unittest.main()
