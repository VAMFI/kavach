"""Tests for infra fingerprinting, infra-aware fixgen, explain, and injection-safe verify."""

from __future__ import annotations

import http.server
import tempfile
import threading
import unittest
from pathlib import Path

from kavach.audit_web import audit_web_url
from kavach.correlate import correlate_findings
from kavach.fixgen import generate_fix_patches
from kavach.infra import detect_web_edge
from kavach.models import Finding
from kavach.verify import verify_all_from_posture, verify_finding_from_posture


class _ToggleHeaderHandler(http.server.BaseHTTPRequestHandler):
    emit_csp = False

    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "cloudflare")
        self.send_header("CF-Ray", "test123-YYZ")
        if self.emit_csp:
            self.send_header("Content-Security-Policy", "default-src 'self'")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestInfraExplainVerify(unittest.TestCase):
    def test_detect_web_edge_and_infra_matched_fixgen(self) -> None:
        self.assertEqual(detect_web_edge([("Server", "cloudflare"), ("CF-Ray", "abc")])["edge"], "cloudflare")
        self.assertEqual(detect_web_edge([("Server", "nginx/1.24.0")])["edge"], "nginx")
        self.assertEqual(detect_web_edge([("Server", "Caddy")])["edge"], "caddy")

        f_cf = Finding(
            tool="kavach-web",
            rule_id="HTTP-MISSING-CSP",
            title="Missing CSP",
            message="Missing CSP",
            category="tls-http",
            raw_severity="medium",
            artifact="https://example.com",
            detected_infra="cloudflare",
        )
        posture_cf = correlate_findings([f_cf], host="example.com").to_dict()
        self.assertIn("cloudflare", posture_cf["findings"][0]["research_query"].lower())

        with tempfile.TemporaryDirectory() as td:
            cf_dir = Path(td) / "cf"
            emitted_cf = generate_fix_patches(posture_cf, cf_dir)
            self.assertEqual([Path(e["file"]).name for e in emitted_cf], ["_headers"])
            self.assertFalse((cf_dir / "kavach-nginx-headers.conf").exists())

            f_unk = Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-CSP",
                title="Missing CSP",
                message="Missing CSP",
                category="tls-http",
                raw_severity="medium",
                artifact="https://example.com",
                detected_infra="unknown",
            )
            posture_unk = correlate_findings([f_unk], host="example.com").to_dict()
            unk_dir = Path(td) / "unk"
            emitted_unk = generate_fix_patches(posture_unk, unk_dir)
            self.assertEqual(emitted_unk, [])

    def test_verify_finding_transitions_still_open_to_resolved(self) -> None:
        _ToggleHeaderHandler.emit_csp = False
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ToggleHeaderHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/"
            findings, exp, meta = audit_web_url(url, timeout=3.0)
            posture = correlate_findings(
                findings,
                exposure=exp,
                metadata=meta,
                infra_context={"default_web_edge": "cloudflare"},
            ).to_dict()
            csp_finding = next(f for f in posture["findings"] if f["rule_id"] == "HTTP-MISSING-CSP")
            fp = csp_finding["fingerprint"]
            self.assertEqual(csp_finding["detected_infra"], "cloudflare")

            res1 = verify_finding_from_posture(posture, fp)
            self.assertEqual(res1["status"], "STILL_OPEN")

            _ToggleHeaderHandler.emit_csp = True
            res2 = verify_finding_from_posture(posture, fp)
            self.assertEqual(res2["status"], "RESOLVED")
        finally:
            server.shutdown()
            server.server_close()

    def test_verify_ignores_untrusted_json_commands_and_blocks_host_when_disabled(self) -> None:
        fake_posture = {
            "host": "srv",
            "findings": [
                {
                    "fingerprint": "deadbeef1234",
                    "tool": "kavach-host",
                    "rule_id": "SSH-PASSWORD-AUTH",
                    "verify_target": {"probe": "host_sshd", "cmd": "rm -rf /"},
                }
            ],
        }
        res = verify_finding_from_posture(fake_posture, "deadbeef1234", allow_host_probes=False)
        self.assertEqual(res["status"], "UNVERIFIABLE")

    def test_verify_all_batch_and_native_probe_routing(self) -> None:
        _ToggleHeaderHandler.emit_csp = False
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ToggleHeaderHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/"
            findings, exp, meta = audit_web_url(url, timeout=3.0)
            posture = correlate_findings(findings, exposure=exp, metadata=meta).to_dict()
            batch = verify_all_from_posture(posture, allow_host_probes=True)
            self.assertEqual(batch["total"], len(posture["findings"]))
            self.assertEqual(batch["unverifiable"], 0)
            self.assertEqual(batch["probe_coverage_pct"], 100.0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
