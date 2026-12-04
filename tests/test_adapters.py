"""Tests for scanner and socket exposure adapters."""

from __future__ import annotations

import unittest
from pathlib import Path

from kavach.adapters import (
    parse_exposure_json,
    parse_lynis_report,
    parse_sarif_file,
    parse_ss_output,
    parse_testssl_json,
)
from kavach.adapters.exposure import classify_bind_address
from kavach.adapters.testssl import parse_testssl_data

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestAdapters(unittest.TestCase):
    def test_lynis_parser(self) -> None:
        findings, meta = parse_lynis_report(FIXTURES / "sample_lynis.dat")
        self.assertEqual(meta["hostname"], "app-prod-01")
        self.assertEqual(meta["hardening_index"], "64")
        self.assertEqual(len(findings), 4)
        by_rule = {f.rule_id: f for f in findings}
        self.assertEqual(by_rule["SSH-7408"].raw_severity, "high")
        self.assertEqual(by_rule["KRNL-6000"].raw_severity, "medium")
        self.assertEqual(by_rule["BANN-7126"].raw_severity, "low")

    def test_testssl_nested_and_flat(self) -> None:
        nested = parse_testssl_json(FIXTURES / "sample_testssl.json")
        self.assertEqual(len(nested), 2)  # OK item filtered out by default
        self.assertEqual(nested[0].category, "tls-http")
        self.assertEqual(nested[0].artifact, "api.example.com:443")

        flat_payload = [
            {
                "id": "BEAST",
                "severity": "MEDIUM",
                "finding": "TLS 1.0 CBC cipher vulnerable",
                "ip": "203.0.113.10",
                "port": "443",
            },
            {
                "id": "FS",
                "severity": "OK",
                "finding": "Forward secrecy supported",
                "ip": "203.0.113.10",
                "port": "443",
            },
        ]
        flat_filtered = parse_testssl_data(flat_payload)
        self.assertEqual(len(flat_filtered), 1)
        flat_all = parse_testssl_data(flat_payload, include_info=True)
        self.assertEqual(len(flat_all), 2)

    def test_sarif_native_trivy_opengrep_gitleaks(self) -> None:
        trivy = parse_sarif_file(FIXTURES / "sample_trivy.sarif")
        self.assertEqual(len(trivy), 2)
        self.assertEqual(trivy[0].category, "vuln-sbom")
        self.assertEqual(trivy[0].raw_severity, "critical")
        self.assertEqual(trivy[1].category, "iac")
        self.assertEqual(trivy[1].raw_severity, "high")

        opengrep = parse_sarif_file(FIXTURES / "sample_opengrep.sarif")
        self.assertEqual(len(opengrep), 1)
        self.assertEqual(opengrep[0].category, "sast")
        self.assertEqual(opengrep[0].line, 42)

        gitleaks = parse_sarif_file(FIXTURES / "sample_gitleaks.sarif")
        self.assertEqual(len(gitleaks), 1)
        self.assertEqual(gitleaks[0].category, "secret")
        self.assertEqual(gitleaks[0].raw_severity, "high")

    def test_exposure_ss_and_json(self) -> None:
        ss_text = (FIXTURES / "sample_exposure_ss.txt").read_text(encoding="utf-8")
        prof = parse_ss_output(ss_text, host="app-prod-01")
        self.assertEqual(len(prof.entries), 4)
        tiers = {e.port: e.exposure_tier for e in prof.entries}
        self.assertEqual(tiers[443], "public-internet")
        self.assertEqual(tiers[22], "public-internet")
        self.assertEqual(tiers[6379], "loopback-only")
        self.assertEqual(tiers[5432], "loopback-only")

        lan_ip = ".".join(("10", "0", "0", "50"))
        self.assertEqual(classify_bind_address(lan_ip), "lan-vpn")

        prof_json = parse_exposure_json(FIXTURES / "sample_exposure.json")
        self.assertEqual(prof_json.default_inbound_policy, "drop")
        self.assertEqual(prof_json.public_endpoints, ["https://api.example.com"])

        tlnp = "\n".join(
            [
                "State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess",
                'LISTEN 0 4096 *:20241 *:* users:(("cloudflared",pid=9,fd=4))',
                'LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=2,fd=3))',
            ]
        )
        tlnp_prof = parse_ss_output(tlnp, host="lxc-104")
        self.assertEqual([(e.port, e.exposure_tier) for e in tlnp_prof.entries], [(20241, "public-internet"), (5432, "loopback-only")])


if __name__ == "__main__":
    unittest.main()
