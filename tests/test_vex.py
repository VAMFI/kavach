"""Tests for scoped OpenVEX v0.2.0 and CycloneDX VEX filtering."""

from __future__ import annotations

import unittest
from pathlib import Path

from kavach.correlate import correlate_findings
from kavach.models import Finding
from kavach.vex import apply_vex_filter, load_vex_file

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestVexFiltering(unittest.TestCase):
    def test_openvex_scoped_suppression_does_not_suppress_unrelated_package(self) -> None:
        stmts = load_vex_file(FIXTURES / "sample_openvex.json")
        f_openssl = Finding(
            tool="trivy",
            rule_id="CVE-2024-10001",
            title="openssl buffer overflow",
            message="Package openssl 3.0.11 vulnerable",
            category="vuln-sbom",
            raw_severity="high",
            artifact="container/nginx/Dockerfile",
        )
        f_unrelated = Finding(
            tool="trivy",
            rule_id="CVE-2024-10001",
            title="unrelated-custom-lib overflow",
            message="Package unrelated-custom-lib 1.0 vulnerable",
            category="vuln-sbom",
            raw_severity="high",
            artifact="services/billing/requirements.txt",
        )
        kept, suppressed = apply_vex_filter([f_openssl, f_unrelated], stmts)
        self.assertEqual(len(suppressed), 1)
        self.assertEqual(suppressed[0]["justification"], "vulnerable_code_not_in_execute_path")
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].artifact, "services/billing/requirements.txt")

    def test_cyclonedx_vex_bom_ref_resolution(self) -> None:
        stmts = load_vex_file(FIXTURES / "sample_cyclonedx_vex.json")
        self.assertEqual(len(stmts), 1)
        self.assertEqual(stmts[0]["format"], "cyclonedx-vex")

        f_openssl = Finding(
            tool="trivy",
            rule_id="CVE-2024-10001",
            title="openssl vulnerability",
            message="openssl 3.0.11",
            category="vuln-sbom",
            raw_severity="critical",
            artifact="Dockerfile",
        )
        report = correlate_findings([f_openssl], vex_statements=stmts)
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(report.metadata["vex_suppressed_count"], 1)


if __name__ == "__main__":
    unittest.main()
