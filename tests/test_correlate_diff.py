"""Tests for exposure-aware correlation, skill routing, and baseline drift diff."""

from __future__ import annotations

import unittest
from pathlib import Path

from kavach.adapters import (
    parse_exposure_json,
    parse_lynis_report,
    parse_sarif_file,
    parse_testssl_json,
)
from kavach.correlate import correlate_findings
from kavach.diff import check_fail_threshold, diff_posture_dicts
from kavach.models import Finding

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestCorrelateAndDiff(unittest.TestCase):
    def test_exposure_aware_escalation_and_secret_floor(self) -> None:
        findings: list[Finding] = []
        findings.extend(parse_sarif_file(FIXTURES / "sample_trivy.sarif"))
        findings.extend(parse_sarif_file(FIXTURES / "sample_opengrep.sarif"))
        findings.extend(parse_sarif_file(FIXTURES / "sample_gitleaks.sarif"))
        lynis_findings, lynis_meta = parse_lynis_report(FIXTURES / "sample_lynis.dat")
        findings.extend(lynis_findings)
        findings.extend(parse_testssl_json(FIXTURES / "sample_testssl.json"))

        exposure = parse_exposure_json(FIXTURES / "sample_exposure.json")
        report = correlate_findings(findings, exposure=exposure, metadata=lynis_meta)

        by_rule = {(f.tool, f.rule_id): f for f in report.findings}

        # Public-facing SSH warning escalates from high -> critical
        ssh = by_rule[("lynis", "SSH-7408")]
        self.assertEqual(ssh.exposure_tier, "public-internet")
        self.assertEqual(ssh.effective_severity, "critical")
        self.assertEqual(ssh.recommended_skill, "linux-server-security-audit")
        self.assertEqual(ssh.safety_gate, "human-approval-lockout-safe")

        # Loopback redis Dockerfile misconfig de-escalates from high -> medium
        redis_iac = by_rule[("trivy", "DS002")]
        self.assertEqual(redis_iac.exposure_tier, "loopback-only")
        self.assertEqual(redis_iac.raw_severity, "high")
        self.assertEqual(redis_iac.effective_severity, "medium")

        # Public TLS medium finding escalates -> high
        hsts = by_rule[("testssl", "HSTS")]
        self.assertEqual(hsts.exposure_tier, "public-internet")
        self.assertEqual(hsts.effective_severity, "high")
        self.assertEqual(hsts.recommended_skill, "tls-http-surface-audit")

        # Secret never downgrades below high
        secret = by_rule[("gitleaks", "generic-api-key")]
        self.assertEqual(secret.effective_severity, "high")
        self.assertEqual(secret.safety_gate, "rotate-and-scrub-secret")

        # Deduplication verification: passing same list twice yields same finding count
        report_dup = correlate_findings(findings + findings, exposure=exposure)
        self.assertEqual(len(report_dup.findings), len(report.findings))

    def test_baseline_diff_and_fail_gate(self) -> None:
        base_f1 = Finding(
            tool="lynis",
            rule_id="KRNL-6000",
            title="Sysctl hardening",
            message="dmesg_restrict=0",
            category="host-hardening",
            raw_severity="medium",
            artifact="host:app-prod-01",
        )
        base_f2 = Finding(
            tool="trivy",
            rule_id="CVE-OLD",
            title="Old CVE",
            message="Fixed package",
            category="vuln-sbom",
            raw_severity="high",
            artifact="pkg/openssl",
        )
        base_report = correlate_findings([base_f1, base_f2]).to_dict()

        # Current resolves CVE-OLD, escalates KRNL-6000 to high, adds critical secret
        curr_f1 = Finding(
            tool="lynis",
            rule_id="KRNL-6000",
            title="Sysctl hardening",
            message="dmesg_restrict=0",
            category="host-hardening",
            raw_severity="high",
            artifact="host:app-prod-01",
        )
        curr_new = Finding(
            tool="gitleaks",
            rule_id="aws-key",
            title="Key leak",
            message="Secret detected",
            category="secret",
            raw_severity="critical",
            artifact="app/.env",
        )
        curr_report = correlate_findings([curr_f1, curr_new]).to_dict()

        diff = diff_posture_dicts(base_report, curr_report)
        self.assertEqual(len(diff.new), 1)
        self.assertEqual(len(diff.resolved), 1)
        self.assertEqual(len(diff.escalated), 1)
        self.assertEqual(diff.unchanged_count, 0)
        self.assertTrue(check_fail_threshold(diff, "high"))
        self.assertTrue(check_fail_threshold(diff, "critical"))


if __name__ == "__main__":
    unittest.main()
