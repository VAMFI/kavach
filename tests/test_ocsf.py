"""Tests for multi-cloud OCSF DetectionFinding adapter."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from kavach.adapters.ocsf import parse_ocsf_file
from kavach.correlate import correlate_findings

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class TestOcsfAdapter(unittest.TestCase):
    def test_prowler_ocsf_array_and_routing(self) -> None:
        findings = parse_ocsf_file(FIXTURES / "sample_prowler.ocsf.json")
        # PASS item skipped by default
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.tool, "prowler")
        self.assertEqual(f.category, "cloud-k8s")
        self.assertEqual(f.detected_infra, "aws:s3")
        self.assertEqual(f.exposure_tier, "public-internet")

        report = correlate_findings(findings, host="aws-prod")
        corr = report.findings[0]
        # High + public-internet escalates to critical
        self.assertEqual(corr.effective_severity, "critical")
        self.assertEqual(corr.recommended_skill, "cloud-k8s-ocsf-posture")

    def test_ocsf_jsonl_and_v1_1_single_object(self) -> None:
        rec1 = {
            "class_uid": 2004,
            "severity_id": 3,
            "status_code": "FAIL",
            "message": "Pod runs privileged",
            "metadata": {"event_code": "k8s_privileged_pod", "product": {"name": "Prowler"}},
            "resource": {"uid": "pod/default/api", "cloud_partition": "kubernetes", "type": "K8s::Pod"},
        }
        rec2 = {
            "class_uid": 2004,
            "severity_id": 2,
            "status": "pass",
            "metadata": {"event_code": "k8s_pass_check", "product": {"name": "Prowler"}},
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "findings.ocsf.jsonl"
            p.write_text(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n", encoding="utf-8")
            parsed = parse_ocsf_file(p)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].detected_infra, "kubernetes:K8s::Pod")
        self.assertEqual(parsed[0].raw_severity, "medium")


if __name__ == "__main__":
    unittest.main()
