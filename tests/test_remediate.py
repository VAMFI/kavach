"""Tests for lockout-safe remediation runbook generation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kavach.correlate import correlate_findings
from kavach.models import Finding
from kavach.remediate import build_remediation_plan, format_remediation_markdown

ROOT = Path(__file__).resolve().parent.parent


class TestRemediatePlan(unittest.TestCase):
    def test_phases_and_lockout_rollback_guards(self) -> None:
        findings = [
            Finding(
                tool="gitleaks",
                rule_id="api-token",
                title="Token leak",
                message="Secret detected",
                category="secret",
                raw_severity="high",
                artifact=".env",
            ),
            Finding(
                tool="kavach-host",
                rule_id="SSH-PASSWORD-AUTH",
                title="SSH password auth enabled",
                message="PasswordAuthentication yes",
                category="host-hardening",
                raw_severity="high",
                artifact="host:srv-01:/etc/ssh/sshd_config",
            ),
            Finding(
                tool="trivy",
                rule_id="CVE-2024-1234",
                title="Package vuln",
                message="Upgrade pkg",
                category="vuln-sbom",
                raw_severity="medium",
                artifact="Dockerfile",
            ),
        ]
        report = correlate_findings(findings, host="srv-01").to_dict()
        plan = build_remediation_plan(report)

        self.assertEqual(plan["total_steps"], 3)
        by_phase = {p["id"]: p["steps"] for p in plan["phases"]}
        self.assertEqual(len(by_phase["phase-1-secrets"]), 1)
        self.assertEqual(len(by_phase["phase-2-lockout-safe"]), 1)
        self.assertEqual(len(by_phase["phase-3-code-deps"]), 1)

        ssh_step = by_phase["phase-2-lockout-safe"][0]
        self.assertTrue(ssh_step["requires_human_approval"])
        self.assertIn("sshd -t", ssh_step["syntax_check"])
        self.assertIn("systemd-run --on-active=120s", ssh_step["rollback_guard"])

        md = format_remediation_markdown(plan)
        self.assertIn("Lockout-Safe Remediation Plan", md)
        self.assertIn("Phase 2", md)

    def test_remediate_plan_cli(self) -> None:
        report = correlate_findings(
            [
                Finding(
                    tool="kavach-host",
                    rule_id="FIRE-NO-HOST-FIREWALL",
                    title="Missing firewall",
                    message="No drop policy",
                    category="host-hardening",
                    raw_severity="high",
                    artifact="host:srv-01:firewall",
                )
            ],
            host="srv-01",
        ).to_dict()

        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        with tempfile.TemporaryDirectory() as td:
            p_path = Path(td) / "posture.json"
            p_path.write_text(json.dumps(report), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "kavach", "remediate-plan", "--posture", str(p_path), "--json"],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["total_steps"], 1)


if __name__ == "__main__":
    unittest.main()
