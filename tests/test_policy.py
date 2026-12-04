"""Tests for Policy-as-Code gate and time-bounded waivers."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

from kavach.correlate import correlate_findings
from kavach.models import ExposureEntry, ExposureProfile, Finding
from kavach.policy import evaluate_policy

ROOT = Path(__file__).resolve().parent.parent


class TestPolicyGate(unittest.TestCase):
    def _sample_posture(self) -> dict:
        f_high = Finding(
            tool="kavach-web",
            rule_id="HTTP-MISSING-CSP",
            title="Missing CSP",
            message="Missing CSP header",
            category="tls-http",
            raw_severity="high",
            artifact="https://api.example.com",
        )
        exp = ExposureProfile(
            host="srv-01",
            entries=[
                ExposureEntry(
                    protocol="tcp",
                    bind_address="0.0.0.0",
                    port=8080,
                    process="dev-admin",
                    exposure_tier="public-internet",
                )
            ],
            firewall_summary={"ipv6_parity_gap": True},
        )
        return correlate_findings([f_high], exposure=exp, host="srv-01").to_dict()

    def test_policy_violations_waivers_and_expiry(self) -> None:
        posture = self._sample_posture()
        fp = posture["findings"][0]["fingerprint"]

        # Fails without waivers
        strict = {
            "min_posture_score": 95,
            "max_critical": 0,
            "max_high": 0,
            "require_firewall_ipv6_parity": True,
            "allow_public_ports": [443],
            "waivers": [],
        }
        verdict = evaluate_policy(posture, strict, today=date(2026, 12, 3))
        self.assertFalse(verdict["passed"])
        codes = {v["code"] for v in verdict["violations"]}
        self.assertIn("MAX_HIGH_EXCEEDED", codes)
        self.assertIn("MIN_SCORE_BELOW_THRESHOLD", codes)
        self.assertIn("IPV6_FIREWALL_PARITY_GAP", codes)
        self.assertIn("UNEXPECTED_PUBLIC_PORT", codes)

        # Active waiver suppresses max_high violation
        waived_policy = {
            "min_posture_score": 70,
            "max_critical": 0,
            "max_high": 0,
            "waivers": [{"fingerprint": fp, "reason": "Scheduled CSP rollout", "expires": "2026-12-31"}],
        }
        v_ok = evaluate_policy(posture, waived_policy, today=date(2026, 12, 3))
        self.assertTrue(v_ok["passed"])
        self.assertEqual(v_ok["waived_count"], 1)

        # Expired waiver fails explicitly
        v_exp = evaluate_policy(posture, waived_policy, today=date(2027, 1, 2))
        self.assertFalse(v_exp["passed"])
        self.assertEqual(v_exp["violations"][0]["code"], "EXPIRED_WAIVER")

    def test_policy_check_cli_exit_code_2(self) -> None:
        posture = self._sample_posture()
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        with tempfile.TemporaryDirectory() as td:
            p_file = Path(td) / "posture.json"
            p_file.write_text(json.dumps(posture), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "kavach",
                    "policy-check",
                    "--posture",
                    str(p_file),
                    "--policy",
                    str(ROOT / "examples" / "policy.strict.json"),
                    "--json",
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertFalse(data["passed"])


if __name__ == "__main__":
    unittest.main()
