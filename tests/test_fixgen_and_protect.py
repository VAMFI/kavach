"""Tests for safe drop-in patch generation and unified `kavach protect` workflow."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kavach.correlate import correlate_findings
from kavach.fixgen import generate_fix_patches
from kavach.models import Finding

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


class TestFixgenAndProtect(unittest.TestCase):
    def test_generate_fix_patches_precedence_and_excludes_rp_filter(self) -> None:
        findings = [
            Finding(
                tool="kavach-host",
                rule_id="SSH-PASSWORD-AUTH",
                title="Password auth enabled",
                message="PasswordAuthentication yes",
                category="host-hardening",
                raw_severity="high",
                artifact="host:srv:/etc/ssh/sshd_config",
            ),
            Finding(
                tool="kavach-host",
                rule_id="SYSCTL-KERNEL-DMESG_RESTRICT",
                title="dmesg unrestricted",
                message="Observed 0",
                category="host-hardening",
                raw_severity="low",
                artifact="host:srv:/etc/sysctl.d/",
            ),
            Finding(
                tool="kavach-web",
                rule_id="HTTP-MISSING-CSP",
                title="Missing CSP",
                message="Missing CSP",
                category="tls-http",
                raw_severity="medium",
                artifact="https://example.com",
                detected_infra="nginx",
            ),
        ]
        posture = correlate_findings(findings, host="srv-01").to_dict()

        with tempfile.TemporaryDirectory() as td:
            patch_dir = Path(td) / "patches"
            emitted = generate_fix_patches(posture, patch_dir)
            names = {Path(item["file"]).name for item in emitted}
            self.assertEqual(
                names,
                {"00-kavach-sshd.conf", "99-kavach-sysctl.conf", "kavach-nginx-headers.conf"},
            )

            mode = stat.S_IMODE(patch_dir.stat().st_mode)
            self.assertEqual(mode, 0o700)

            ssh_text = (patch_dir / "00-kavach-sshd.conf").read_text(encoding="utf-8")
            self.assertIn("PasswordAuthentication no", ssh_text)
            self.assertIn("sshd -t", ssh_text)

            sysctl_text = (patch_dir / "99-kavach-sysctl.conf").read_text(encoding="utf-8")
            self.assertIn("kernel.dmesg_restrict = 1", sysctl_text)
            self.assertNotIn("rp_filter", sysctl_text)
            self.assertNotIn("ip_forward", sysctl_text)
            self.assertTrue((patch_dir / "README-APPLY-SAFELY.md").is_file())

    def test_kavach_protect_end_to_end_cli(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "protect-out"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "kavach",
                    "protect",
                    "--repo",
                    str(ROOT),
                    "--sarif",
                    str(FIXTURES / "sample_trivy.sarif"),
                    "--ocsf",
                    str(FIXTURES / "sample_prowler.ocsf.json"),
                    "--vex",
                    str(FIXTURES / "sample_openvex.json"),
                    "--policy",
                    str(ROOT / "examples" / "policy.strict.json"),
                    "--emit-patches",
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            # sample_trivy + sample_prowler contain critical/high -> policy fails with exit code 2
            self.assertEqual(proc.returncode, 2, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["vex_suppressed_count"], 1)
            self.assertFalse(summary["policy_passed"])
            self.assertTrue((out_dir / "posture.json").is_file())
            self.assertTrue((out_dir / "posture.sarif").is_file())
            self.assertTrue((out_dir / "agent-brief.md").is_file())
            self.assertTrue((out_dir / "remediation-plan.md").is_file())
            self.assertTrue((out_dir / "policy-verdict.json").is_file())
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)

    def test_protect_targets_manifest(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            manifest = td_p / "targets.json"
            manifest.write_text(
                json.dumps({"sarif": [str(FIXTURES / "sample_trivy.sarif")], "host_name": "fleet-test"}),
                encoding="utf-8",
            )
            out_dir = td_p / "out"
            proc = subprocess.run(
                [sys.executable, "-m", "kavach", "protect", "--targets", str(manifest), "--out-dir", str(out_dir)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["host"], "fleet-test")


if __name__ == "__main__":
    unittest.main()
