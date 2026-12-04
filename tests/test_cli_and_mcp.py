"""End-to-end CLI and MCP JSON-RPC 2.0 stdio integration tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "kavach", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


class TestCliAndMcp(unittest.TestCase):
    def test_doctor_and_scan_dry_run(self) -> None:
        doc = _run_cli("doctor", "--json")
        self.assertEqual(doc.returncode, 0, doc.stderr)
        payload = json.loads(doc.stdout)
        self.assertIn("tools", payload)
        self.assertTrue(any(t["name"] == "trivy" for t in payload["tools"]))

        with tempfile.TemporaryDirectory() as td:
            scan = _run_cli("scan", "--target", str(ROOT), "--out-dir", td, "--dry-run")
            self.assertEqual(scan.returncode, 0, scan.stderr)
            scan_data = json.loads(scan.stdout)
            self.assertTrue(scan_data["dry_run"])

    def test_correlate_diff_and_skill_map_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            base_json = td_path / "base.json"
            curr_json = td_path / "curr.json"
            curr_sarif = td_path / "curr.sarif"
            curr_md = td_path / "brief.md"
            curr_plan = td_path / "plan.md"

            # Baseline with only Lynis
            r1 = _run_cli(
                "correlate",
                "--lynis",
                str(FIXTURES / "sample_lynis.dat"),
                "--exposure-ss",
                str(FIXTURES / "sample_exposure_ss.txt"),
                "--json-out",
                str(base_json),
                "--md-out",
                str(td_path / "base.md"),
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)

            # Current adds Trivy + Opengrep + Gitleaks + testssl
            r2 = _run_cli(
                "correlate",
                "--lynis",
                str(FIXTURES / "sample_lynis.dat"),
                "--sarif",
                str(FIXTURES / "sample_trivy.sarif"),
                "--sarif",
                str(FIXTURES / "sample_opengrep.sarif"),
                "--sarif",
                str(FIXTURES / "sample_gitleaks.sarif"),
                "--testssl",
                str(FIXTURES / "sample_testssl.json"),
                "--exposure",
                str(FIXTURES / "sample_exposure.json"),
                "--json-out",
                str(curr_json),
                "--sarif-out",
                str(curr_sarif),
                "--md-out",
                str(curr_md),
                "--plan-out",
                str(curr_plan),
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertTrue(curr_sarif.is_file())
            self.assertTrue(curr_plan.is_file())
            sarif_doc = json.loads(curr_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")

            # Round-trip SARIF back into correlate preserving categories
            rt = _run_cli("correlate", "--sarif", str(curr_sarif), "--json")
            self.assertEqual(rt.returncode, 0, rt.stderr)
            rt_data = json.loads(rt.stdout)
            self.assertIn("tls-http-surface-audit", rt_data["skill_summary"])

            # Explain CLI
            first_fp = rt_data["findings"][0]["fingerprint"]
            exp_proc = _run_cli("explain", "--posture", str(curr_json), "--fingerprint", first_fp, "--json")
            self.assertEqual(exp_proc.returncode, 0, exp_proc.stderr)
            self.assertEqual(json.loads(exp_proc.stdout)["fingerprint"], first_fp)

            # Diff should exit 2 when --fail-on high triggers on new critical/high regressions
            d_fail = _run_cli(
                "diff",
                "--baseline",
                str(base_json),
                "--current",
                str(curr_json),
                "--fail-on",
                "high",
                "--json",
            )
            self.assertEqual(d_fail.returncode, 2)
            diff_data = json.loads(d_fail.stdout)
            self.assertGreater(len(diff_data["new"]), 0)

            # Skill map CLI
            smap = _run_cli("skill-map", "--posture", str(curr_json), "--json")
            self.assertEqual(smap.returncode, 0, smap.stderr)
            smap_data = json.loads(smap.stdout)
            self.assertIn("backend-sast-secrets-audit", smap_data["skills"])

    def test_mcp_stdio_default_offline_and_opt_in_live_audit(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            posture_path = td_path / "posture.json"
            _run_cli(
                "correlate",
                "--sarif",
                str(FIXTURES / "sample_trivy.sarif"),
                "--json-out",
                str(posture_path),
                "--md-out",
                str(td_path / "b.md"),
            )

            requests = [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test"}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "kavach_doctor", "arguments": {}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "kavach_remediate_plan",
                        "arguments": {"posture_path": str(posture_path)},
                    },
                },
            ]
            stdin_blob = "\n".join(json.dumps(r) for r in requests) + "\n"

            # Default offline+repo mode: 12 tools (includes kavach_audit_web + kavach_verify_batch, no kavach_audit_host)
            proc = subprocess.run(
                [sys.executable, "-m", "kavach", "mcp"],
                cwd=str(ROOT),
                env=env,
                input=stdin_blob,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(lines), 4)
            tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
            self.assertEqual(
                tool_names,
                {
                    "kavach_doctor",
                    "kavach_correlate",
                    "kavach_list_findings",
                    "kavach_explain",
                    "kavach_verify",
                    "kavach_verify_batch",
                    "kavach_diff_baseline",
                    "kavach_skill_map",
                    "kavach_remediate_plan",
                    "kavach_audit_agent",
                    "kavach_audit_web",
                    "kavach_policy_check",
                },
            )
            rem_payload = json.loads(lines[3]["result"]["content"][0]["text"])
            self.assertIn("plan", rem_payload)

            # Progressive disclosure MCP round-trip using cached posture_id (summary -> list -> explain -> verify_batch)
            prog_reqs = "\n".join(
                [
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 10,
                            "method": "tools/call",
                            "params": {
                                "name": "kavach_correlate",
                                "arguments": {"sarif_paths": [str(FIXTURES / "sample_trivy.sarif")]},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "tools/call",
                            "params": {
                                "name": "kavach_list_findings",
                                "arguments": {"posture_id": "latest", "min_severity": "high", "limit": 5},
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 12,
                            "method": "tools/call",
                            "params": {
                                "name": "kavach_verify_batch",
                                "arguments": {"posture_id": "latest"},
                            },
                        }
                    ),
                ]
            ) + "\n"
            prog_proc = subprocess.run(
                [sys.executable, "-m", "kavach", "mcp"],
                cwd=str(ROOT),
                env=env,
                input=prog_reqs,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(prog_proc.returncode, 0, prog_proc.stderr)
            prog_lines = [json.loads(line) for line in prog_proc.stdout.splitlines() if line.strip()]
            corr_sum = json.loads(prog_lines[0]["result"]["content"][0]["text"])
            self.assertIn("top_blockers", corr_sum)
            self.assertTrue(corr_sum.get("posture_id", "").startswith("posture-"))
            self.assertNotIn("brief_markdown", corr_sum)
            list_res = json.loads(prog_lines[1]["result"]["content"][0]["text"])
            self.assertGreaterEqual(list_res["total_matched"], 1)
            batch_res = json.loads(prog_lines[2]["result"]["content"][0]["text"])
            self.assertEqual(batch_res["total"], 2)

            # Opt-in live host mode: 13 tools (includes kavach_audit_host)
            opt_in_req = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                ]
            ) + "\n"
            proc_live = subprocess.run(
                [sys.executable, "-m", "kavach", "mcp", "--allow-live-host-audit"],
                cwd=str(ROOT),
                env=env,
                input=opt_in_req,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_live.returncode, 0, proc_live.stderr)
            live_tools = {t["name"] for t in json.loads(proc_live.stdout)["result"]["tools"]}
            self.assertIn("kavach_audit_host", live_tools)
            self.assertEqual(len(live_tools), 13)

            # Manifest pinning check
            man_proc = _run_cli("mcp", "--print-manifest")
            self.assertEqual(man_proc.returncode, 0, man_proc.stderr)
            manifest = json.loads(man_proc.stdout)
            self.assertEqual(manifest["tool_count"], 12)
            self.assertEqual(len(manifest["bundle_sha256"]), 64)

            # audit-agent --path alias & verify --all CLI
            ag_proc = _run_cli("audit-agent", "--path", str(ROOT), "--json")
            self.assertEqual(ag_proc.returncode, 0, ag_proc.stderr)
            v_all = _run_cli("verify", "--posture", str(posture_path), "--all", "--json")
            self.assertEqual(v_all.returncode, 3, v_all.stderr)
            self.assertEqual(json.loads(v_all.stdout)["total"], 2)


if __name__ == "__main__":
    unittest.main()
