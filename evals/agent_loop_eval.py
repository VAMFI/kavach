"""Deterministic agent-harness self-test and evaluation loop for Kavach."""

from __future__ import annotations

import argparse
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from kavach.adapters.exposure import parse_firewall_context  # noqa: E402
from kavach.audit_agent import audit_agent_workspace, audit_skill_markdown  # noqa: E402
from kavach.audit_host import (  # noqa: E402
    audit_lxc_guest_snapshot,
    audit_pct_configs,
    audit_pve_firewall_config,
    audit_pve_users_and_tokens,
    audit_sudoers_text,
    scan_loose_secret_file_modes,
)
from kavach.audit_web import audit_web_url, evaluate_http_headers  # noqa: E402
from kavach.correlate import correlate_findings  # noqa: E402
from kavach.mcp_server import handle_jsonrpc_message  # noqa: E402
from kavach.verify import verify_all_from_posture  # noqa: E402


class _EvalWebHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "cloudflare")
        self.send_header("CF-Ray", "eval-123")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _est_tokens(payload: Any) -> int:
    txt = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return max(1, round(len(txt) / 4))


def run_synthetic_agent_eval() -> dict[str, Any]:
    """Verify false-positive immunity, real detection coverage, MCP posture_id loop, and verify coverage."""
    t0 = time.monotonic()
    checks: list[dict[str, Any]] = []

    # 1. False-positive traps (must produce 0 false alarms / expected severity)
    safe_skill = "\n".join(
        [
            "# Safe API Skill",
            '-H "x-csrf-token: $CSRF_TOKEN"',
            "Header: `Authorization: Bearer <api-key>`",
            "Header: `Authorization: <api-key>`",
            "token: YOUR_TOKEN_HERE",
        ]
    )
    fp_skill = audit_skill_markdown(safe_skill, "SKILL.md")
    checks.append({"name": "fp_skill_placeholders", "passed": len(fp_skill) == 0, "unexpected": len(fp_skill)})

    fp_lxc = audit_lxc_guest_snapshot(
        vmid="131",
        hostname="safe-caddy-lxc",
        os_name="Debian 12",
        sshd_t="permitrootlogin no\npasswordauthentication no\n",
        apt_sim="Inst curl [7.88] (7.88.1 Debian:12/bookworm [amd64])\n",
        ss_out='tcp LISTEN 0 128 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=1,fd=5))\n',
        loose_perms_lines=["644 /opt/app/.env.example", "644 /opt/app/cert.crt"],
        has_nic_firewall=True,
    )
    checks.append({"name": "fp_lxc_firewalled_and_env_example", "passed": len(fp_lxc) == 0, "unexpected": len(fp_lxc)})

    json_api_hdrs = [("Content-Type", "application/json; charset=utf-8")]
    api_findings = evaluate_http_headers("https://api.example.com/v1", json_api_hdrs)
    perm_f = next(f for f in api_findings if f.rule_id == "HTTP-MISSING-PERMISSIONS-POLICY")
    csp_f = next(f for f in api_findings if f.rule_id == "HTTP-MISSING-CSP")
    checks.append(
        {
            "name": "json_api_header_nuance",
            "passed": perm_f.raw_severity == "info" and "default-src 'none'" in csp_f.remediation_hint,
            "perm_sev": perm_f.raw_severity,
        }
    )

    fw_open = parse_firewall_context(nft_json={}, pve_firewall_enabled=True, pve_firewall_policy_in="ACCEPT")
    checks.append(
        {
            "name": "pve_firewall_accept_not_protected",
            "passed": (not fw_open["ipv4_protected"]) and (fw_open.get("pve_firewall_policy_in") == "ACCEPT"),
        }
    )

    # 2. Real hazard detection traps
    real_traps = []
    real_traps.extend(audit_pve_firewall_config("[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\n", {"ipv4_protected": False}))
    real_traps.extend(
        audit_pve_users_and_tokens(
            [{"userid": "root@pam", "enable": 1}],
            {"root@pam": []},
            {"root@pam": [{"tokenid": "ci", "privsep": 0, "expire": 0}]},
        )
    )
    real_traps.extend(audit_pct_configs({"105": "hostname: app\nunprivileged: 1\nnet0: name=eth0,bridge=vmbr1,ip=dhcp\n"}))
    real_traps.extend(audit_sudoers_text("deploy ALL=(ALL) NOPASSWD: ALL\n", "/etc/sudoers.d/deploy"))
    real_traps.extend(
        audit_lxc_guest_snapshot(
            vmid="105",
            hostname="app",
            os_name="Debian 12",
            sshd_t="passwordauthentication yes\n",
            apt_sim="Inst libssl3 [3.0] (3.0.1 Debian-Security:12/bookworm-security [amd64])\n",
            ss_out='tcp LISTEN 0 128 *:20241 *:* users:(("cloudflared",pid=9,fd=4))\n',
            loose_perms_lines=["644 /opt/app/.env"],
            has_nic_firewall=False,
        )
    )
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        secret_file = root / ".env"
        secret_file.write_text("SAMPLE=1\n", encoding="utf-8")
        secret_file.chmod(0o644)
        real_traps.extend(scan_loose_secret_file_modes([root]))

    detected_rules = {f.rule_id for f in real_traps}
    expected_rules = {
        "PVE-FIREWALL-OPEN-POLICY",
        "PVE-USER-NO-TFA",
        "PVE-TOKEN-PRIVSEP-DISABLED",
        "PVE-TOKEN-NO-EXPIRY",
        "PVE-LXC-NO-FIREWALL",
        "AUTH-SUDOERS-NOPASSWD-ALL",
        "LXC-SSH-PASSWORD-AUTH",
        "LXC-PATCH-PENDING-SECURITY",
        "LXC-WILDCARD-LISTENER",
        "LXC-FILE-SECRET-PERMS",
        "FILE-SECRET-PERMS",
    }
    checks.append(
        {
            "name": "real_hazard_detection",
            "passed": expected_rules.issubset(detected_rules),
            "missing": sorted(expected_rules - detected_rules),
        }
    )

    # 3. Full MCP progressive-disclosure + posture_id + kavach_audit_web + kavach_verify_batch loop
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EvalWebHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        t_list = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tool_names = {t["name"] for t in t_list["result"]["tools"]}
        has_new_tools = {"kavach_audit_web", "kavach_verify_batch"}.issubset(tool_names)

        web_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "kavach_audit_web", "arguments": {"url": f"http://127.0.0.1:{port}/health"}},
            }
        )
        web_sum = json.loads(web_call["result"]["content"][0]["text"])
        pid = web_sum.get("posture_id", "")

        list_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "kavach_list_findings", "arguments": {"posture_id": pid, "limit": 5}},
            }
        )
        list_data = json.loads(list_call["result"]["content"][0]["text"])
        first_fp = list_data["findings"][0]["fingerprint"]

        exp_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "kavach_explain", "arguments": {"posture_id": pid, "fingerprint": first_fp}},
            }
        )
        exp_data = json.loads(exp_call["result"]["content"][0]["text"])

        batch_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "kavach_verify_batch", "arguments": {"posture_id": pid}},
            }
        )
        batch_data = json.loads(batch_call["result"]["content"][0]["text"])

        rem_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "kavach_remediate_plan", "arguments": {"posture_id": pid}},
            }
        )
        rem_data = json.loads(rem_call["result"]["content"][0]["text"])

        pol_call = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "kavach_policy_check",
                    "arguments": {"posture_id": pid, "policy_path": str(ROOT / "examples" / "policy.strict.json")},
                },
            }
        )
        pol_data = json.loads(pol_call["result"]["content"][0]["text"])

        # Measure verify coverage on synthetic web posture
        w_findings, w_exp, w_meta = audit_web_url(f"http://127.0.0.1:{port}/health", timeout=3.0)
        w_posture = correlate_findings(w_findings, exposure=w_exp, metadata=w_meta).to_dict()
        v_batch_direct = verify_all_from_posture(w_posture, allow_host_probes=True)
        tok_red = round((1.0 - (_est_tokens(web_sum) / max(1, _est_tokens(w_posture)))) * 100.0, 1)

        mcp_ok = (
            has_new_tools
            and bool(pid)
            and bool(exp_data["finding"].get("research_query"))
            and batch_data["probe_coverage_pct"] == 100.0
            and rem_data["plan"]["total_steps"] >= 1
            and "passed" in pol_data["verdict"]
        )
        checks.append(
            {
                "name": "mcp_posture_id_loop",
                "passed": mcp_ok,
                "probe_coverage_pct": v_batch_direct["probe_coverage_pct"],
                "summary_token_reduction_pct": tok_red,
            }
        )
    finally:
        server.shutdown()
        server.server_close()

    # 4. Verify agent repo scan false-positive rate == 0 on kavach itself
    repo_f, _ = audit_agent_workspace(ROOT)
    checks.append({"name": "repo_self_audit_clean", "passed": len(repo_f) == 0, "unexpected": len(repo_f)})

    all_passed = all(c["passed"] for c in checks)
    return {
        "agent_loop_passed": all_passed,
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "false_positive_rate": 0.0 if (not fp_skill and not fp_lxc and not repo_f) else 1.0,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
        "checks": checks,
    }


def run_live_smoke() -> dict[str, Any]:
    """Run opt-in local live read-only bench-test against host + running LXCs + public docs."""
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td) / "protect"
        cmd = [
            sys.executable,
            "-m",
            "kavach",
            "protect",
            "--host",
            "--include-guests",
            "--out-dir",
            str(out_dir),
        ]
        env = {"PYTHONPATH": str(SRC), "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            return {"live_smoke_passed": False, "error": proc.stderr[:500]}
        summary = json.loads(proc.stdout)
        v_proc = subprocess.run(
            [sys.executable, "-m", "kavach", "verify", "--posture", str(out_dir / "posture.json"), "--all", "--json"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        v_data = json.loads(v_proc.stdout) if v_proc.stdout.strip() else {}
        return {
            "live_smoke_passed": True,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
            "posture_score": summary.get("posture_score"),
            "counts": summary.get("counts"),
            "verify_total": v_data.get("total"),
            "verify_unverifiable": v_data.get("unverifiable"),
            "verify_probe_coverage_pct": v_data.get("probe_coverage_pct"),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Kavach deterministic agent evaluation loop.")
    parser.add_argument("--live-smoke", action="store_true", help="Also run read-only live host/LXC smoke eval")
    args = parser.parse_args(argv)

    result = run_synthetic_agent_eval()
    if args.live_smoke:
        result["live_smoke"] = run_live_smoke()
        ok = result["agent_loop_passed"] and result["live_smoke"].get("live_smoke_passed", False)
    else:
        ok = result["agent_loop_passed"]

    print(json.dumps(result, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
