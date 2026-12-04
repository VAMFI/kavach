"""Unified CLI entrypoint for Kavach."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from kavach import __version__
from kavach.adapters import (
    parse_exposure_json,
    parse_lynis_report,
    parse_sarif_file,
    parse_ss_output,
    parse_testssl_json,
)
from kavach.audit_host import collect_host_findings
from kavach.audit_web import audit_web_url
from kavach.brief import format_diff_brief, format_posture_brief
from kavach.correlate import correlate_findings
from kavach.diff import check_fail_threshold, diff_posture_files
from kavach.mcp_server import run_mcp_stdio
from kavach.models import ExposureProfile, Finding, PostureReport
from kavach.redact import redact_obj
from kavach.remediate import build_remediation_plan, format_remediation_markdown
from kavach.runner import capture_local_exposure, detect_tools, run_local_scan
from kavach.sarif_export import report_to_sarif


def _write_text(path: str | None, content: str) -> None:
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _emit_report_outputs(report: PostureReport, args: argparse.Namespace) -> None:
    brief_md = format_posture_brief(report, max_findings=getattr(args, "max_findings", 20))
    if getattr(args, "json_out", None):
        _write_text(args.json_out, json.dumps(report.to_dict(), indent=2) + "\n")
    if getattr(args, "sarif_out", None):
        _write_text(args.sarif_out, json.dumps(report_to_sarif(report), indent=2) + "\n")
    if getattr(args, "md_out", None):
        _write_text(args.md_out, brief_md)
    if getattr(args, "plan_out", None):
        plan = build_remediation_plan(report.to_dict())
        _write_text(args.plan_out, format_remediation_markdown(plan))

    if getattr(args, "json_stdout", False):
        print(json.dumps(report.to_dict(), indent=2))
    elif not getattr(args, "md_out", None):
        sys.stdout.write(brief_md)
    else:
        print(
            f"Correlated {len(report.findings)} finding(s) for '{report.host}': "
            f"score {report.posture_score}/100 ({report.grade})"
        )


def _cmd_doctor(args: argparse.Namespace) -> int:
    tools = detect_tools()
    if args.json:
        print(json.dumps({"version": __version__, "tools": tools}, indent=2))
        return 0

    print(f"kavach {__version__} — Defensive OSS Tool Doctor")
    for item in tools:
        status = "OK" if item["installed"] else "MISSING"
        detail = item["path"] if item["installed"] else f"install: {item['install_hint']}"
        print(f"  [{status:7s}] {item['name']:12s} ({item['layer']:15s}) -> {detail}")
    return 0


def _cmd_capture_exposure(args: argparse.Namespace) -> int:
    profile = capture_local_exposure(host=args.host, include_udp=args.include_udp)
    payload = json.dumps(profile.to_dict(), indent=2) + "\n"
    if args.output:
        _write_text(args.output, payload)
        print(f"Wrote exposure profile ({len(profile.entries)} socket(s)) -> {args.output}")
    else:
        sys.stdout.write(payload)
    return 0


def _cmd_audit_host(args: argparse.Namespace) -> int:
    findings, exposure, meta = collect_host_findings(host=args.host, include_udp=args.include_udp)
    report = correlate_findings(findings, exposure=exposure, host=exposure.host, metadata=meta)
    _emit_report_outputs(report, args)
    return 0


def _cmd_audit_web(args: argparse.Namespace) -> int:
    findings, exposure, meta = audit_web_url(args.url, timeout=args.timeout)
    report = correlate_findings(findings, exposure=exposure, host=exposure.host, metadata=meta)
    _emit_report_outputs(report, args)
    return 0


def _cmd_correlate(args: argparse.Namespace) -> int:
    findings: list[Finding] = []
    lynis_meta: dict[str, Any] = {}

    for path in args.sarif or []:
        findings.extend(parse_sarif_file(path))
    for path in args.lynis or []:
        f_list, meta = parse_lynis_report(path)
        findings.extend(f_list)
        lynis_meta.update(meta)
    for path in args.testssl or []:
        findings.extend(parse_testssl_json(path, include_info=args.include_info))

    exposure: ExposureProfile | None = None
    if args.exposure:
        exposure = parse_exposure_json(args.exposure)
    elif args.exposure_ss:
        ss_text = Path(args.exposure_ss).read_text(encoding="utf-8")
        exposure = parse_ss_output(ss_text, host=args.host or "localhost", include_udp=args.include_udp)

    host = args.host or (exposure.host if exposure else "") or lynis_meta.get("hostname") or "localhost"
    report = correlate_findings(findings, exposure=exposure, host=host, metadata=lynis_meta)
    _emit_report_outputs(report, args)
    return 0


def _cmd_remediate_plan(args: argparse.Namespace) -> int:
    posture_data = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    plan = build_remediation_plan(posture_data)
    md = format_remediation_markdown(plan)

    if args.json_out:
        _write_text(args.json_out, json.dumps(plan, indent=2) + "\n")
    if args.md_out:
        _write_text(args.md_out, md)

    if args.json_stdout:
        print(json.dumps(plan, indent=2))
    elif not args.md_out:
        sys.stdout.write(md)
    else:
        print(f"Generated lockout-safe remediation plan ({plan['total_steps']} step(s)) -> {args.md_out}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    diff = diff_posture_files(args.baseline, args.current)
    diff_dict = redact_obj(diff.to_dict())
    brief_md = format_diff_brief(diff)

    if args.json_out:
        _write_text(args.json_out, json.dumps(diff_dict, indent=2) + "\n")
    if args.md_out:
        _write_text(args.md_out, brief_md)

    if args.json_stdout:
        print(json.dumps(diff_dict, indent=2))
    elif not args.md_out:
        sys.stdout.write(brief_md)

    if check_fail_threshold(diff, args.fail_on):
        return 2
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    res = run_local_scan(Path(args.target), Path(args.out_dir), dry_run=args.dry_run)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_skill_map(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in data.get("findings", []):
        if not isinstance(item, dict):
            continue
        skill = str(item.get("recommended_skill") or "linux-server-security-audit")
        grouped.setdefault(skill, []).append(
            {
                "severity": item.get("effective_severity"),
                "rule": f"{item.get('tool')}/{item.get('rule_id')}",
                "artifact": item.get("artifact"),
                "safety_gate": item.get("safety_gate"),
            }
        )
    cleaned = redact_obj(grouped)
    if args.json:
        print(json.dumps({"host": data.get("host", "localhost"), "skills": cleaned}, indent=2))
        return 0
    print(f"Kavach Skill Map — {data.get('host', 'localhost')}")
    for skill, items in cleaned.items():
        print(f"\n- {skill} ({len(items)} finding(s))")
        for it in items:
            print(f"    [{str(it['severity']).upper()}] {it['rule']} @ {it['artifact']} (gate: {it['safety_gate']})")
    return 0


def _add_report_output_flags(parser: argparse.ArgumentParser, include_plan: bool = True) -> None:
    parser.add_argument("--max-findings", type=int, default=20, help="Max findings in Markdown Action Packet")
    parser.add_argument("--sarif-out", help="Write unified OASIS SARIF 2.1.0 output")
    parser.add_argument("--json-out", help="Write correlated PostureReport JSON")
    parser.add_argument("--md-out", help="Write Markdown Action Packet")
    if include_plan:
        parser.add_argument("--plan-out", help="Write lockout-safe remediation runbook Markdown")
    parser.add_argument("--json", dest="json_stdout", action="store_true", help="Print PostureReport JSON to stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kavach",
        description="Agent-first defensive server security normalizer, native auditor, correlator, and MCP server.",
    )
    parser.add_argument("--version", action="version", version=f"kavach {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check installed defensive OSS scanners")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_doc.set_defaults(func=_cmd_doctor)

    p_exp = sub.add_parser("capture-exposure", help="Capture read-only local `ss -tulnp` + firewall exposure profile")
    p_exp.add_argument("--host", help="Override host label")
    p_exp.add_argument("--include-udp", action="store_true", help="Include UDP UNCONN sockets")
    p_exp.add_argument("--output", help="Write exposure JSON to file")
    p_exp.set_defaults(func=_cmd_capture_exposure)

    p_ahost = sub.add_parser("audit-host", help="Run zero-dep read-only Linux + conditional Proxmox VE host audit")
    p_ahost.add_argument("--host", help="Override host label")
    p_ahost.add_argument("--include-udp", action="store_true", help="Include UDP UNCONN sockets")
    _add_report_output_flags(p_ahost, include_plan=True)
    p_ahost.set_defaults(func=_cmd_audit_host)

    p_aweb = sub.add_parser("audit-web", help="Run strictly passive TLS & HTTP security header audit on authorized URL")
    p_aweb.add_argument("--url", required=True, help="Authorized http:// or https:// URL")
    p_aweb.add_argument("--timeout", type=float, default=10.0, help="Network timeout seconds")
    _add_report_output_flags(p_aweb, include_plan=True)
    p_aweb.set_defaults(func=_cmd_audit_web)

    p_corr = sub.add_parser("correlate", help="Normalize, redact, and correlate scanner outputs")
    p_corr.add_argument("--sarif", action="append", help="Path to SARIF 2.1.0 file (repeatable)")
    p_corr.add_argument("--lynis", action="append", help="Path to lynis-report.dat (repeatable)")
    p_corr.add_argument("--testssl", action="append", help="Path to testssl.sh JSON file (repeatable)")
    p_corr.add_argument("--exposure", help="Path to structured exposure JSON")
    p_corr.add_argument("--exposure-ss", help="Path to captured `ss -tulnp` text output")
    p_corr.add_argument("--host", help="Target host label")
    p_corr.add_argument("--include-info", action="store_true", help="Include INFO/OK testssl entries")
    p_corr.add_argument("--include-udp", action="store_true", help="Include UDP UNCONN sockets when parsing --exposure-ss")
    _add_report_output_flags(p_corr, include_plan=True)
    p_corr.set_defaults(func=_cmd_correlate)

    p_rem = sub.add_parser("remediate-plan", help="Generate lockout-safe human-approved remediation runbook")
    p_rem.add_argument("--posture", required=True, help="Path to posture.json")
    p_rem.add_argument("--json-out", help="Write remediation JSON to file")
    p_rem.add_argument("--md-out", help="Write remediation Markdown to file")
    p_rem.add_argument("--json", dest="json_stdout", action="store_true", help="Print remediation JSON to stdout")
    p_rem.set_defaults(func=_cmd_remediate_plan)

    p_diff = sub.add_parser("diff", help="Compare baseline vs current posture.json files")
    p_diff.add_argument("--baseline", required=True, help="Baseline posture.json path")
    p_diff.add_argument("--current", required=True, help="Current posture.json path")
    p_diff.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit 2 if any new or escalated finding meets/exceeds this severity",
    )
    p_diff.add_argument("--json-out", help="Write diff JSON to file")
    p_diff.add_argument("--md-out", help="Write diff Markdown to file")
    p_diff.add_argument("--json", dest="json_stdout", action="store_true", help="Print diff JSON to stdout")
    p_diff.set_defaults(func=_cmd_diff)

    p_scan = sub.add_parser("scan", help="Run installed read-only local scanners and correlate results")
    p_scan.add_argument("--target", default=".", help="Target local directory to scan read-only")
    p_scan.add_argument("--out-dir", default=".kavach-out", help="Output directory for scan artifacts")
    p_scan.add_argument("--dry-run", action="store_true", help="Print planned read-only commands without running")
    p_scan.set_defaults(func=_cmd_scan)

    p_map = sub.add_parser("skill-map", help="Group posture findings by recommended /skill-foundry skill")
    p_map.add_argument("--posture", required=True, help="Path to posture.json")
    p_map.add_argument("--json", action="store_true", help="Emit JSON output")
    p_map.set_defaults(func=_cmd_skill_map)

    p_mcp = sub.add_parser("mcp", help="Run read-only MCP JSON-RPC 2.0 stdio server")
    p_mcp.add_argument(
        "--allow-live-host-audit",
        action="store_true",
        help="Opt-in to expose kavach_audit_host tool (default: offline artifacts only)",
    )
    p_mcp.set_defaults(func=lambda args: run_mcp_stdio(allow_live_host_audit=args.allow_live_host_audit))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
