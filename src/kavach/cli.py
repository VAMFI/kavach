"""Unified CLI entrypoint for Kavach."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from kavach import __version__
from kavach.adapters import (
    parse_exposure_json,
    parse_lynis_report,
    parse_ocsf_file,
    parse_sarif_file,
    parse_ss_output,
    parse_testssl_json,
)
from kavach.audit_agent import audit_agent_workspace
from kavach.audit_host import collect_host_findings
from kavach.audit_web import audit_web_url
from kavach.brief import format_diff_brief, format_finding_dossier, format_posture_brief
from kavach.correlate import correlate_findings
from kavach.diff import check_fail_threshold, diff_posture_files
from kavach.fixgen import generate_fix_patches
from kavach.mcp_server import compute_tools_manifest, run_mcp_stdio
from kavach.models import ExposureProfile, Finding, PostureReport
from kavach.policy import evaluate_policy, format_policy_markdown, load_policy_file
from kavach.redact import redact_obj
from kavach.remediate import build_remediation_plan, format_remediation_markdown
from kavach.runner import capture_local_exposure, detect_tools, plan_local_scans, run_local_scan
from kavach.sarif_export import report_to_sarif
from kavach.verify import find_finding_by_fingerprint, verify_all_from_posture, verify_finding_from_posture
from kavach.vex import load_vex_file


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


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
    findings, exposure, meta = collect_host_findings(
        host=args.host,
        include_udp=args.include_udp,
        include_guests=args.include_guests,
    )
    report = correlate_findings(findings, exposure=exposure, host=exposure.host, metadata=meta)
    _emit_report_outputs(report, args)
    return 0


def _cmd_audit_web(args: argparse.Namespace) -> int:
    findings, exposure, meta = audit_web_url(args.url, timeout=args.timeout)
    edge = (meta.get("detected_edge") or {}).get("edge") or "unknown"
    report = correlate_findings(
        findings,
        exposure=exposure,
        host=exposure.host,
        metadata=meta,
        infra_context={"default_web_edge": edge},
    )
    _emit_report_outputs(report, args)
    return 0


def _cmd_audit_agent(args: argparse.Namespace) -> int:
    target = Path(args.target)
    findings, meta = audit_agent_workspace(target)
    report = correlate_findings(findings, host=target.name or "workspace", metadata=meta)
    _emit_report_outputs(report, args)
    return 0


def _cmd_correlate(args: argparse.Namespace) -> int:
    findings: list[Finding] = []
    lynis_meta: dict[str, Any] = {}
    vex_statements: list[dict[str, Any]] = []

    for path in args.sarif or []:
        findings.extend(parse_sarif_file(path))
    for path in args.ocsf or []:
        findings.extend(parse_ocsf_file(path, include_info=args.include_info))
    for path in args.lynis or []:
        f_list, meta = parse_lynis_report(path)
        findings.extend(f_list)
        lynis_meta.update(meta)
    for path in args.testssl or []:
        findings.extend(parse_testssl_json(path, include_info=args.include_info))
    for path in args.vex or []:
        vex_statements.extend(load_vex_file(path))

    exposure: ExposureProfile | None = None
    if args.exposure:
        exposure = parse_exposure_json(args.exposure)
    elif args.exposure_ss:
        ss_text = Path(args.exposure_ss).read_text(encoding="utf-8")
        exposure = parse_ss_output(ss_text, host=args.host or "localhost", include_udp=args.include_udp)

    host = args.host or (exposure.host if exposure else "") or lynis_meta.get("hostname") or "localhost"
    report = correlate_findings(
        findings,
        exposure=exposure,
        host=host,
        metadata=lynis_meta,
        vex_statements=vex_statements,
    )
    _emit_report_outputs(report, args)
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    posture = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    finding = find_finding_by_fingerprint(posture, args.fingerprint)
    if finding is None:
        print(f"ERROR: No unique finding matching '{args.fingerprint}' in {args.posture}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(redact_obj(finding), indent=2))
    else:
        sys.stdout.write(format_finding_dossier(finding))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    posture = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    if args.all:
        batch = verify_all_from_posture(
            posture,
            min_severity=args.min_severity,
            target_override=args.target,
            url_override=args.url,
            allow_host_probes=True,
        )
        if args.json:
            print(json.dumps(batch, indent=2))
        else:
            print(
                f"Verified {batch['total']} finding(s) in {batch['elapsed_ms']} ms: "
                f"RESOLVED={batch['resolved']}, STILL_OPEN={batch['still_open']}, "
                f"UNVERIFIABLE={batch['unverifiable']} (coverage={batch['probe_coverage_pct']}%)"
            )
            for item in batch.get("results", []):
                print(
                    f"  [{item.get('status')}] {item.get('rule')} ({item.get('artifact', '')}) "
                    f"[{item.get('elapsed_ms', 0)}ms]"
                )
        if batch["still_open"] > 0:
            return 2
        if batch["unverifiable"] > 0:
            return 3
        return 0

    if not args.fingerprint:
        print("ERROR: Provide `--fingerprint <fp>` or pass `--all`.", file=sys.stderr)
        return 1

    result = verify_finding_from_posture(
        posture,
        args.fingerprint,
        target_override=args.target,
        url_override=args.url,
        allow_host_probes=True,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"[{result['status']}] {result.get('rule', result['fingerprint'])} "
            f"({result.get('elapsed_ms', 0)} ms) — {result.get('observed', result.get('message', ''))}"
        )
    st = result.get("status")
    if st == "RESOLVED":
        return 0
    if st == "STILL_OPEN":
        return 2
    return 3


def _cmd_remediate_plan(args: argparse.Namespace) -> int:
    posture_data = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    plan = build_remediation_plan(posture_data)
    md = format_remediation_markdown(plan)

    if args.emit_patches:
        patches = generate_fix_patches(
            posture_data,
            Path(args.emit_patches),
            edge_format=args.edge_format,
        )
        plan["emitted_patches"] = patches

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


def _cmd_policy_check(args: argparse.Namespace) -> int:
    posture = json.loads(Path(args.posture).read_text(encoding="utf-8"))
    policy = load_policy_file(args.policy)
    verdict = evaluate_policy(posture, policy)
    md = format_policy_markdown(verdict)

    if args.json_out:
        _write_text(args.json_out, json.dumps(verdict, indent=2) + "\n")
    if args.md_out:
        _write_text(args.md_out, md)

    if args.json_stdout:
        print(json.dumps(verdict, indent=2))
    elif not args.md_out:
        sys.stdout.write(md)
    else:
        status = "PASS" if verdict["passed"] else "FAIL"
        print(f"Policy verdict: {status} ({len(verdict['violations'])} violation(s))")

    return 0 if verdict["passed"] else 2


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
    out_dir = Path(args.out_dir)
    _ensure_private_dir(out_dir)
    res = run_local_scan(Path(args.target), out_dir, dry_run=args.dry_run)
    print(json.dumps(res, indent=2))
    return 0


def _run_external_scanner_job(job: dict[str, Any]) -> tuple[list[Finding], dict[str, Any]]:
    proc = subprocess.run(job["cmd"], capture_output=True, text=True, timeout=300, check=False)
    sarif_p = Path(job["sarif_path"])
    parsed: list[Finding] = []
    if sarif_p.is_file():
        parsed = parse_sarif_file(sarif_p)
    return parsed, {"tool": job["tool"], "returncode": proc.returncode, "findings": len(parsed)}


def _merge_protect_targets(args: argparse.Namespace) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    if getattr(args, "targets", None):
        raw = json.loads(Path(args.targets).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("--targets manifest must be a JSON object.")
        cfg = raw
    return {
        "host": bool(args.host or cfg.get("host", False)),
        "host_name": args.host_name or cfg.get("host_name"),
        "include_udp": bool(args.include_udp or cfg.get("include_udp", False)),
        "include_guests": bool(args.include_guests or cfg.get("include_guests", False)),
        "repo": args.repo or cfg.get("repo"),
        "urls": list(dict.fromkeys([*(cfg.get("urls") or []), *(args.url or [])])),
        "sarif": list(dict.fromkeys([*(cfg.get("sarif") or []), *(args.sarif or [])])),
        "ocsf": list(dict.fromkeys([*(cfg.get("ocsf") or []), *(args.ocsf or [])])),
        "vex": list(dict.fromkeys([*(cfg.get("vex") or []), *(args.vex or [])])),
        "lynis": list(dict.fromkeys([*(cfg.get("lynis") or []), *(args.lynis or [])])),
        "testssl": list(dict.fromkeys([*(cfg.get("testssl") or []), *(args.testssl or [])])),
        "policy": args.policy or cfg.get("policy"),
        "edge_format": args.edge_format if args.edge_format != "auto" else str(cfg.get("edge_format") or "auto"),
    }


def _cmd_protect(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    _ensure_private_dir(out_dir)
    cfg = _merge_protect_targets(args)

    findings: list[Finding] = []
    exposure: ExposureProfile | None = None
    metadata: dict[str, Any] = {"modes": []}
    vex_statements: list[dict[str, Any]] = []
    web_edges: dict[str, str] = {}

    for vp in cfg["vex"]:
        vex_statements.extend(load_vex_file(vp))

    with ThreadPoolExecutor(max_workers=4) as pool:
        host_fut = (
            pool.submit(
                collect_host_findings,
                cfg["host_name"],
                cfg["include_udp"],
                cfg["include_guests"],
            )
            if cfg["host"]
            else None
        )
        agent_fut = pool.submit(audit_agent_workspace, Path(cfg["repo"])) if cfg["repo"] else None

        ext_futs = []
        if cfg["repo"]:
            ext_dir = out_dir / "external"
            _ensure_private_dir(ext_dir)
            for job in plan_local_scans(Path(cfg["repo"]), ext_dir):
                ext_futs.append(pool.submit(_run_external_scanner_job, job))

        web_futs = [
            pool.submit(audit_web_url, url, args.timeout)
            for url in cfg["urls"]
        ]

        if host_fut is not None:
            metadata["modes"].append("host")
            if cfg["include_guests"]:
                metadata["modes"].append("lxc-guests")
            h_findings, h_exp, h_meta = host_fut.result()
            findings.extend(h_findings)
            exposure = h_exp
            metadata["host_audit"] = h_meta

        if agent_fut is not None:
            metadata["modes"].append("repo")
            a_findings, a_meta = agent_fut.result()
            findings.extend(a_findings)
            metadata["agent_audit"] = a_meta

        if ext_futs:
            ext_runs: list[dict[str, Any]] = []
            for fut in ext_futs:
                parsed_f, run_info = fut.result()
                findings.extend(parsed_f)
                ext_runs.append(run_info)
            metadata["external_repo_scans"] = ext_runs

        for fut in web_futs:
            if "web" not in metadata["modes"]:
                metadata["modes"].append("web")
            w_findings, w_exp, w_meta = fut.result()
            findings.extend(w_findings)
            metadata.setdefault("web_audits", []).append(w_meta)
            edge_name = str((w_meta.get("detected_edge") or {}).get("edge") or "unknown")
            if w_meta.get("url"):
                web_edges[str(w_meta["url"])] = edge_name
            if exposure is None:
                exposure = w_exp
            else:
                exposure.public_endpoints = sorted(set(exposure.public_endpoints) | set(w_exp.public_endpoints))

    for sp in cfg["sarif"]:
        findings.extend(parse_sarif_file(sp))
    for op in cfg["ocsf"]:
        if "cloud-k8s" not in metadata["modes"]:
            metadata["modes"].append("cloud-k8s")
        findings.extend(parse_ocsf_file(op))
    for lp in cfg["lynis"]:
        f_list, l_meta = parse_lynis_report(lp)
        findings.extend(f_list)
        metadata["lynis"] = l_meta
    for tp in cfg["testssl"]:
        findings.extend(parse_testssl_json(tp))

    host_label = cfg["host_name"] or (exposure.host if exposure else "") or "workspace"
    infra_ctx: dict[str, Any] = {"web_edges": web_edges}
    if isinstance(metadata.get("host_audit"), dict) and isinstance(metadata["host_audit"].get("host_infra"), dict):
        infra_ctx["host_infra"] = metadata["host_audit"]["host_infra"]

    report = correlate_findings(
        findings,
        exposure=exposure,
        host=host_label,
        metadata=metadata,
        vex_statements=vex_statements,
        infra_context=infra_ctx,
    )
    report_dict = report.to_dict()

    posture_path = out_dir / "posture.json"
    sarif_path = out_dir / "posture.sarif"
    brief_path = out_dir / "agent-brief.md"
    plan_path = out_dir / "remediation-plan.md"

    posture_path.write_text(json.dumps(report_dict, indent=2) + "\n", encoding="utf-8")
    sarif_path.write_text(json.dumps(report_to_sarif(report), indent=2) + "\n", encoding="utf-8")
    brief_path.write_text(format_posture_brief(report, max_findings=args.max_findings), encoding="utf-8")
    plan = build_remediation_plan(report_dict)
    plan_path.write_text(format_remediation_markdown(plan), encoding="utf-8")

    summary: dict[str, Any] = {
        "host": report.host,
        "posture_score": report.posture_score,
        "grade": report.grade,
        "counts": report.counts,
        "vex_suppressed_count": int(report.metadata.get("vex_suppressed_count", 0)),
        "tools_ingested": report.tools_ingested,
        "out_dir": str(out_dir.resolve()),
        "artifacts": {
            "posture_json": str(posture_path),
            "posture_sarif": str(sarif_path),
            "agent_brief_md": str(brief_path),
            "remediation_plan_md": str(plan_path),
        },
    }

    if args.emit_patches:
        patches = generate_fix_patches(
            report_dict,
            out_dir / "patches",
            edge_format=cfg["edge_format"],
        )
        summary["patches_emitted"] = patches

    exit_code = 0
    if cfg["policy"]:
        verdict = evaluate_policy(report_dict, load_policy_file(cfg["policy"]))
        verdict_json = out_dir / "policy-verdict.json"
        verdict_md = out_dir / "policy-verdict.md"
        verdict_json.write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
        verdict_md.write_text(format_policy_markdown(verdict), encoding="utf-8")
        summary["policy_passed"] = verdict["passed"]
        summary["policy_violations"] = len(verdict["violations"])
        if not verdict["passed"]:
            exit_code = 2

    if args.baseline:
        diff = diff_posture_files(args.baseline, posture_path)
        diff_json = out_dir / "diff.json"
        diff_md = out_dir / "diff.md"
        diff_json.write_text(json.dumps(redact_obj(diff.to_dict()), indent=2) + "\n", encoding="utf-8")
        diff_md.write_text(format_diff_brief(diff), encoding="utf-8")
        summary["diff_score_delta"] = diff.score_delta
        if check_fail_threshold(diff, args.fail_on):
            exit_code = 2

    print(json.dumps(summary, indent=2))
    return exit_code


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


def _cmd_mcp(args: argparse.Namespace) -> int:
    if args.print_manifest:
        print(json.dumps(compute_tools_manifest(allow_live_host_audit=args.allow_live_host_audit), indent=2))
        return 0
    return run_mcp_stdio(allow_live_host_audit=args.allow_live_host_audit)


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
        description="Agent-first defensive server security normalizer, native auditor, OCSF/SARIF/VEX correlator, policy engine, and MCP server.",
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
    p_ahost.add_argument("--include-guests", action="store_true", help="Also run read-only checks inside running Proxmox LXC guests")
    _add_report_output_flags(p_ahost, include_plan=True)
    p_ahost.set_defaults(func=_cmd_audit_host)

    p_aweb = sub.add_parser("audit-web", help="Run strictly passive TLS & HTTP security header audit on authorized URL")
    p_aweb.add_argument("--url", required=True, help="Authorized http:// or https:// URL")
    p_aweb.add_argument("--timeout", type=float, default=10.0, help="Network timeout seconds")
    _add_report_output_flags(p_aweb, include_plan=True)
    p_aweb.set_defaults(func=_cmd_audit_web)

    p_aagent = sub.add_parser("audit-agent", help="Audit MCP JSON configs and AI skill/instruction markdown files")
    p_aagent.add_argument("--target", "--path", dest="target", default=".", help="Workspace directory to scan read-only")
    _add_report_output_flags(p_aagent, include_plan=True)
    p_aagent.set_defaults(func=_cmd_audit_agent)

    p_corr = sub.add_parser("correlate", help="Normalize, VEX-filter, redact, and correlate scanner outputs")
    p_corr.add_argument("--sarif", action="append", help="Path to SARIF 2.1.0 file (repeatable)")
    p_corr.add_argument("--ocsf", action="append", help="Path to OCSF DetectionFinding JSON/JSONL file (repeatable)")
    p_corr.add_argument("--vex", action="append", help="Path to OpenVEX / CycloneDX VEX file (repeatable)")
    p_corr.add_argument("--lynis", action="append", help="Path to lynis-report.dat (repeatable)")
    p_corr.add_argument("--testssl", action="append", help="Path to testssl.sh JSON file (repeatable)")
    p_corr.add_argument("--exposure", help="Path to structured exposure JSON")
    p_corr.add_argument("--exposure-ss", help="Path to captured `ss -tulnp` text output")
    p_corr.add_argument("--host", help="Target host label")
    p_corr.add_argument("--include-info", action="store_true", help="Include INFO/OK entries")
    p_corr.add_argument("--include-udp", action="store_true", help="Include UDP UNCONN sockets when parsing --exposure-ss")
    _add_report_output_flags(p_corr, include_plan=True)
    p_corr.set_defaults(func=_cmd_correlate)

    p_explain = sub.add_parser("explain", help="Level-3 progressive disclosure: show full research contract for one finding")
    p_explain.add_argument("--posture", required=True, help="Path to posture.json")
    p_explain.add_argument("--fingerprint", required=True, help="Finding fingerprint (exact or unique prefix)")
    p_explain.add_argument("--json", action="store_true", help="Emit JSON output")
    p_explain.set_defaults(func=_cmd_explain)

    p_verify = sub.add_parser("verify", help="Surgical <1s read-only re-check for one finding or --all")
    p_verify.add_argument("--posture", required=True, help="Path to posture.json")
    p_verify.add_argument("--fingerprint", help="Finding fingerprint (exact or unique prefix)")
    p_verify.add_argument("--all", action="store_true", help="Verify all findings meeting --min-severity in parallel")
    p_verify.add_argument(
        "--min-severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity when using --all",
    )
    p_verify.add_argument("--target", help="Workspace override for agent_workspace probes")
    p_verify.add_argument("--url", help="URL override for web probes")
    p_verify.add_argument("--json", action="store_true", help="Emit JSON output")
    p_verify.set_defaults(func=_cmd_verify)

    p_rem = sub.add_parser("remediate-plan", help="Generate lockout-safe human-approved remediation runbook")
    p_rem.add_argument("--posture", required=True, help="Path to posture.json")
    p_rem.add_argument("--emit-patches", help="Directory to write infra-matched drop-in hardening snippets")
    p_rem.add_argument(
        "--edge-format",
        choices=["auto", "cloudflare", "nginx", "caddy", "none"],
        default="auto",
        help="Edge header template format (default: auto from detected_infra)",
    )
    p_rem.add_argument("--json-out", help="Write remediation JSON to file")
    p_rem.add_argument("--md-out", help="Write remediation Markdown to file")
    p_rem.add_argument("--json", dest="json_stdout", action="store_true", help="Print remediation JSON to stdout")
    p_rem.set_defaults(func=_cmd_remediate_plan)

    p_pol = sub.add_parser("policy-check", help="Evaluate posture.json against a Policy-as-Code JSON file")
    p_pol.add_argument("--posture", required=True, help="Path to posture.json")
    p_pol.add_argument("--policy", required=True, help="Path to policy JSON")
    p_pol.add_argument("--json-out", help="Write verdict JSON to file")
    p_pol.add_argument("--md-out", help="Write verdict Markdown to file")
    p_pol.add_argument("--json", dest="json_stdout", action="store_true", help="Print verdict JSON to stdout")
    p_pol.set_defaults(func=_cmd_policy_check)

    p_prot = sub.add_parser("protect", help="Unified orchestrator: audit host/repo/web + OCSF/SARIF/VEX + policy + patches")
    p_prot.add_argument("--targets", help="Declarative JSON target manifest file")
    p_prot.add_argument("--host", action="store_true", help="Include read-only local host & Proxmox audit")
    p_prot.add_argument("--host-name", help="Override host label")
    p_prot.add_argument("--include-udp", action="store_true", help="Include UDP UNCONN sockets")
    p_prot.add_argument("--include-guests", action="store_true", help="Include read-only checks inside running Proxmox LXC guests")
    p_prot.add_argument("--repo", help="Local repository/workspace path to audit (agent configs + installed OSS scanners)")
    p_prot.add_argument("--url", action="append", help="Authorized URL for passive TLS/HTTP header check (repeatable)")
    p_prot.add_argument("--timeout", type=float, default=10.0, help="HTTP/TLS timeout seconds")
    p_prot.add_argument("--sarif", action="append", help="Additional SARIF 2.1.0 file (repeatable)")
    p_prot.add_argument("--ocsf", action="append", help="Additional OCSF DetectionFinding JSON/JSONL file (repeatable)")
    p_prot.add_argument("--vex", action="append", help="OpenVEX / CycloneDX VEX JSON file (repeatable)")
    p_prot.add_argument("--lynis", action="append", help="Additional lynis-report.dat (repeatable)")
    p_prot.add_argument("--testssl", action="append", help="Additional testssl.sh JSON (repeatable)")
    p_prot.add_argument("--policy", help="Policy-as-Code JSON file to enforce")
    p_prot.add_argument("--baseline", help="Baseline posture.json for drift diff")
    p_prot.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="Exit 2 on drift >= threshold")
    p_prot.add_argument("--emit-patches", action="store_true", help="Emit infra-matched drop-in hardening snippets")
    p_prot.add_argument(
        "--edge-format",
        choices=["auto", "cloudflare", "nginx", "caddy", "none"],
        default="auto",
        help="Edge header template format (default: auto from detected_infra)",
    )
    p_prot.add_argument("--max-findings", type=int, default=20, help="Max findings in Action Packet")
    p_prot.add_argument("--out-dir", default=".kavach-out", help="Private (0700) output directory for artifacts")
    p_prot.set_defaults(func=_cmd_protect)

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
    p_scan.add_argument("--target", "--path", dest="target", default=".", help="Target local directory to scan read-only")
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
        help="Opt-in to expose kavach_audit_host and live host verify probes",
    )
    p_mcp.add_argument(
        "--print-manifest",
        action="store_true",
        help="Print deterministic SHA-256 hashes of exposed MCP tool schemas and exit",
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
