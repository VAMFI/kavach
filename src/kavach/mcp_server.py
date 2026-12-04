"""Pure-stdlib read-only MCP JSON-RPC 2.0 stdio server with 3-level progressive disclosure and SHA-256 tool pinning."""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable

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
from kavach.brief import format_diff_brief, format_finding_dossier, format_posture_brief, format_summary_dict
from kavach.correlate import correlate_findings
from kavach.diff import diff_posture_files
from kavach.models import SEVERITY_RANK, ExposureProfile, Finding, normalize_severity
from kavach.policy import evaluate_policy, format_policy_markdown, load_policy_file
from kavach.redact import redact_obj
from kavach.remediate import build_remediation_plan, format_remediation_markdown
from kavach.runner import detect_tools
from kavach.verify import find_finding_by_fingerprint, verify_all_from_posture, verify_finding_from_posture
from kavach.vex import load_vex_file

SUPPORTED_PROTOCOL_VERSION = "2024-11-05"
_MAX_POSTURE_CACHE = 16
_POSTURE_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_LATEST_POSTURE_ID: str = ""
_CACHE_SEQ = 0

BASE_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "kavach_doctor",
        "description": (
            "Read-only check of installed defensive OSS scanners (Trivy, Opengrep, Gitleaks, "
            "Checkov, Lynis, testssl.sh, Prowler, Kubescape, ss/nft). Does not modify host state or install packages."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_correlate",
        "description": (
            "Normalize, VEX-filter, redact, and correlate SARIF, OCSF (Prowler), Lynis, testssl.sh, "
            "and socket exposure artifacts. Defaults to token-efficient `detail='summary'` (~150 tokens); "
            "pass `detail='full'` for all findings. Read-only offline analysis only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sarif_paths": {"type": "array", "items": {"type": "string"}},
                "ocsf_paths": {"type": "array", "items": {"type": "string"}},
                "vex_paths": {"type": "array", "items": {"type": "string"}},
                "lynis_paths": {"type": "array", "items": {"type": "string"}},
                "testssl_paths": {"type": "array", "items": {"type": "string"}},
                "exposure_json_path": {"type": "string"},
                "exposure_ss_path": {"type": "string"},
                "host": {"type": "string"},
                "detail": {"type": "string", "enum": ["summary", "standard", "full"]},
                "include_markdown": {"type": "boolean"},
                "max_findings": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_list_findings",
        "description": (
            "Level-2 progressive disclosure: list filtered, paginated findings from a posture_path or cached posture_id "
            "without loading full payloads. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "category": {
                    "type": "string",
                    "enum": [
                        "host-hardening",
                        "vuln-sbom",
                        "iac",
                        "sast",
                        "secret",
                        "tls-http",
                        "runtime-defense",
                        "exposure",
                        "agent-mcp",
                        "cloud-k8s",
                    ],
                },
                "exposure_tier": {
                    "type": "string",
                    "enum": ["public-internet", "lan-vpn", "loopback-only", "unknown"],
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "offset": {"type": "integer", "minimum": 0},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_explain",
        "description": (
            "Level-3 progressive disclosure: return the full infra-aware research contract (`observed`, "
            "`expected`, `detected_infra`, `standards_refs`, `research_query`, `safety_gate`) for one finding "
            "fingerprint from posture_path or cached posture_id. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
                "fingerprint": {"type": "string"},
            },
            "required": ["fingerprint"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_verify",
        "description": (
            "Surgical <1s read-only re-check for one finding fingerprint using internal probes "
            "(never executes shell commands from JSON). Host/LXC probes require `--allow-live-host-audit`; "
            "workspace and web probes work by default."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
                "fingerprint": {"type": "string"},
                "target": {"type": "string"},
                "url": {"type": "string"},
            },
            "required": ["fingerprint"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_verify_batch",
        "description": (
            "Run surgical parallel read-only re-checks across matching findings in posture_path or posture_id "
            "and return RESOLVED / STILL_OPEN / UNVERIFIABLE counts. Host/LXC probes require `--allow-live-host-audit`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                "target": {"type": "string"},
                "url": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_diff_baseline",
        "description": (
            "Compare baseline vs current Kavach posture.json files to detect new regressions, "
            "escalations, and resolved items. Read-only offline diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {"type": "string"},
                "current_path": {"type": "string"},
            },
            "required": ["baseline_path", "current_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_skill_map",
        "description": (
            "Group correlated posture findings by recommended /skill-foundry defensive skill and safety gate. "
            "Accepts posture_path or posture_id. Read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_remediate_plan",
        "description": (
            "Generate a lockout-safe, human-approved remediation runbook from posture_path or cached posture_id. "
            "Never modifies host or repository files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_audit_agent",
        "description": (
            "Read-only scan of MCP JSON configs and AI skill/instruction markdown files in a local workspace "
            "for plaintext secrets, unpinned runners, and prompt-injection hazards. Defaults to `detail='summary'` and caches a `posture_id`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "detail": {"type": "string", "enum": ["summary", "standard", "full"]},
                "include_markdown": {"type": "boolean"},
                "max_findings": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_audit_web",
        "description": (
            "Run strictly passive TLS handshake, certificate expiry, HTTP security headers, and CORS/cookie check "
            "against an authorized http/https URL. Defaults to `detail='summary'` and caches a `posture_id`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "timeout": {"type": "number", "minimum": 1, "maximum": 30},
                "detail": {"type": "string", "enum": ["summary", "standard", "full"]},
                "include_markdown": {"type": "boolean"},
                "max_findings": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "kavach_policy_check",
        "description": (
            "Evaluate a posture_path or cached posture_id against a declarative Policy-as-Code JSON file with expiring waivers. "
            "Read-only offline check."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "posture_path": {"type": "string"},
                "posture_id": {"type": "string"},
                "policy_path": {"type": "string"},
            },
            "required": ["policy_path"],
            "additionalProperties": False,
        },
    },
]

LIVE_HOST_AUDIT_TOOL_SPEC: dict[str, Any] = {
    "name": "kavach_audit_host",
    "description": (
        "Run strictly read-only Linux + conditional Proxmox VE host (and optional LXC guest) posture audit "
        "(enabled only with --allow-live-host-audit; never modifies configs)."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "host": {"type": "string"},
            "include_udp": {"type": "boolean"},
            "include_guests": {"type": "boolean"},
            "detail": {"type": "string", "enum": ["summary", "standard", "full"]},
            "include_markdown": {"type": "boolean"},
            "max_findings": {"type": "integer", "minimum": 1, "maximum": 100},
        },
        "additionalProperties": False,
    },
}


def get_tools_spec(allow_live_host_audit: bool = False) -> list[dict[str, Any]]:
    """Return exposed MCP tool specs (offline/repo-scoped by default)."""
    tools = list(BASE_TOOLS_SPEC)
    if allow_live_host_audit:
        tools.append(LIVE_HOST_AUDIT_TOOL_SPEC)
    return tools


def compute_tools_manifest(allow_live_host_audit: bool = False) -> dict[str, Any]:
    """Compute deterministic SHA-256 hashes of every exposed MCP tool definition for rug-pull detection."""
    tools = get_tools_spec(allow_live_host_audit=allow_live_host_audit)
    pinned: dict[str, str] = {}
    for tool in tools:
        canonical = json.dumps(tool, sort_keys=True, separators=(",", ":")).encode("utf-8")
        pinned[str(tool["name"])] = hashlib.sha256(canonical).hexdigest()
    bundle = json.dumps(pinned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "server": "kavach",
        "version": __version__,
        "allow_live_host_audit": allow_live_host_audit,
        "tool_count": len(tools),
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "tools_sha256": pinned,
    }


def _load_json_dict(path_str: str, hint: str) -> dict[str, Any]:
    p = Path(path_str)
    if not p.is_file():
        raise FileNotFoundError(f"File not found: '{path_str}'. {hint}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in '{path_str}': {exc}. Verify file path and format.") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in '{path_str}'.")
    return data


def _cache_posture(report_dict: dict[str, Any]) -> str:
    global _LATEST_POSTURE_ID, _CACHE_SEQ
    _CACHE_SEQ += 1
    host_part = str(report_dict.get("host") or "posture")
    digest = hashlib.sha256(f"{_CACHE_SEQ}:{host_part}:{report_dict.get('generated_at', '')}".encode("utf-8")).hexdigest()[:8]
    pid = f"posture-{digest}"
    _POSTURE_CACHE[pid] = report_dict
    _POSTURE_CACHE.move_to_end(pid)
    while len(_POSTURE_CACHE) > _MAX_POSTURE_CACHE:
        _POSTURE_CACHE.popitem(last=False)
    _LATEST_POSTURE_ID = pid
    return pid


def _resolve_posture_arg(args: dict[str, Any]) -> dict[str, Any]:
    if args.get("posture_path"):
        return _load_json_dict(str(args["posture_path"]), "Run `kavach protect` or `kavach correlate` first.")
    pid = str(args.get("posture_id") or "latest").strip()
    if pid == "latest":
        pid = _LATEST_POSTURE_ID
    if pid and pid in _POSTURE_CACHE:
        _POSTURE_CACHE.move_to_end(pid)
        return _POSTURE_CACHE[pid]
    raise ValueError(
        "No posture report found for `posture_path` / `posture_id`. "
        "Pass `posture_path`, or call `kavach_correlate`, `kavach_audit_agent`, `kavach_audit_web`, or `kavach_audit_host` first."
    )


def _format_progressive_report(
    report: Any,
    detail: str = "summary",
    include_markdown: bool = False,
    max_findings: int = 20,
    posture_id: str = "",
) -> dict[str, Any]:
    mode = (detail or "summary").strip().lower()
    if mode == "summary":
        payload = format_summary_dict(report, max_blockers=min(5, max_findings))
    elif mode == "standard":
        payload = {
            **format_summary_dict(report, max_blockers=min(10, max_findings)),
            "findings": [
                {
                    "fingerprint": f.fingerprint,
                    "severity": f.effective_severity,
                    "exposure_tier": f.exposure_tier,
                    "detected_infra": f.detected_infra,
                    "rule": f"{f.tool}/{f.rule_id}",
                    "artifact": f.artifact,
                    "observed": f.observed or f.message,
                    "expected": f.expected,
                    "recommended_skill": f.recommended_skill,
                    "safety_gate": f.safety_gate,
                }
                for f in report.findings[:max_findings]
            ],
        }
    else:
        payload = {
            "posture_score": report.posture_score,
            "grade": report.grade,
            "counts": report.counts,
            "skill_summary": report.skill_summary,
            "findings": [f.to_dict() for f in report.findings[:max_findings]],
        }
    if posture_id:
        payload["posture_id"] = posture_id
    if include_markdown:
        payload["brief_markdown"] = format_posture_brief(report, max_findings=max_findings)
    return payload


def _tool_doctor(_args: dict[str, Any]) -> dict[str, Any]:
    tools = detect_tools()
    installed = [t["name"] for t in tools if t["installed"]]
    return {
        "installed_count": len(installed),
        "installed_tools": installed,
        "tools": tools,
    }


def _tool_correlate(args: dict[str, Any]) -> dict[str, Any]:
    findings: list[Finding] = []
    lynis_meta: dict[str, Any] = {}
    vex_statements: list[dict[str, Any]] = []

    for sp in args.get("sarif_paths") or []:
        findings.extend(parse_sarif_file(sp))
    for op in args.get("ocsf_paths") or []:
        findings.extend(parse_ocsf_file(op))
    for lp in args.get("lynis_paths") or []:
        f_list, meta = parse_lynis_report(lp)
        findings.extend(f_list)
        lynis_meta.update(meta)
    for tp in args.get("testssl_paths") or []:
        findings.extend(parse_testssl_json(tp))
    for vp in args.get("vex_paths") or []:
        vex_statements.extend(load_vex_file(vp))

    exposure: ExposureProfile | None = None
    if args.get("exposure_json_path"):
        exposure = parse_exposure_json(args["exposure_json_path"])
    elif args.get("exposure_ss_path"):
        ss_text = Path(args["exposure_ss_path"]).read_text(encoding="utf-8")
        exposure = parse_ss_output(ss_text, host=str(args.get("host") or "localhost"))

    host = str(args.get("host") or (exposure.host if exposure else "") or lynis_meta.get("hostname") or "localhost")
    report = correlate_findings(
        findings,
        exposure=exposure,
        host=host,
        metadata=lynis_meta,
        vex_statements=vex_statements,
    )
    pid = _cache_posture(report.to_dict())
    return _format_progressive_report(
        report,
        detail=str(args.get("detail") or "summary"),
        include_markdown=bool(args.get("include_markdown", False)),
        max_findings=int(args.get("max_findings") or 20),
        posture_id=pid,
    )


def _tool_list_findings(args: dict[str, Any]) -> dict[str, Any]:
    posture = _resolve_posture_arg(args)
    min_sev = normalize_severity(args.get("min_severity"), default="info")
    min_rank = SEVERITY_RANK[min_sev]
    cat_filter = str(args.get("category") or "").strip().lower()
    exp_filter = str(args.get("exposure_tier") or "").strip().lower()
    limit = max(1, min(50, int(args.get("limit") or 10)))
    offset = max(0, int(args.get("offset") or 0))

    matched: list[dict[str, Any]] = []
    for item in posture.get("findings", []):
        if not isinstance(item, dict):
            continue
        sev = normalize_severity(str(item.get("effective_severity") or "info"))
        if SEVERITY_RANK[sev] < min_rank:
            continue
        if cat_filter and str(item.get("category") or "").lower() != cat_filter:
            continue
        if exp_filter and str(item.get("exposure_tier") or "").lower() != exp_filter:
            continue
        matched.append(
            {
                "fingerprint": item.get("fingerprint"),
                "severity": sev,
                "exposure_tier": item.get("exposure_tier"),
                "category": item.get("category"),
                "detected_infra": item.get("detected_infra", ""),
                "rule": f"{item.get('tool')}/{item.get('rule_id')}",
                "artifact": item.get("artifact"),
                "recommended_skill": item.get("recommended_skill"),
            }
        )

    page = matched[offset : offset + limit]
    return {
        "host": posture.get("host", "localhost"),
        "total_matched": len(matched),
        "offset": offset,
        "limit": limit,
        "has_more": (offset + limit) < len(matched),
        "findings": page,
        "hint": "Call `kavach_explain` with one `fingerprint` for full observed/expected/research details.",
    }


def _tool_explain(args: dict[str, Any]) -> dict[str, Any]:
    posture = _resolve_posture_arg(args)
    fp = str(args["fingerprint"])
    finding = find_finding_by_fingerprint(posture, fp)
    if finding is None:
        raise ValueError(
            f"Fingerprint '{fp}' not found or ambiguous. Call `kavach_list_findings` to see valid fingerprints."
        )
    return {
        "finding": finding,
        "dossier_markdown": format_finding_dossier(finding),
    }


def _tool_diff(args: dict[str, Any]) -> dict[str, Any]:
    diff = diff_posture_files(args["baseline_path"], args["current_path"])
    return {
        "brief_markdown": format_diff_brief(diff),
        "diff": redact_obj(diff.to_dict()),
    }


def _tool_skill_map(args: dict[str, Any]) -> dict[str, Any]:
    raw = _resolve_posture_arg(args)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in raw.get("findings", []):
        if not isinstance(item, dict):
            continue
        skill = str(item.get("recommended_skill") or "linux-server-security-audit")
        grouped.setdefault(skill, []).append(
            {
                "fingerprint": item.get("fingerprint"),
                "severity": item.get("effective_severity"),
                "rule": f"{item.get('tool')}/{item.get('rule_id')}",
                "artifact": item.get("artifact"),
                "safety_gate": item.get("safety_gate"),
            }
        )
    return {"host": raw.get("host", "localhost"), "skills": redact_obj(grouped)}


def _tool_remediate_plan(args: dict[str, Any]) -> dict[str, Any]:
    raw = _resolve_posture_arg(args)
    plan = build_remediation_plan(raw)
    return {
        "brief_markdown": format_remediation_markdown(plan),
        "plan": plan,
    }


def _tool_audit_agent(args: dict[str, Any]) -> dict[str, Any]:
    target = Path(args["target"])
    if not target.exists():
        raise FileNotFoundError(f"Workspace path does not exist: '{args['target']}'. Pass a valid local directory.")
    findings, meta = audit_agent_workspace(target)
    report = correlate_findings(findings, host=target.name or "workspace", metadata=meta)
    pid = _cache_posture(report.to_dict())
    return _format_progressive_report(
        report,
        detail=str(args.get("detail") or "summary"),
        include_markdown=bool(args.get("include_markdown", False)),
        max_findings=int(args.get("max_findings") or 20),
        posture_id=pid,
    )


def _tool_audit_web(args: dict[str, Any]) -> dict[str, Any]:
    url = str(args["url"])
    timeout = float(args.get("timeout") or 10.0)
    findings, exposure, meta = audit_web_url(url, timeout=timeout)
    edge = str((meta.get("detected_edge") or {}).get("edge") or "unknown")
    report = correlate_findings(
        findings,
        exposure=exposure,
        host=exposure.host,
        metadata=meta,
        infra_context={"default_web_edge": edge},
    )
    pid = _cache_posture(report.to_dict())
    return _format_progressive_report(
        report,
        detail=str(args.get("detail") or "summary"),
        include_markdown=bool(args.get("include_markdown", False)),
        max_findings=int(args.get("max_findings") or 20),
        posture_id=pid,
    )


def _tool_policy_check(args: dict[str, Any]) -> dict[str, Any]:
    posture = _resolve_posture_arg(args)
    policy = load_policy_file(args["policy_path"])
    verdict = evaluate_policy(posture, policy)
    return {
        "brief_markdown": format_policy_markdown(verdict),
        "verdict": verdict,
    }


def _tool_audit_host(args: dict[str, Any]) -> dict[str, Any]:
    findings, exposure, meta = collect_host_findings(
        host=args.get("host"),
        include_udp=bool(args.get("include_udp", False)),
        include_guests=bool(args.get("include_guests", False)),
    )
    report = correlate_findings(findings, exposure=exposure, host=exposure.host, metadata=meta)
    pid = _cache_posture(report.to_dict())
    return _format_progressive_report(
        report,
        detail=str(args.get("detail") or "summary"),
        include_markdown=bool(args.get("include_markdown", False)),
        max_findings=int(args.get("max_findings") or 20),
        posture_id=pid,
    )


def _make_verify_handler(allow_live_host_audit: bool) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def _handler(args: dict[str, Any]) -> dict[str, Any]:
        posture = _resolve_posture_arg(args)
        return verify_finding_from_posture(
            posture,
            str(args["fingerprint"]),
            target_override=args.get("target"),
            url_override=args.get("url"),
            allow_host_probes=allow_live_host_audit,
        )

    return _handler


def _make_verify_batch_handler(allow_live_host_audit: bool) -> Callable[[dict[str, Any]], dict[str, Any]]:
    def _handler(args: dict[str, Any]) -> dict[str, Any]:
        posture = _resolve_posture_arg(args)
        return verify_all_from_posture(
            posture,
            min_severity=str(args.get("min_severity") or "info"),
            target_override=args.get("target"),
            url_override=args.get("url"),
            allow_host_probes=allow_live_host_audit,
        )

    return _handler


_BASE_HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "kavach_doctor": _tool_doctor,
    "kavach_correlate": _tool_correlate,
    "kavach_list_findings": _tool_list_findings,
    "kavach_explain": _tool_explain,
    "kavach_diff_baseline": _tool_diff,
    "kavach_skill_map": _tool_skill_map,
    "kavach_remediate_plan": _tool_remediate_plan,
    "kavach_audit_agent": _tool_audit_agent,
    "kavach_audit_web": _tool_audit_web,
    "kavach_policy_check": _tool_policy_check,
}


def handle_jsonrpc_message(
    msg: dict[str, Any],
    allow_live_host_audit: bool = False,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request/notification and return response dict or None."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if msg_id is None:
        return None

    if method == "initialize":
        req_ver = str(params.get("protocolVersion") or SUPPORTED_PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": req_ver,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "kavach", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": get_tools_spec(allow_live_host_audit=allow_live_host_audit)},
        }

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        handlers = dict(_BASE_HANDLERS)
        handlers["kavach_verify"] = _make_verify_handler(allow_live_host_audit)
        handlers["kavach_verify_batch"] = _make_verify_batch_handler(allow_live_host_audit)
        if allow_live_host_audit:
            handlers["kavach_audit_host"] = _tool_audit_host

        handler = handlers.get(tool_name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }
        try:
            payload = redact_obj(handler(arguments))
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Actionable error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio(allow_live_host_audit: bool = False) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP messages on stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(req, dict):
            continue
        resp = handle_jsonrpc_message(req, allow_live_host_audit=allow_live_host_audit)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
