"""Reproducible agent-efficiency benchmark for Kavach v0.4.0."""

from __future__ import annotations

import http.server
import json
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from kavach.adapters import (  # noqa: E402
    parse_exposure_json,
    parse_lynis_report,
    parse_ocsf_file,
    parse_sarif_file,
    parse_testssl_json,
)
from kavach.audit_web import audit_web_url  # noqa: E402
from kavach.brief import format_posture_brief, format_summary_dict  # noqa: E402
from kavach.correlate import correlate_findings  # noqa: E402
from kavach.verify import verify_finding_from_posture  # noqa: E402
from kavach.vex import load_vex_file  # noqa: E402


class _MockEdgeHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "cloudflare")
        self.send_header("CF-Ray", "bench123-YYZ")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _est_tokens(obj: object) -> int:
    text = obj if isinstance(obj, str) else json.dumps(obj, indent=2)
    return max(1, round(len(text) / 4))


def run_benchmark() -> dict[str, object]:
    fixtures = ROOT / "tests" / "fixtures"
    findings = []
    findings.extend(parse_sarif_file(fixtures / "sample_trivy.sarif"))
    findings.extend(parse_sarif_file(fixtures / "sample_opengrep.sarif"))
    findings.extend(parse_sarif_file(fixtures / "sample_gitleaks.sarif"))
    lynis_f, _ = parse_lynis_report(fixtures / "sample_lynis.dat")
    findings.extend(lynis_f)
    findings.extend(parse_testssl_json(fixtures / "sample_testssl.json"))
    ocsf_path = fixtures / "sample_prowler.ocsf.json"
    if ocsf_path.is_file():
        findings.extend(parse_ocsf_file(ocsf_path))

    exposure = parse_exposure_json(fixtures / "sample_exposure.json")
    raw_report = correlate_findings(findings, exposure=exposure)

    vex_path = fixtures / "sample_openvex.json"
    vex_statements = load_vex_file(vex_path) if vex_path.is_file() else []
    filtered_report = correlate_findings(findings, exposure=exposure, vex_statements=vex_statements)

    legacy_payload = {
        "brief_markdown": format_posture_brief(raw_report),
        "posture_score": raw_report.posture_score,
        "grade": raw_report.grade,
        "counts": raw_report.counts,
        "skill_summary": raw_report.skill_summary,
        "findings": [f.to_dict() for f in raw_report.findings],
    }
    summary_payload = format_summary_dict(filtered_report, max_blockers=5)

    legacy_tok = _est_tokens(legacy_payload)
    summary_tok = _est_tokens(summary_payload)
    tok_reduction_pct = round((1.0 - (summary_tok / max(1, legacy_tok))) * 100.0, 1)

    raw_cnt = len(raw_report.findings)
    filtered_cnt = len(filtered_report.findings)
    suppressed_cnt = int(filtered_report.metadata.get("vex_suppressed_count", 0))

    # Measure surgical verify latency against local loopback mock server
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockEdgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/"
        w_findings, w_exp, _ = audit_web_url(url, timeout=3.0)
        w_report = correlate_findings(w_findings, exposure=w_exp).to_dict()
        fp = w_report["findings"][0]["fingerprint"]
        t0 = time.monotonic()
        v_res = verify_finding_from_posture(w_report, fp)
        verify_ms = round((time.monotonic() - t0) * 1000, 2)
        verify_tok = _est_tokens(v_res)
    finally:
        server.shutdown()
        server.server_close()

    return {
        "legacy_mcp_tokens_est": legacy_tok,
        "level1_summary_tokens_est": summary_tok,
        "token_reduction_pct": tok_reduction_pct,
        "findings_before_vex": raw_cnt,
        "findings_after_vex": filtered_cnt,
        "vex_suppressed": suppressed_cnt,
        "surgical_verify_ms": verify_ms,
        "surgical_verify_tokens_est": verify_tok,
    }


def main() -> int:
    stats = run_benchmark()
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
