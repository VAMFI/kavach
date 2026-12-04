"""Read-only tool discovery, socket exposure capture, and safe local scan runner."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

from kavach.adapters.exposure import parse_firewall_context, parse_pve_cluster_fw, parse_ss_output
from kavach.adapters.sarif_native import parse_sarif_file
from kavach.brief import format_posture_brief
from kavach.correlate import correlate_findings
from kavach.models import ExposureProfile, Finding, PostureReport
from kavach.sarif_export import report_to_sarif

DEFENSIVE_TOOL_REGISTRY: tuple[dict[str, str], ...] = (
    {"name": "trivy", "layer": "vuln-sbom", "install": "apt/brew/pinned Aqua Trivy release", "output": "sarif"},
    {"name": "syft", "layer": "vuln-sbom", "install": "Anchore Syft pinned release", "output": "cyclonedx-json"},
    {"name": "grype", "layer": "vuln-sbom", "install": "Anchore Grype pinned release", "output": "sarif"},
    {"name": "checkov", "layer": "iac", "install": "pipx/pip install checkov", "output": "sarif"},
    {"name": "opengrep", "layer": "sast", "install": "Opengrep LGPL-2.1 binary release", "output": "sarif"},
    {"name": "gitleaks", "layer": "secret", "install": "apt/brew/pinned Gitleaks release", "output": "sarif"},
    {"name": "lynis", "layer": "host-hardening", "install": "apt/dnf install lynis", "output": "dat"},
    {"name": "oscap", "layer": "host-hardening", "install": "apt/dnf install openscap-scanner", "output": "arf-xml"},
    {"name": "testssl.sh", "layer": "tls-http", "install": "apt install testssl.sh", "output": "json"},
    {"name": "cscli", "layer": "runtime-defense", "install": "CrowdSec official package repo", "output": "json"},
    {"name": "falco", "layer": "runtime-defense", "install": "Falco official package repo", "output": "json"},
    {"name": "aide", "layer": "runtime-defense", "install": "apt/dnf install aide", "output": "text"},
    {"name": "ss", "layer": "exposure", "install": "iproute2 package", "output": "text"},
    {"name": "nft", "layer": "exposure", "install": "nftables package", "output": "json"},
)


def detect_tools() -> list[dict[str, Any]]:
    """Inspect PATH and common sbin directories for installed defensive OSS tools."""
    search_path = os.environ.get("PATH", "")
    extra_dirs = "/usr/local/sbin:/usr/sbin:/sbin"
    combined_path = f"{search_path}:{extra_dirs}" if search_path else extra_dirs

    results: list[dict[str, Any]] = []
    for entry in DEFENSIVE_TOOL_REGISTRY:
        binary = shutil.which(entry["name"], path=combined_path)
        results.append(
            {
                "name": entry["name"],
                "layer": entry["layer"],
                "installed": binary is not None,
                "path": binary or "",
                "native_output": entry["output"],
                "install_hint": entry["install"],
            }
        )
    return results


def _run_readonly_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _which_sbin(name: str) -> str | None:
    extra = "/usr/local/sbin:/usr/sbin:/sbin"
    base = os.environ.get("PATH", "")
    return shutil.which(name, path=f"{base}:{extra}" if base else extra)


def collect_firewall_summary() -> dict[str, Any]:
    """Read-only inspection of nftables (`nft -j`), pve-firewall, ufw, and iptables policies."""
    nft_json: dict[str, Any] | None = None
    nft_bin = _which_sbin("nft")
    if nft_bin:
        rc, out = _run_readonly_cmd([nft_bin, "-j", "list", "ruleset"])
        if rc == 0 and out.strip():
            try:
                parsed = json.loads(out)
                if isinstance(parsed, dict):
                    nft_json = parsed
            except json.JSONDecodeError:
                nft_json = None

    pve_fw_enabled = False
    pve_fw_policy_in = "DROP"
    pve_fw_bin = _which_sbin("pve-firewall")
    if pve_fw_bin:
        rc, out = _run_readonly_cmd([pve_fw_bin, "status"])
        if rc == 0 and "running" in out.lower():
            pve_fw_enabled = True
            cluster_fw = Path("/etc/pve/firewall/cluster.fw")
            if cluster_fw.is_file():
                try:
                    parsed_fw = parse_pve_cluster_fw(cluster_fw.read_text(encoding="utf-8", errors="replace"))
                    pve_fw_policy_in = str(parsed_fw.get("policy_in") or "DROP")
                except OSError:
                    pass

    ufw_active = False
    ufw_bin = _which_sbin("ufw")
    if ufw_bin:
        rc, out = _run_readonly_cmd([ufw_bin, "status"])
        if rc == 0 and "status: active" in out.lower():
            ufw_active = True

    ipt_policy = ""
    ipt_bin = _which_sbin("iptables")
    if ipt_bin:
        rc, out = _run_readonly_cmd([ipt_bin, "-S", "INPUT"])
        if rc == 0:
            for line in out.splitlines():
                if line.startswith("-P INPUT "):
                    ipt_policy = line.split()[-1]
                    break

    ip6t_policy = ""
    ip6t_bin = _which_sbin("ip6tables")
    if ip6t_bin:
        rc, out = _run_readonly_cmd([ip6t_bin, "-S", "INPUT"])
        if rc == 0:
            for line in out.splitlines():
                if line.startswith("-P INPUT "):
                    ip6t_policy = line.split()[-1]
                    break

    return parse_firewall_context(
        nft_json=nft_json,
        pve_firewall_enabled=pve_fw_enabled,
        pve_firewall_policy_in=pve_fw_policy_in,
        iptables_input_policy=ipt_policy,
        ip6tables_input_policy=ip6t_policy,
        ufw_active=ufw_active,
    )


def capture_local_exposure(host: str | None = None, include_udp: bool = False) -> ExposureProfile:
    """Run read-only `ss -tulnp` and firewall summary locally (safe fallback if absent)."""
    resolved_host = host or socket.gethostname() or "localhost"
    fw_summary = collect_firewall_summary()
    default_policy = str(fw_summary.get("default_inbound_policy") or "unknown")
    ss_bin = _which_sbin("ss")
    if not ss_bin:
        return ExposureProfile(
            host=resolved_host,
            default_inbound_policy=default_policy,
            entries=[],
            firewall_summary=fw_summary,
        )
    rc, out = _run_readonly_cmd([ss_bin, "-tulnp"], timeout=10)
    if rc != 0:
        return ExposureProfile(
            host=resolved_host,
            default_inbound_policy=default_policy,
            entries=[],
            firewall_summary=fw_summary,
        )
    return parse_ss_output(
        out,
        host=resolved_host,
        default_inbound_policy=default_policy,
        include_udp=include_udp,
        firewall_summary=fw_summary,
    )


def plan_local_scans(target: Path, out_dir: Path) -> list[dict[str, Any]]:
    """Build read-only scan commands for installed local defensive tools."""
    target_str = str(target.resolve())
    commands: list[dict[str, Any]] = []

    if shutil.which("trivy"):
        sarif_path = out_dir / "trivy.sarif"
        commands.append(
            {
                "tool": "trivy",
                "sarif_path": str(sarif_path),
                "cmd": [
                    "trivy",
                    "fs",
                    "--scanners",
                    "vuln,misconfig",
                    "--format",
                    "sarif",
                    "--output",
                    str(sarif_path),
                    target_str,
                ],
            }
        )
    if shutil.which("gitleaks"):
        sarif_path = out_dir / "gitleaks.sarif"
        commands.append(
            {
                "tool": "gitleaks",
                "sarif_path": str(sarif_path),
                "cmd": [
                    "gitleaks",
                    "detect",
                    "--source",
                    target_str,
                    "--no-git",
                    "--redact",
                    "--exit-code",
                    "0",
                    "--report-format",
                    "sarif",
                    "--report-path",
                    str(sarif_path),
                ],
            }
        )
    if shutil.which("opengrep"):
        sarif_path = out_dir / "opengrep.sarif"
        commands.append(
            {
                "tool": "opengrep",
                "sarif_path": str(sarif_path),
                "cmd": [
                    "opengrep",
                    "scan",
                    "--sarif",
                    "--sarif-output",
                    str(sarif_path),
                    target_str,
                ],
            }
        )
    if shutil.which("checkov"):
        sarif_path = out_dir / "checkov.sarif"
        commands.append(
            {
                "tool": "checkov",
                "sarif_path": str(sarif_path),
                "cmd": [
                    "checkov",
                    "-d",
                    target_str,
                    "--output",
                    "sarif",
                    "--output-file-path",
                    str(sarif_path),
                    "--soft-fail",
                ],
            }
        )
    return commands


def run_local_scan(target: Path, out_dir: Path, dry_run: bool = False) -> dict[str, Any]:
    """Execute installed read-only scans and correlate outputs into posture artifacts."""
    out_dir.mkdir(parents=True, exist_ok=True)
    planned = plan_local_scans(target, out_dir)
    if dry_run:
        return {
            "dry_run": True,
            "target": str(target.resolve()),
            "out_dir": str(out_dir.resolve()),
            "planned_scans": planned,
        }

    executed: list[dict[str, Any]] = []
    findings: list[Finding] = []

    for job in planned:
        proc = subprocess.run(job["cmd"], capture_output=True, text=True, timeout=300, check=False)
        sarif_file = Path(job["sarif_path"])
        parsed_count = 0
        if sarif_file.is_file():
            parsed = parse_sarif_file(sarif_file)
            findings.extend(parsed)
            parsed_count = len(parsed)
        executed.append(
            {
                "tool": job["tool"],
                "returncode": proc.returncode,
                "sarif_path": str(sarif_file),
                "findings_parsed": parsed_count,
            }
        )

    exposure = capture_local_exposure()
    report: PostureReport = correlate_findings(
        findings,
        exposure=exposure,
        host=exposure.host,
        metadata={"target": str(target.resolve()), "scans": executed},
    )

    posture_path = out_dir / "posture.json"
    sarif_out = out_dir / "posture.sarif"
    brief_out = out_dir / "agent-brief.md"
    posture_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    sarif_out.write_text(json.dumps(report_to_sarif(report), indent=2) + "\n", encoding="utf-8")
    brief_out.write_text(format_posture_brief(report), encoding="utf-8")

    return {
        "dry_run": False,
        "target": str(target.resolve()),
        "out_dir": str(out_dir.resolve()),
        "executed_scans": executed,
        "posture_json": str(posture_path),
        "posture_sarif": str(sarif_out),
        "agent_brief_md": str(brief_out),
        "posture_score": report.posture_score,
        "grade": report.grade,
    }
