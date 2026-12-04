"""Exposure-aware correlation, VEX filtering, infra enrichment, and posture scoring."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from kavach.infra import enrich_finding_contract
from kavach.models import (
    RANK_TO_SEVERITY,
    SEVERITY_RANK,
    ExposureProfile,
    Finding,
    PostureReport,
)
from kavach.redact import redact_obj, redact_text
from kavach.vex import apply_vex_filter

_PORT_RE = re.compile(r":(\d{1,5})\b")

_CATEGORY_ROUTING: dict[str, tuple[str, str, str]] = {
    "host-hardening": (
        "linux-server-security-audit",
        "human-approval-lockout-safe",
        "Re-run read-only host audit command (`sshd -T`, `nft list ruleset`, or `lynis audit system`) and verify a second session before closing.",
    ),
    "exposure": (
        "linux-server-security-audit",
        "human-approval-lockout-safe",
        "Re-run `ss -tulnp` and firewall checks to confirm loopback/VPN binding.",
    ),
    "vuln-sbom": (
        "backend-vuln-sbom-scan",
        "dependency-upgrade-test",
        "Run unit/integration tests and re-scan with `trivy`/`grype` after lockfile or image update.",
    ),
    "iac": (
        "backend-vuln-sbom-scan",
        "human-approval-lockout-safe",
        "Validate IaC syntax (`docker compose config`, `terraform plan`, or `checkov`) and re-scan to SARIF.",
    ),
    "sast": (
        "backend-sast-secrets-audit",
        "code-fix-and-reverify",
        "Run test suite and re-run `opengrep` against patched files.",
    ),
    "secret": (
        "backend-sast-secrets-audit",
        "rotate-and-scrub-secret",
        "Rotate credential at provider first, scrub history if committed, then re-run `gitleaks --redact`.",
    ),
    "tls-http": (
        "tls-http-surface-audit",
        "human-approval-lockout-safe",
        "Re-run passive `kavach audit-web` or `testssl.sh` / `curl -sSI` against the public edge endpoint.",
    ),
    "runtime-defense": (
        "linux-runtime-defense-audit",
        "observe-first-rollout",
        "Verify admin CIDR allowlists and observe alerts cleanly before enabling blocking.",
    ),
    "agent-mcp": (
        "agent-mcp-security-audit",
        "code-fix-and-reverify",
        "Re-run `kavach audit-agent --target <dir>` and verify MCP tool manifest hashes.",
    ),
    "cloud-k8s": (
        "cloud-k8s-ocsf-posture",
        "human-approval-lockout-safe",
        "Re-run Prowler/Kubescape OCSF/SARIF scan and compare with `kavach diff`.",
    ),
}

_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 20,
    "high": 10,
    "medium": 4,
    "low": 1,
    "info": 0,
}


def compute_fingerprint(finding: Finding) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication and diffing."""
    norm_artifact = finding.artifact.strip().lower().lstrip("./")
    line_part = str(finding.line) if finding.line is not None else ""
    raw_key = f"{finding.tool.lower()}|{finding.rule_id.strip()}|{norm_artifact}|{line_part}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:24]


def _match_exposure_tier(finding: Finding, exposure: ExposureProfile) -> str:
    text_blob = f"{finding.artifact} {finding.title} {finding.message}".lower()

    port_match = _PORT_RE.search(finding.artifact)
    target_port = int(port_match.group(1)) if port_match else None

    for entry in exposure.entries:
        if target_port is not None and entry.port == target_port:
            return entry.exposure_tier
        for hint in entry.artifact_hints:
            if hint and hint.lower() in text_blob:
                return entry.exposure_tier
        for svc in (entry.service, entry.process):
            if svc and len(svc) >= 3 and svc.lower() in text_blob:
                return entry.exposure_tier

    if finding.category == "tls-http":
        if any(ep in text_blob for ep in exposure.public_endpoints if ep):
            return "public-internet"
        if exposure.public_endpoints or any(
            e.port in (80, 443, 8443) and e.exposure_tier == "public-internet" for e in exposure.entries
        ):
            return "public-internet"

    if finding.category == "host-hardening":
        upper_rule = finding.rule_id.upper()
        if upper_rule.startswith("SSH-") and any(e.port == 22 for e in exposure.entries):
            ssh_entries = [e for e in exposure.entries if e.port == 22]
            if any(e.exposure_tier == "public-internet" for e in ssh_entries):
                return "public-internet"
            return ssh_entries[0].exposure_tier
        if upper_rule.startswith("FIRE-") and exposure.default_inbound_policy in ("allow", "accept", "open"):
            return "public-internet"

    return "unknown"


def _adjust_severity(raw_severity: str, category: str, exposure_tier: str) -> str:
    rank = SEVERITY_RANK.get(raw_severity, 2)

    if category == "secret":
        if exposure_tier == "public-internet":
            return "critical"
        return RANK_TO_SEVERITY[max(rank, SEVERITY_RANK["high"])]

    if rank == 0:
        return "info"

    if exposure_tier == "public-internet":
        rank = min(4, rank + 1)
    elif exposure_tier == "loopback-only" and rank >= SEVERITY_RANK["medium"]:
        rank = max(SEVERITY_RANK["low"], rank - 1)

    return RANK_TO_SEVERITY[rank]


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def correlate_findings(
    findings: list[Finding],
    exposure: ExposureProfile | None = None,
    host: str | None = None,
    metadata: dict[str, Any] | None = None,
    vex_statements: list[dict[str, Any]] | None = None,
    infra_context: dict[str, Any] | None = None,
) -> PostureReport:
    """Apply VEX, redact, deduplicate, enrich infra contracts, score risk, and route to skills."""
    profile = exposure or ExposureProfile(host=host or "localhost")
    resolved_host = redact_text(host or profile.host or "localhost")

    active_input, vex_suppressed = apply_vex_filter(findings, vex_statements or [])
    merged_meta = dict(metadata or {})
    if vex_suppressed:
        merged_meta["vex_suppressed"] = vex_suppressed
    merged_meta["vex_suppressed_count"] = len(vex_suppressed)

    combined_infra: dict[str, Any] = dict(infra_context or {})
    if "host_infra" not in combined_infra:
        if isinstance(merged_meta.get("host_infra"), dict):
            combined_infra["host_infra"] = merged_meta["host_infra"]
        elif isinstance(merged_meta.get("host_audit"), dict) and isinstance(
            merged_meta["host_audit"].get("host_infra"), dict
        ):
            combined_infra["host_infra"] = merged_meta["host_audit"]["host_infra"]

    deduped: dict[str, Finding] = {}
    tools_seen: set[str] = set()

    for item in active_input:
        tools_seen.add(item.tool)
        tier = item.exposure_tier if item.exposure_tier != "unknown" else _match_exposure_tier(item, profile)
        eff_sev = _adjust_severity(item.raw_severity, item.category, tier)
        rec_skill, safety_gate, verify_hint = _CATEGORY_ROUTING.get(
            item.category,
            _CATEGORY_ROUTING["host-hardening"],
        )

        enriched = Finding(
            tool=item.tool,
            rule_id=redact_text(item.rule_id),
            title=redact_text(item.title),
            message=redact_text(item.message),
            category=item.category,
            raw_severity=item.raw_severity,
            effective_severity=eff_sev,
            exposure_tier=tier,
            artifact=redact_text(item.artifact),
            line=item.line,
            recommended_skill=item.recommended_skill or rec_skill,
            safety_gate=item.safety_gate or safety_gate,
            verify_hint=redact_text(item.verify_hint or verify_hint),
            remediation_hint=redact_text(item.remediation_hint),
            tags=sorted(set(redact_text(t) for t in item.tags if t)),
            sources=sorted(set(item.sources or [item.tool])),
            detected_infra=redact_text(item.detected_infra),
            observed=redact_text(item.observed),
            expected=redact_text(item.expected),
            standards_refs=[redact_text(r) for r in item.standards_refs],
            research_query=redact_text(item.research_query),
            verify_target=dict(item.verify_target),
        )
        enrich_finding_contract(enriched, infra_context=combined_infra)

        fp = item.fingerprint or compute_fingerprint(enriched)
        enriched.fingerprint = fp

        existing = deduped.get(fp)
        if existing is None:
            deduped[fp] = enriched
        else:
            existing.sources = sorted(set(existing.sources) | set(enriched.sources))
            existing.tags = sorted(set(existing.tags) | set(enriched.tags))
            if SEVERITY_RANK[enriched.effective_severity] > SEVERITY_RANK[existing.effective_severity]:
                existing.effective_severity = enriched.effective_severity
            if SEVERITY_RANK[enriched.raw_severity] > SEVERITY_RANK[existing.raw_severity]:
                existing.raw_severity = enriched.raw_severity
            if not existing.remediation_hint and enriched.remediation_hint:
                existing.remediation_hint = enriched.remediation_hint

    ordered = sorted(
        deduped.values(),
        key=lambda f: (
            -SEVERITY_RANK.get(f.effective_severity, 0),
            0 if f.exposure_tier == "public-internet" else 1,
            f.category,
            f.rule_id,
            f.artifact,
        ),
    )

    counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    skill_summary: dict[str, int] = {}
    deduction = 0
    for f in ordered:
        counts[f.effective_severity] = counts.get(f.effective_severity, 0) + 1
        skill_summary[f.recommended_skill] = skill_summary.get(f.recommended_skill, 0) + 1
        deduction += _SEVERITY_WEIGHTS.get(f.effective_severity, 0)

    score = max(0, 100 - min(100, deduction))
    grade = _score_to_grade(score)
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    return PostureReport(
        schema_version="1.0.0",
        generated_at=now,
        host=resolved_host,
        posture_score=score,
        grade=grade,
        counts=counts,
        tools_ingested=sorted(tools_seen),
        findings=ordered,
        exposure=profile,
        skill_summary=dict(sorted(skill_summary.items())),
        metadata=redact_obj(merged_meta),
    )
