"""Core data structures and canonical taxonomy for Kavach."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

RANK_TO_SEVERITY: dict[int, str] = {v: k for k, v in SEVERITY_RANK.items()}

VALID_CATEGORIES = frozenset(
    {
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
    }
)

VALID_EXPOSURE_TIERS = frozenset(
    {
        "public-internet",
        "lan-vpn",
        "loopback-only",
        "unknown",
    }
)


def normalize_severity(value: str | None, default: str = "medium") -> str:
    """Normalize arbitrary severity labels into canonical levels."""
    if not value:
        return default
    low = value.strip().lower()
    mapping = {
        "crit": "critical",
        "critical": "critical",
        "fatal": "critical",
        "high": "high",
        "error": "high",
        "err": "high",
        "med": "medium",
        "medium": "medium",
        "warn": "medium",
        "warning": "medium",
        "moderate": "medium",
        "low": "low",
        "note": "low",
        "minor": "low",
        "info": "info",
        "informational": "info",
        "ok": "info",
        "none": "info",
    }
    return mapping.get(low, default)


@dataclass(slots=True)
class ExposureEntry:
    """Single listening socket or exposed service endpoint."""

    protocol: str
    bind_address: str
    port: int
    process: str = ""
    exposure_tier: str = "unknown"
    service: str = ""
    artifact_hints: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ExposureProfile:
    """Aggregated host/edge network exposure context used for correlation."""

    host: str = "localhost"
    default_inbound_policy: str = "unknown"
    entries: list[ExposureEntry] = field(default_factory=list)
    public_endpoints: list[str] = field(default_factory=list)
    firewall_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "default_inbound_policy": self.default_inbound_policy,
            "entries": [e.to_dict() for e in self.entries],
            "public_endpoints": list(self.public_endpoints),
            "firewall_summary": dict(self.firewall_summary),
        }


@dataclass(slots=True)
class Finding:
    """Normalized defensive security finding with infra-aware agent research contract."""

    tool: str
    rule_id: str
    title: str
    message: str
    category: str
    raw_severity: str
    effective_severity: str = ""
    exposure_tier: str = "unknown"
    artifact: str = ""
    line: int | None = None
    recommended_skill: str = ""
    safety_gate: str = ""
    verify_hint: str = ""
    remediation_hint: str = ""
    tags: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    fingerprint: str = ""
    detected_infra: str = ""
    observed: str = ""
    expected: str = ""
    standards_refs: list[str] = field(default_factory=list)
    research_query: str = ""
    verify_target: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.raw_severity = normalize_severity(self.raw_severity)
        if not self.effective_severity:
            self.effective_severity = self.raw_severity
        else:
            self.effective_severity = normalize_severity(self.effective_severity)
        if self.category not in VALID_CATEGORIES:
            self.category = "host-hardening"
        if self.exposure_tier not in VALID_EXPOSURE_TIERS:
            self.exposure_tier = "unknown"
        if not self.sources:
            self.sources = [self.tool]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PostureReport:
    """Correlated, redacted security posture summary."""

    schema_version: str
    generated_at: str
    host: str
    posture_score: int
    grade: str
    counts: dict[str, int]
    tools_ingested: list[str]
    findings: list[Finding]
    exposure: ExposureProfile
    skill_summary: dict[str, int]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "host": self.host,
            "posture_score": self.posture_score,
            "grade": self.grade,
            "counts": dict(self.counts),
            "tools_ingested": list(self.tools_ingested),
            "skill_summary": dict(self.skill_summary),
            "exposure": self.exposure.to_dict(),
            "metadata": dict(self.metadata),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class DiffResult:
    """Comparison between baseline and current PostureReport."""

    baseline_score: int
    current_score: int
    score_delta: int
    new: list[dict[str, Any]]
    resolved: list[dict[str, Any]]
    escalated: list[dict[str, Any]]
    deescalated: list[dict[str, Any]]
    unchanged_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
