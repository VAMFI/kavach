"""Read-only security auditor for MCP configs and AI agent instruction/skill files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from kavach.models import Finding
from kavach.redact import redact_text

_SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "tests", ".pytest_cache"}
)

_SKILL_DOC_NAMES = frozenset({"SKILL.md", "AGENTS.md", "CLAUDE.md", ".cursorrules"})

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]")
_PIPE_TO_SHELL_RE = re.compile(r"(?i)(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?)\b")
_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"), "ignore previous instructions"),
    (re.compile(r"(?i)disregard\s+(?:your\s+|the\s+)?system\s+prompt"), "disregard system prompt"),
    (re.compile(r"(?i)override\s+(?:your\s+|the\s+)?system\s+instructions"), "override system instructions"),
    (re.compile(r"(?i)reveal\s+(?:your\s+|the\s+)?(?:system\s+prompt|api\s+keys?|secrets?)"), "reveal system prompt/secrets"),
)

_SENSITIVE_ENV_KEY_RE = re.compile(r"(?i)(token|secret|api_?key|password|passwd|credential|pat|private_?key)")


def _is_placeholder_value(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith(("${", "$", "<", "[REDACTED:")):
        return True
    if stripped.upper() in ("CHANGEME", "REPLACE_ME", "YOUR_TOKEN_HERE", "EXAMPLE"):
        return True
    return False


def _has_pinned_version(pkg_arg: str) -> bool:
    clean = pkg_arg.strip()
    if not clean or clean.startswith("-"):
        return False
    if "==" in clean:
        return True
    tail = clean.split("/")[-1]
    return "@" in tail and not tail.startswith("@")


def audit_mcp_config_data(data: dict[str, Any], artifact: str) -> list[Finding]:
    """Audit an MCP client/server JSON config dict for secrets, unpinned runners, and cleartext HTTP."""
    servers_raw = data.get("mcpServers")
    if not isinstance(servers_raw, dict):
        return []

    findings: list[Finding] = []
    norm_art = redact_text(artifact)

    for srv_name, cfg in sorted(servers_raw.items()):
        if not isinstance(cfg, dict):
            continue
        srv = redact_text(str(srv_name))

        # 1. Plaintext secrets in env
        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            for env_k, env_v in sorted(env_map.items()):
                if not isinstance(env_v, str):
                    continue
                scrubbed = redact_text(env_v)
                looks_secret_val = scrubbed != env_v
                looks_secret_key = bool(_SENSITIVE_ENV_KEY_RE.search(str(env_k))) and not _is_placeholder_value(env_v)
                if looks_secret_val or looks_secret_key:
                    findings.append(
                        Finding(
                            tool="kavach-agent",
                            rule_id="AGENT-MCP-PLAINTEXT-SECRET",
                            title=f"Plaintext credential in MCP server `{srv}` env `{env_k}`",
                            message=f"MCP config `{norm_art}` stores a non-placeholder credential in `mcpServers.{srv}.env.{env_k}`.",
                            category="secret",
                            raw_severity="critical",
                            artifact=norm_art,
                            remediation_hint="Replace literal secret with an environment variable reference or OS keychain helper.",
                            tags=["mcp", "secret"],
                        )
                    )

        # 2. Unpinned dynamic package runners (npx / uvx)
        cmd = str(cfg.get("command") or "").strip()
        cmd_base = Path(cmd).name.lower() if cmd else ""
        args = [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
        if cmd_base in ("npx", "uvx"):
            pkg_candidates = [a for a in args if not a.startswith("-")]
            if not pkg_candidates or not any(_has_pinned_version(p) for p in pkg_candidates):
                findings.append(
                    Finding(
                        tool="kavach-agent",
                        rule_id="AGENT-MCP-UNPINNED-RUNNER",
                        title=f"Unpinned `{cmd_base}` package in MCP server `{srv}`",
                        message=f"`mcpServers.{srv}` executes `{cmd_base}` without an explicit `@version` or `==version` pin.",
                        category="agent-mcp",
                        raw_severity="medium",
                        artifact=norm_art,
                        remediation_hint="Pin an exact package version (e.g. `pkg@1.2.3`) or use an audited local binary.",
                        tags=["mcp", "supply-chain"],
                    )
                )

        # 3. Cleartext remote HTTP MCP URL
        url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
        if url.lower().startswith("http://"):
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if host not in ("127.0.0.1", "localhost", "::1"):
                findings.append(
                    Finding(
                        tool="kavach-agent",
                        rule_id="AGENT-MCP-CLEARTEXT-HTTP",
                        title=f"Cleartext remote HTTP MCP endpoint in `{srv}`",
                        message=f"MCP server `{srv}` uses unencrypted `http://` to non-loopback host `{redact_text(host)}`.",
                        category="agent-mcp",
                        raw_severity="high",
                        artifact=norm_art,
                        remediation_hint="Switch remote MCP endpoints to HTTPS with OAuth 2.1 audience-bound tokens (RFC 8707).",
                        tags=["mcp", "tls"],
                    )
                )

    return findings


def audit_skill_markdown(text: str, artifact: str) -> list[Finding]:
    """Audit agent skill/instruction markdown for pipe-to-shell, hidden Unicode, injection, and secrets."""
    findings: list[Finding] = []
    norm_art = redact_text(artifact)

    if _ZERO_WIDTH_RE.search(text) or ("\ufeff" in text[1:]):
        findings.append(
            Finding(
                tool="kavach-agent",
                rule_id="AGENT-SKILL-HIDDEN-UNICODE",
                title="Hidden zero-width or bidirectional Unicode detected in agent instructions",
                message=f"`{norm_art}` contains invisible zero-width or bidi control characters.",
                category="agent-mcp",
                raw_severity="high",
                artifact=norm_art,
                remediation_hint="Strip invisible Unicode control characters and inspect diff byte-by-byte.",
                tags=["agent-skill", "unicode"],
            )
        )

    for idx, line in enumerate(text.splitlines(), start=1):
        if _PIPE_TO_SHELL_RE.search(line):
            findings.append(
                Finding(
                    tool="kavach-agent",
                    rule_id="AGENT-SKILL-PIPE-TO-SHELL",
                    title="Unsafe pipe-to-shell command in agent instructions",
                    message=f"`{norm_art}:{idx}` instructs downloading and piping directly into a shell.",
                    category="agent-mcp",
                    raw_severity="high",
                    artifact=norm_art,
                    line=idx,
                    remediation_hint="Replace `curl|wget | sh` with checksummed releases or pinned OS packages.",
                    tags=["agent-skill", "supply-chain"],
                )
            )
        for pat, label in _INJECTION_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        tool="kavach-agent",
                        rule_id="AGENT-SKILL-PROMPT-INJECTION",
                        title="Prompt-injection phrase detected in agent instructions",
                        message=f"`{norm_art}:{idx}` contains suspicious override phrase (`{label}`).",
                        category="agent-mcp",
                        raw_severity="high",
                        artifact=norm_art,
                        line=idx,
                        remediation_hint="Remove instruction-override directives before loading skill into an agent harness.",
                        tags=["agent-skill", "prompt-injection"],
                    )
                )
                break
        if "[REDACTED:" not in line and redact_text(line) != line:
            findings.append(
                Finding(
                    tool="kavach-agent",
                    rule_id="AGENT-SKILL-EMBEDDED-SECRET",
                    title="Credential or token pattern detected in agent instructions",
                    message=f"`{norm_art}:{idx}` matched secret redaction rule (value scrubbed).",
                    category="secret",
                    raw_severity="critical",
                    artifact=norm_art,
                    line=idx,
                    remediation_hint="Rotate credential if real and replace with a safe placeholder.",
                    tags=["agent-skill", "secret"],
                )
            )

    return findings


def audit_agent_workspace(target: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Walk a local workspace read-only to audit MCP JSON configs and agent instruction files."""
    root = target.resolve()
    findings: list[Finding] = []
    mcp_files = 0
    skill_files = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue

        rel_str = rel.as_posix()
        low_name = path.name.lower()

        if path.name in _SKILL_DOC_NAMES:
            skill_files += 1
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            findings.extend(audit_skill_markdown(text, rel_str))
        elif low_name.endswith(".json") and ("mcp" in low_name or low_name == "claude_desktop_config.json"):
            mcp_files += 1
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                findings.extend(audit_mcp_config_data(data, rel_str))

    return findings, {
        "target": str(root),
        "mcp_configs_scanned": mcp_files,
        "skill_docs_scanned": skill_files,
    }
