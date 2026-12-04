"""Deterministic credential, token, and hash redaction for Kavach outputs."""

from __future__ import annotations

import re
from typing import Any

_PLACEHOLDER_LITERALS = frozenset(
    {
        "bearer",
        "basic",
        "digest",
        "oauth",
        "token",
        "secret",
        "password",
        "passwd",
        "apikey",
        "api_key",
        "changeme",
        "replace_me",
        "your_token_here",
        "your_api_key",
        "example",
        "dummy",
        "placeholder",
        "redacted",
        "none",
        "null",
        "true",
        "false",
        "undefined",
    }
)

_PLACEHOLDER_ENV_RE = re.compile(
    r"^(?:YOUR|REPLACE|CHANGEME|EXAMPLE|SAMPLE|DUMMY|PLACEHOLDER)_[A-Z0-9_]+$",
    re.IGNORECASE,
)


def is_placeholder_secret(val: str) -> bool:
    """Return True if `val` is an env reference, template placeholder, or doc keyword."""
    cleaned = val.strip().strip("`'\"")
    if not cleaned:
        return True
    if cleaned.startswith(("$", "<", "{{", "[[", "[REDACTED:")):
        return True
    if cleaned.endswith((">", "}}", "]]")) and ("<" in cleaned or "{{" in cleaned or "[[" in cleaned):
        return True
    low = cleaned.lower()
    if low in _PLACEHOLDER_LITERALS:
        return True
    if _PLACEHOLDER_ENV_RE.match(cleaned):
        return True
    if len(set(low)) == 1 and low[0] in ("*", "x", ".", "-", "_"):
        return True
    return False


_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api_key|apikey|access_token|auth_token|token|authorization)"
    r"(\s*[:=]\s*['\"`]?)(?!\[REDACTED:)([^\s'\"`,;}{]{6,})(['\"`]?)"
)


def _redact_kv_match(match: re.Match[str]) -> str:
    val = match.group(3)
    if is_placeholder_secret(val):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}[REDACTED:secret]{match.group(4)}"


_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
        ),
        "[REDACTED:private_key]",
    ),
    (
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        "[REDACTED:private_key_header]",
    ),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"), "[REDACTED:github_pat]"),
    (re.compile(r"\bgh[opusr]_[A-Za-z0-9]{12,}\b"), "[REDACTED:github_token]"),
    (re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED:api_key]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED:google_api_key]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED:slack_token]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        "[REDACTED:jwt]",
    ),
    (
        re.compile(r"\$(?:6|5|2[aby]|y)\$[A-Za-z0-9./$+=,-]{8,}"),
        "[REDACTED:password_hash]",
    ),
    (
        re.compile(r"(?i)\b(bearer)\s+(?![<$[{\[])[A-Za-z0-9._~+/-]{16,}=*"),
        r"\1 [REDACTED:bearer_token]",
    ),
)


def redact_text(text: str | None) -> str:
    """Scrub sensitive tokens, keys, JWTs, and hashes from a string."""
    if not text:
        return ""
    result = str(text)
    for pattern, replacement in _REDACTION_RULES:
        result = pattern.sub(replacement, result)
    result = _KV_SECRET_RE.sub(_redact_kv_match, result)
    return result


def redact_obj(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_obj(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_obj(v) for v in value)
    if isinstance(value, dict):
        return {str(k): redact_obj(v) for k, v in value.items()}
    return value
