"""Deterministic credential, token, and hash redaction for Kavach outputs."""

from __future__ import annotations

import re
from typing import Any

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
        re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{16,}=*"),
        r"\1 [REDACTED:bearer_token]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|api_key|apikey|access_token|auth_token|token|authorization)"
            r"(\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})(['\"]?)"
        ),
        r"\1\2[REDACTED:secret]\4",
    ),
)


def redact_text(text: str | None) -> str:
    """Scrub sensitive tokens, keys, JWTs, and hashes from a string."""
    if not text:
        return ""
    result = str(text)
    for pattern, replacement in _REDACTION_RULES:
        result = pattern.sub(replacement, result)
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
