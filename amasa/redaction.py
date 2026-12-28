"""Secret redaction for report excerpts and dashboard output."""
from __future__ import annotations

import re

_PATTERNS = [
    (re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|token|aws_secret_access_key|"
                r"private[_-]?key)\b\s*[:=]\s*[\"']?[^\s\"',;]{4,}"), r"\1=[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED-GOOGLE-API-KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-_\.]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[REDACTED-PRIVATE-KEY]"),
]


def redact(text: str | None) -> str:
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_obj(value):
    """Recursively redact secrets in any JSON-shaped value.

    Used before saving a job and before returning API responses, so a
    hardcoded AWS/Google key found in evidence can never be read back
    in full from /api/jobs/<id> (issue 4, 2026-12-28).
    """
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_obj(v) for v in value]
    return value
