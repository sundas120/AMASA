"""Secret redaction for report excerpts and dashboard output.

Audit hardening (2026-12-30): the original pattern only matched a bare
``secret``/``password``/... key followed by ``[:=]`` and a single
whitespace-free value, so it leaked e.g. ``client_secret=...``,
``my_secret = ...``, JSON ``"password": "..."``, quoted multi-word
passwords, ``putString("password", "...")``, ``Authorization: Basic
...``, URL userinfo (``https://user:pass@host``) and well-known token
formats (``github_pat_``, ``ghp_``, ``sk-``, ``xoxb-``).  ``redact_obj``
also now masks values stored under sensitive dict keys, whatever their
shape, instead of only scanning string values for ``key=value`` text.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Sensitive-key detection (shared by text assignments and dict keys)
# ---------------------------------------------------------------------------

_SENSITIVE_SEGMENTS = frozenset({
    "password", "passwords", "passwd", "pwd", "passphrase",
    "secret", "secrets",
    "token", "tokens", "credential", "credentials", "authorization",
    "authentication", "auth",
})
_SENSITIVE_JOINED = frozenset({
    "apikey", "privatekey", "secretkey", "accesskey", "clientsecret",
    "accesstoken", "refreshtoken", "authtoken", "bearertoken",
    "sessiontoken", "sessionkey", "encryptionkey", "signingkey",
    "awssecretaccesskey", "clientpassword", "userpassword",
})
# Trailing segment that makes a key descriptive metadata, not a secret
# itself: password_policy / token_count / token_type stay readable.
_BENIGN_TRAILING = frozenset({
    "count", "policy", "length", "size", "type", "required", "enabled",
    "algorithm", "rotation", "strength", "expiry", "expires", "ttl",
    "field", "label", "placeholder", "visibility", "header",
})


def _key_segments(key: str) -> list[str]:
    # Split camelCase first (clientSecret -> client Secret), then on
    # any non-alphanumeric separator (snake_case, kebab-case, dotted).
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(key))
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    return [s for s in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if s]


def _is_sensitive_key(key) -> bool:
    """True if a key name denotes a secret value (not metadata about one)."""
    if not isinstance(key, str) or not key:
        return False
    segments = _key_segments(key)
    if not segments:
        return False
    joined = "".join(segments)
    sensitive = (
        joined in _SENSITIVE_JOINED
        or any(seg in _SENSITIVE_SEGMENTS for seg in segments)
        or joined.endswith(("password", "passwd", "secret", "token",
                            "apikey", "privatekey", "credential"))
    )
    if not sensitive:
        return False
    # password_policy / token_count: the sensitive word is a qualifier
    # and the trailing segment says this is metadata, not the secret.
    if len(segments) > 1 and segments[-1] in _BENIGN_TRAILING:
        return False
    return True


# ---------------------------------------------------------------------------
# Text patterns.  Order matters: structured credentials (URL userinfo,
# Basic/Bearer, known token formats, putString) run before the generic
# key=value assignment pass, so e.g. "Authorization: Basic <b64>" cannot
# be half-eaten by the assignment pattern leaving the credential behind.
# ---------------------------------------------------------------------------

_QUOTED = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""

_URL_USERINFO_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@:]+(?::[^\s/@]*)?@")
_BASIC_RE = re.compile(r"(?i)\b(Basic)\s+([A-Za-z0-9+/=]{8,})")
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(Authorization\s*[:=]\s*)(?:Basic|Bearer|Token)\s+\S+")
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-_\.]{8,}")
_TOKEN_FORMATS = [
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
     "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{16,}\b"),
     "[REDACTED-API-KEY]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
     "[REDACTED-API-KEY]"),
    (re.compile(r"\bxox[bpars]-[A-Za-z0-9\-]{10,}\b"),
     "[REDACTED-SLACK-TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
     "[REDACTED-GOOGLE-API-KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b"),
     "[REDACTED-JWT]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED-PRIVATE-KEY]"),
]

# putString("password", "hunter2") / putExtra(KEY_PASSWORD, "hunter2"):
# the secret is the second argument when the key names a credential.
_PUT_STRING_RE = re.compile(
    r"(?i)\b(putString|putExtra)(\s*\(\s*)"
    r"(?:([\"'])([^\"']+)\3|([A-Za-z_][A-Za-z0-9_.]*))"
    r"(\s*,\s*)"
    r"(" + _QUOTED + r"|[^\s,)]+)"
    r"(\s*\))")

# <string name="api_key">value</string> (Android resources / strings.xml)
_XML_STRING_RE = re.compile(
    r"(?i)(<[^>]*\bname\s*=\s*([\"'])([^\"']+)\2[^>]*>)([^<]+)(</)")

# URL query/fragment params (?api_key=...&next=/home): handled before
# the generic assignment pass, whose benign "https:" match would
# otherwise consume the whole URL as its value and skip the param.
_QUERY_PARAM_RE = re.compile(
    r"([?&#;])([A-Za-z][A-Za-z0-9_.\-]{0,80})=([^&\s\"'#;]+)")

# Assignment with a sensitive key: optional-quoted key, separator,
# then a quoted (possibly multi-word) or bare value.  The key pattern
# itself only matches credential-shaped names (snake/kebab/dotted and
# camelCase), so benign assignments ("severity: HIGH", "https://...")
# never match and cannot consume a following secret as their "value";
# the callback still vetoes metadata keys (password_policy etc.).
_SENSITIVE_KEY = (
    r"(?:(?:[A-Za-z0-9]+[_.\-])*"
    r"(?:api[_.\-]?key|private[_.\-]?key|access[_.\-]?key|"
    r"secret[_.\-]?key|encryption[_.\-]?key|session[_.\-]?key|"
    r"signing[_.\-]?key|client[_.\-]?secret|password|passwd|"
    r"passphrase|pwd|secret|token|credentials?|authorization|"
    r"authentication|auth)"
    r"(?:[_.\-][A-Za-z0-9]+)*"
    r"|[A-Za-z0-9]*(?:Password|Passwd|Passphrase|Secret|Token|"
    r"Credential|ApiKey|PrivateKey|AccessKey|ClientSecret|Auth)"
    r"(?:[A-Z][A-Za-z0-9]*)?"
    r"|(?:password|passwd|passphrase|secret|token|auth)"
    r"(?:[A-Z][A-Za-z0-9]*)+)")
_ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.\-])"
    r"([\"']?)(" + _SENSITIVE_KEY + r")\1"
    r"(\s*(?:=>|:=|[:=])\s*)"
    r"(" + _QUOTED + r"|[^\s\"',;&}\]<]+)")


def _basic_sub(match: re.Match) -> str:
    token = match.group(2)
    # "Basic authentication ..." is prose, not a credential: real
    # base64 user:pass is mixed-case and/or carries digits/symbols.
    if token.islower() and token.isalpha():
        return match.group(0)
    return f"{match.group(1)} [REDACTED]"


def _put_string_sub(match: re.Match) -> str:
    key = match.group(4) or match.group(5) or ""
    if not _is_sensitive_key(key):
        return match.group(0)
    value = match.group(7)
    quote = value[0] if value[:1] in ("\"", "'") else ""
    rendered = f"{quote}[REDACTED]{quote}" if quote else "[REDACTED]"
    key_rendered = (f"{match.group(3)}{key}{match.group(3)}"
                    if match.group(3) else key)
    return (f"{match.group(1)}{match.group(2)}{key_rendered}"
            f"{match.group(6)}{rendered}{match.group(8)}")


def _xml_string_sub(match: re.Match) -> str:
    if not _is_sensitive_key(match.group(3)):
        return match.group(0)
    return f"{match.group(1)}[REDACTED]{match.group(5)}"


def _query_param_sub(match: re.Match) -> str:
    if not _is_sensitive_key(match.group(2)):
        return match.group(0)
    return f"{match.group(1)}{match.group(2)}=[REDACTED]"


def _assignment_sub(match: re.Match) -> str:
    quote, key, separator, value = match.groups()
    if not _is_sensitive_key(key):
        return match.group(0)
    value_quote = value[0] if value[:1] in ("\"", "'") else ""
    rendered = (f"{value_quote}[REDACTED]{value_quote}"
                if value_quote else "[REDACTED]")
    return f"{quote}{key}{quote}{separator}{rendered}"


def redact(text: str | None) -> str:
    if not text:
        return ""
    out = str(text)
    out = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", out)
    out = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _BASIC_RE.sub(_basic_sub, out)
    out = _BEARER_RE.sub(r"\1 [REDACTED]", out)
    for pattern, repl in _TOKEN_FORMATS:
        out = pattern.sub(repl, out)
    out = _PUT_STRING_RE.sub(_put_string_sub, out)
    out = _XML_STRING_RE.sub(_xml_string_sub, out)
    out = _QUERY_PARAM_RE.sub(_query_param_sub, out)
    out = _ASSIGNMENT_RE.sub(_assignment_sub, out)
    return out


def redact_obj(value):
    """Recursively redact secrets in any JSON-shaped value.

    Used before saving a job and before returning API responses, so a
    hardcoded AWS/Google key found in evidence can never be read back
    in full from /api/jobs/<id> (issue 4, 2026-12-28).  Values stored
    under sensitive keys (``password``, ``client_secret``, ``*_token``
    ...) are masked wholesale, and secret-shaped dict keys are masked
    too; benign metadata keys (``token_count``) are left alone.
    """
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = redact(k) if isinstance(k, str) else k
            if _is_sensitive_key(k):
                # Mask the whole value: a nested {"value": ...} under a
                # sensitive key must not leak through recursion.
                out[key] = "[REDACTED]" if v not in (None, "") else v
            else:
                out[key] = redact_obj(v)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_obj(v) for v in value]
    return value
