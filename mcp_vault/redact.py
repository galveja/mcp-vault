"""Secret redaction for the audit trace.

Two layers: the exact values the broker injected (whatever their shape), and patterns
for well-known secret formats (provider prefixes, bearer tokens, key=value pairs).
"""
from __future__ import annotations

import re
from typing import Iterable

REDACTED = "***REDACTED***"

PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"nvapi-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]+", re.IGNORECASE),
    re.compile(r"((?:api[_-]?key|token|secret|password|passwd|pwd)\s*[=:]\s*)([^\s,'\"]+)",
               re.IGNORECASE),
]


def redact(text: str, known: Iterable[str] = ()) -> str:
    if not text:
        return text
    # Longest first, so a secret that contains another is removed whole.
    for s in sorted((s for s in known if s and len(s) >= 4), key=len, reverse=True):
        text = text.replace(s, REDACTED)
    for p in PATTERNS:
        text = p.sub((lambda m: m.group(1) + REDACTED) if p.groups >= 2 else REDACTED, text)
    return text


def redact_obj(obj, known: Iterable[str] = ()):
    known = tuple(known)
    if isinstance(obj, str):
        return redact(obj, known)
    if isinstance(obj, list):
        return [redact_obj(x, known) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v, known) for k, v in obj.items()}
    return obj
