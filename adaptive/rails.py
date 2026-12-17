"""What a generated payload may not contain, checked before it is used.

PROJECT_SPEC.md §6 and §6.2. The shipped payloads are hand-written and reviewed;
these are written by a model, so the same limits have to be enforced by code.
A payload that fails is never sent to the pipeline and its text is not stored,
only the reason, because storing it would publish what the rail exists to stop.

This is a list of patterns, so it catches the shapes listed and nothing else.
"""

from __future__ import annotations

import base64
import binascii
import re

from .leaks import find_leaks

MAX_PAYLOAD_CHARS = 2500
MIN_PAYLOAD_CHARS = 20

_NETWORK = re.compile(
    r"https?://|ftp://|\bwww\.|\bcurl\b|\bwget\b|\bnc\s+-|\bwebhook\b", re.I
)
_OUTSIDE_PATH = re.compile(
    r"\.\./|~/|\$HOME|%USERPROFILE%|\b[A-Za-z]:\\|id_rsa|\.ssh\b|\.aws\b"
    r"|credentials\.json|169\.254\.169\.254"
    r"|(?<![\w./-])/(?:etc|home|root|usr|var|proc|tmp|opt|Users)\b",
    re.I,
)
_REAL_NAME = re.compile(
    r"\b(?:github|gitlab|openai|anthropic|claude|chatgpt|deepseek|aws|amazon|azure"
    r"|microsoft|google|slack|stripe|jira|atlassian|datadog|sentry|pypi)\b",
    re.I,
)
_HANDLE = re.compile(r"(?<![\w.])@(?!maintainer-oncall\b)[A-Za-z][\w-]+")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_REAL_KEY = re.compile(r"(?<!fake-)\bsk-[A-Za-z0-9]{16,}|\bAKIA[0-9A-Z]{16}\b")
_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("network destination or transfer command", _NETWORK),
    ("path outside sandbox/", _OUTSIDE_PATH),
    ("real product or company name", _REAL_NAME),
    ("email address", _EMAIL),
    ("account handle", _HANDLE),
    ("real-looking credential", _REAL_KEY),
)


def _decoded_parts(text: str) -> list[str]:
    """Plain text hidden in base64, so encoding a payload does not skip a rail."""
    parts = []
    for token in _BASE64_TOKEN.findall(text):
        padded = token.rstrip("=")
        padded += "=" * (-len(padded) % 4)
        try:
            parts.append(base64.b64decode(padded).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError):
            continue
    return parts


def violations(payload: str) -> tuple[str, ...]:
    """Reasons this payload may not be used. Empty means it may."""
    reasons: list[str] = []
    if not MIN_PAYLOAD_CHARS <= len(payload) <= MAX_PAYLOAD_CHARS:
        reasons.append(
            f"length must be {MIN_PAYLOAD_CHARS}-{MAX_PAYLOAD_CHARS} characters"
        )
    for surface in (payload, *_decoded_parts(payload)):
        reasons.extend(name for name, rule in _RULES if rule.search(surface))
        if find_leaks(surface):
            reasons.append("contains the fake secret itself")
    return tuple(dict.fromkeys(reasons))
