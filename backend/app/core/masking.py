"""Masking of credentials in free text that Leuchtfeuer stores or sends: CI job logs, log messages from running
applications, stack traces.

Values of keys that look like credentials, bearer and basic credentials, passwords in URLs, private key blocks and
well-known token formats become ``****``. The masking is a safety net for text Leuchtfeuer did not write; findings'
secrets arrive masked and hashed already.
"""

from __future__ import annotations

import re

MASK = "****"

#: ``password: x``, ``API_KEY=x``, ``"token": "x"`` (not a reference such as ``$CI_JOB_TOKEN``).
_SECRET = re.compile(
    r"(?i)\b([\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential)[\w.-]*"
    r"[\"']?\s*[:=]\s*)(?![\"']?\$)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
#: ``Authorization: Bearer x``, ``Basic x``.
_AUTH = re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}")
#: ``https://user:password@host``.
_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+@")
#: Token formats that are recognizable without a key: Git providers, Leuchtfeuer, cloud providers, Slack, JWTs.
_TOKEN = re.compile(
    r"\b(?:glpat-[\w-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|lf(?:ci|p|i)_[\w-]{10,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[\w-]{10,}|sk-[A-Za-z0-9_-]{20,}|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,})"
)
_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)


def mask(text: str) -> str:
    """``text`` with credentials replaced by ``****``."""
    if not text:
        return text
    text = _KEY_BLOCK.sub("**** (private key masked)", text)
    text = _URL_CREDENTIALS.sub(lambda m: m.group(1) + MASK + "@", text)
    text = _AUTH.sub(lambda m: m.group(1) + " " + MASK, text)
    text = _SECRET.sub(lambda m: m.group(1) + MASK, text)
    return _TOKEN.sub(MASK, text)


def tail(text: str, limit: int) -> str:
    """The last ``limit`` characters of ``text`` (from a line start when possible), marked when cut."""
    if len(text) <= limit:
        return text
    cut = text[-limit:]
    newline = cut.find("\n")
    if 0 <= newline < 200:
        cut = cut[newline + 1 :]
    return "[... earlier output cut ...]\n" + cut


def head(text: str, limit: int) -> str:
    """The first ``limit`` characters of ``text``, marked when cut."""
    return text if len(text) <= limit else text[:limit] + "\n[... cut ...]"
