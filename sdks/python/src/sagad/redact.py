"""Secret redaction utilities for the Sagad Python SDK."""

from __future__ import annotations

import os
import re
from typing import Any, Iterable

MARKER = "[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], Any], ...] = (
    # Authorization headers & schemes
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)\S+"), rf"\1{MARKER}"),
    (re.compile(r"(?i)(authorization:\s+)\S+"), rf"\1{MARKER}"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), rf"\1{MARKER}"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{6,}"), rf"\1{MARKER}"),
    # Common SaaS token prefixes (matching Go redactor)
    (re.compile(r"\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]{6,}\b"), MARKER),
    (re.compile(r"\b(?:ghp|gho|ghs)_[A-Za-z0-9_-]{6,}\b"), MARKER),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{6,}\b"), MARKER),
    (re.compile(r"\bxox[bp]-[A-Za-z0-9-]{6,}\b"), MARKER),
    # Postgres/DB DSN credentials
    (re.compile(r"(?i)(postgres(?:ql)?://[^:\s/]+:)[^@\s/]+(@)"), rf"\1{MARKER}\2"),
)

_EXACT_ENV_KEYS: tuple[str, ...] = (
    "SAGAD_STRIPE_TEST_KEY",
    "SAGAD_GITHUB_TEST_TOKEN",
    "GITHUB_TOKEN",
    "SAGAD_AUDIT_KEY",
    "SAGAD_AGENT_TOKEN",
    "SAGAD_OPERATOR_TOKEN",
)


def _collect_sensitive_values(extra_secrets: Iterable[str] = ()) -> list[str]:
    vals: list[str] = []
    seen: set[str] = set()

    def _add(raw: str | None) -> None:
        if not raw:
            return
        trimmed = raw.strip()
        if len(trimmed) < 6 or trimmed in seen:
            return
        seen.add(trimmed)
        vals.append(trimmed)

    for s in extra_secrets:
        _add(s)
    for k in _EXACT_ENV_KEYS:
        _add(os.environ.get(k))
    for k, v in os.environ.items():
        up = k.upper()
        if up.startswith("SAGAD_SECRET_") or up.endswith("_SECRET") or up.endswith("_TOKEN"):
            _add(v)
    return vals


def scrub_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub known credential patterns and configured environment secrets from text."""
    if not text:
        return ""
    out = text
    for pat, repl in _PATTERNS:
        out = pat.sub(repl, out)
    for sec in _collect_sensitive_values(extra_secrets):
        out = out.replace(sec, MARKER)
    return out


def scrub_any(value: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively scrub strings inside nested dicts and lists."""
    if isinstance(value, str):
        return scrub_text(value, extra_secrets)
    if isinstance(value, list):
        return [scrub_any(item, extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_any(item, extra_secrets) for item in value)
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            key_str = str(k).lower().strip()
            if key_str in {"authorization", "x-api-key", "api_key", "token", "secret", "password"}:
                cleaned[k] = MARKER
            else:
                cleaned[k] = scrub_any(v, extra_secrets)
        return cleaned
    return value
