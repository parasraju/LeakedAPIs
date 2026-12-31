"""Server-side redaction helpers for dashboard report outputs.

Redacts raw credential values before report payloads, activity messages,
Markdown issue bodies, or error responses leave the backend while keeping
non-sensitive metadata intact for the owner.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterable
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "key",
        "raw_key",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "secret",
        "token",
        "tokens",
        "access_token",
        "refresh_token",
        "auth_token",
        "bearer",
        "authorization",
        "password",
        "passwd",
        "credential",
        "credentials",
        "key_preview",
    }
)

_ALREADY_REDACTED_LITERALS = frozenset(
    {
        "[redacted]",
        "<redacted>",
        "redacted",
        "not configured",
    }
)

_MASK_ONLY_RE = re.compile(r"(?:\*{3,}|•+)")

_VALUE_TOKEN = r"(?:\[REDACTED\]|<REDACTED>|[^\s\"'`,;}\]]+)"

# Matches key/token assignments in log lines and error messages without touching
# benign prose such as "Found OpenAI key in org/repo" or "Re-checked 5 keys".
_ASSIGNMENT_RE = re.compile(
    r"(?i)"
    r"(\b(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"password|passwd|secret|token|key)(?:\s*\(masked\))?\s*[:=]\s*)"
    rf"([\"'`]?)({_VALUE_TOKEN})(\2)"
)

_AUTH_SCHEME_RE = re.compile(
    rf"(?i)(\b(?:authorization\s*:\s*(?:bearer|token)|bearer)\s+)({_VALUE_TOKEN})"
)

_RECHECK_PREVIEW_RE = re.compile(rf"(?i)(\(re-check\)\s+)({_VALUE_TOKEN})")

_URL_SECRET_PARAM_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"token|key|secret|password|sig|signature)=)(\[REDACTED\]|<REDACTED>|[^&#\s]+)"
)


def is_already_redacted(value: str) -> bool:
    """Return True when ``value`` is already a recognized redaction placeholder."""
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.lower() in _ALREADY_REDACTED_LITERALS:
        return True
    if _MASK_ONLY_RE.fullmatch(stripped):
        return True
    return "••••" in stripped


def redact_secret_value(value: Any) -> Any:
    """Redact a single sensitive field value while keeping empty/redacted values intact."""
    if value is None:
        return None
    if isinstance(value, str):
        if not value.strip() or is_already_redacted(value):
            return value
        return REDACTED_PLACEHOLDER
    return REDACTED_PLACEHOLDER


def _is_sensitive_field(name: Any) -> bool:
    return isinstance(name, str) and name.strip().lower() in _SENSITIVE_FIELD_NAMES


def _replace_if_not_redacted(prefix: str, secret: str, suffix: str = "") -> str:
    if not secret or is_already_redacted(secret):
        return f"{prefix}{secret}{suffix}"
    return f"{prefix}{REDACTED_PLACEHOLDER}{suffix}"


def _prepare_known_secrets(known_secrets: Iterable[str]) -> tuple[str, ...]:
    unique = {
        s
        for s in known_secrets
        if isinstance(s, str) and s.strip() and not is_already_redacted(s)
    }
    return tuple(sorted(unique, key=len, reverse=True))


def collect_secret_values(data: Any) -> tuple[str, ...]:
    """Collect raw non-empty string values stored under sensitive fields."""
    found: set[str] = set()

    def _walk(node: Any, in_sensitive_seq: bool) -> None:
        if node is None:
            return
        if isinstance(node, str):
            if in_sensitive_seq and node.strip() and not is_already_redacted(node):
                found.add(node)
            return
        if isinstance(node, dict):
            for k, v in node.items():
                if _is_sensitive_field(k):
                    if isinstance(v, str):
                        if v.strip() and not is_already_redacted(v):
                            found.add(v)
                    else:
                        _walk(v, in_sensitive_seq=True)
                else:
                    _walk(v, in_sensitive_seq=False)
            return
        if isinstance(node, (list, tuple, set)):
            for item in node:
                _walk(item, in_sensitive_seq=in_sensitive_seq)
            return
        if dataclasses.is_dataclass(node) and not isinstance(node, type):
            for f in dataclasses.fields(node):
                val = getattr(node, f.name)
                if _is_sensitive_field(f.name):
                    if isinstance(val, str):
                        if val.strip() and not is_already_redacted(val):
                            found.add(val)
                    else:
                        _walk(val, in_sensitive_seq=True)
                else:
                    _walk(val, in_sensitive_seq=False)
            return
        if hasattr(node, "__dict__"):
            _walk(vars(node), in_sensitive_seq=in_sensitive_seq)

    _walk(data, in_sensitive_seq=False)
    return tuple(sorted(found, key=len, reverse=True))


def redact_text(text: str, known_secrets: Iterable[str] = ()) -> str:
    """Scrub known secret values, scanner previews, and credential patterns from text."""
    if not text or not isinstance(text, str):
        return text

    result = text
    for secret in _prepare_known_secrets(known_secrets):
        if secret in result:
            result = result.replace(secret, REDACTED_PLACEHOLDER)
        if len(secret) > 12:
            preview_full = f"{secret[:12]}...{secret[-6:]}"
            if preview_full in result:
                result = result.replace(preview_full, REDACTED_PLACEHOLDER)
            preview_head = f"{secret[:12]}..."
            if preview_head in result:
                result = result.replace(preview_head, REDACTED_PLACEHOLDER)

    result = _URL_SECRET_PARAM_RE.sub(
        lambda m: _replace_if_not_redacted(m.group(1), m.group(2)),
        result,
    )
    result = _RECHECK_PREVIEW_RE.sub(
        lambda m: _replace_if_not_redacted(m.group(1), m.group(2)),
        result,
    )
    result = _ASSIGNMENT_RE.sub(
        lambda m: _replace_if_not_redacted(
            f"{m.group(1)}{m.group(2)}", m.group(3), m.group(4)
        ),
        result,
    )
    result = _AUTH_SCHEME_RE.sub(
        lambda m: _replace_if_not_redacted(m.group(1), m.group(2)),
        result,
    )
    return result


def redact_report_data(data: Any, known_secrets: Iterable[str] | None = None) -> Any:
    """Return a redacted copy of report data without mutating the input.

    Handles dicts, lists, tuples, sets, dataclasses, and plain objects.
    When ``known_secrets`` is omitted, sensitive field values are collected
    from ``data`` itself so embedded copies inside sibling text fields are
    also scrubbed.
    """
    secrets = (
        collect_secret_values(data)
        if known_secrets is None
        else _prepare_known_secrets(known_secrets)
    )

    def _redact_node(node: Any, in_sensitive_seq: bool) -> Any:
        if node is None or isinstance(node, (bool, int, float)):
            return node
        if isinstance(node, str):
            if in_sensitive_seq:
                return redact_secret_value(node)
            return redact_text(node, known_secrets=secrets)
        if isinstance(node, dict):
            out: dict[Any, Any] = {}
            for k, v in node.items():
                if _is_sensitive_field(k):
                    if isinstance(v, (dict, list, tuple, set)) or (
                        dataclasses.is_dataclass(v) and not isinstance(v, type)
                    ) or hasattr(v, "__dict__"):
                        out[k] = _redact_node(v, in_sensitive_seq=True)
                    else:
                        out[k] = redact_secret_value(v)
                else:
                    out[k] = _redact_node(v, in_sensitive_seq=False)
            return out
        if isinstance(node, list):
            return [_redact_node(item, in_sensitive_seq=in_sensitive_seq) for item in node]
        if isinstance(node, tuple):
            return tuple(_redact_node(item, in_sensitive_seq=in_sensitive_seq) for item in node)
        if isinstance(node, set):
            return {_redact_node(item, in_sensitive_seq=in_sensitive_seq) for item in node}
        if dataclasses.is_dataclass(node) and not isinstance(node, type):
            return _redact_node(
                {f.name: getattr(node, f.name) for f in dataclasses.fields(node)},
                in_sensitive_seq=in_sensitive_seq,
            )
        if hasattr(node, "__dict__"):
            return _redact_node(vars(node), in_sensitive_seq=in_sensitive_seq)
        return node

    return _redact_node(data, in_sensitive_seq=False)
