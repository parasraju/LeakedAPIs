"""Offline unit tests for server-side dashboard report redaction helpers.

Uses synthetic fictional markers only — no real credentials, no network calls,
and no access to existing user databases.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from api.dashboard.redaction import (
    REDACTED_PLACEHOLDER,
    collect_secret_values,
    is_already_redacted,
    redact_report_data,
    redact_secret_value,
    redact_text,
)

MARKER_ALPHA = "DEMO_ONLY_ALPHA_MARKER_901"
MARKER_BETA = "SYNTH_FICTIONAL_BETA_802"
MARKER_GAMMA = "TEST_DUMMY_GAMMA_703"
MARKER_SHORT = "FAKE99"
MARKER_URL_TOK = "SYNTH_QUERY_MARKER_604"


@dataclass
class SyntheticRecord:
    id: int
    service: str
    key: str
    repo: str
    note: str
    metadata: dict


class PlainObjectRecord:
    def __init__(self, service: str, secret: str, owner: str) -> None:
        self.service = service
        self.secret = secret
        self.owner = owner


def test_is_already_redacted_placeholders():
    assert is_already_redacted(REDACTED_PLACEHOLDER)
    assert is_already_redacted("[redacted]")
    assert is_already_redacted("<REDACTED>")
    assert is_already_redacted("not configured")
    assert is_already_redacted("***")
    assert is_already_redacted("••••••")
    assert is_already_redacted("pre••••••••••••••••post")
    assert not is_already_redacted("")
    assert not is_already_redacted("   ")
    assert not is_already_redacted("DEMO_NOT_REDACTED_SECRET_1")
    assert not is_already_redacted(MARKER_ALPHA)


def test_redact_secret_value_handles_edge_cases():
    assert redact_secret_value(MARKER_ALPHA) == REDACTED_PLACEHOLDER
    assert redact_secret_value(MARKER_SHORT) == REDACTED_PLACEHOLDER
    assert redact_secret_value("") == ""
    assert redact_secret_value("   ") == "   "
    assert redact_secret_value(None) is None
    assert redact_secret_value(REDACTED_PLACEHOLDER) == REDACTED_PLACEHOLDER
    assert redact_secret_value("not configured") == "not configured"
    assert redact_secret_value("pre••••••••••••••••post") == "pre••••••••••••••••post"
    assert redact_secret_value(12345) == REDACTED_PLACEHOLDER


def test_redact_text_scrubs_known_secrets_previews_and_patterns():
    preview_full = f"{MARKER_ALPHA[:12]}...{MARKER_ALPHA[-6:]}"
    preview_head = f"{MARKER_BETA[:12]}..."

    samples = [
        (f"Found {MARKER_ALPHA} in acme/demo", "Found [REDACTED] in acme/demo"),
        (
            f"VALID ProviderOne key: {preview_full} in acme/demo",
            "VALID ProviderOne key: [REDACTED] in acme/demo",
        ),
        (
            f"ProviderTwo: Invalid (re-check) {preview_head}",
            "ProviderTwo: Invalid (re-check) [REDACTED]",
        ),
        (
            f"Authorization: Bearer {MARKER_GAMMA}",
            "Authorization: Bearer [REDACTED]",
        ),
        (
            f"token={MARKER_GAMMA} status=401",
            "token=[REDACTED] status=401",
        ),
        (
            f"Key (masked): `{MARKER_SHORT}`",
            "Key (masked): `[REDACTED]`",
        ),
        (
            f"https://github.com/acme/demo/blob/main/cfg.py?token={MARKER_URL_TOK}&ref=main",
            "https://github.com/acme/demo/blob/main/cfg.py?token=[REDACTED]&ref=main",
        ),
    ]
    known = (MARKER_ALPHA, MARKER_BETA)
    for raw, expected in samples:
        redacted = redact_text(raw, known_secrets=known)
        assert redacted == expected
        for marker in (MARKER_ALPHA, MARKER_BETA, MARKER_GAMMA, MARKER_SHORT, MARKER_URL_TOK):
            assert marker not in redacted
        assert preview_full not in redacted
        assert preview_head not in redacted
        # Idempotent on repeated calls.
        assert redact_text(redacted, known_secrets=known) == redacted


def test_redact_text_preserves_benign_metadata_and_prose():
    benign = [
        "Scan started",
        "Scan stopped by user",
        "Re-checked 5 keys",
        "Cleared 3 invalid keys",
        "Found ProviderOne key in acme/demo",
        "token remaining: 4999",
        "https://github.com/acme/demo/blob/main/src/app.py",
        "Reported ProviderOne key in acme/demo: https://github.com/acme/demo/issues/42",
        f"ProviderOne: Valid (re-check) {REDACTED_PLACEHOLDER}",
    ]
    for msg in benign:
        assert redact_text(msg, known_secrets=(MARKER_ALPHA,)) == msg


def test_redact_report_data_nested_structures_and_non_mutation():
    payload = {
        "total": 3,
        "valid": 2,
        "invalid": 1,
        "records": [
            {
                "id": 1,
                "service": "ServiceAlpha",
                "key": MARKER_ALPHA,
                "owner": "acme",
                "repo": "acme/demo-app",
                "path": "config/settings.py",
                "file_url": "https://github.com/acme/demo-app/blob/main/config/settings.py",
                "valid": 1,
                "last_seen": "2026-01-02T03:04:05+00:00",
                "nested": {
                    "api_key": MARKER_BETA,
                    "tokens": [MARKER_GAMMA, "", REDACTED_PLACEHOLDER],
                    "note": f"echoed {MARKER_ALPHA}",
                    "count": 4,
                },
            },
            SyntheticRecord(
                id=2,
                service="ServiceBeta",
                key=MARKER_SHORT,
                repo="acme/demo-lib",
                note=f"saw {MARKER_SHORT}",
                metadata={"status": "open", "tuple_tokens": (MARKER_GAMMA, "not configured")},
            ),
            PlainObjectRecord(service="ServiceGamma", secret=MARKER_GAMMA, owner="acme"),
        ],
        "empty_key_record": {"id": 3, "service": "ServiceDelta", "key": "", "repo": "acme/empty"},
    }
    snapshot = {
        "first_key": payload["records"][0]["key"],
        "nested_api_key": payload["records"][0]["nested"]["api_key"],
    }

    result = redact_report_data(payload)
    serialized = json.dumps(result)

    for marker in (MARKER_ALPHA, MARKER_BETA, MARKER_GAMMA, MARKER_SHORT):
        assert marker not in serialized
    assert MARKER_ALPHA[:12] not in serialized
    assert serialized.count(REDACTED_PLACEHOLDER) >= 6

    # Benign metadata preserved.
    assert result["total"] == 3
    assert result["valid"] == 2
    assert result["invalid"] == 1
    first = result["records"][0]
    assert first["service"] == "ServiceAlpha"
    assert first["owner"] == "acme"
    assert first["repo"] == "acme/demo-app"
    assert first["path"] == "config/settings.py"
    assert first["last_seen"] == "2026-01-02T03:04:05+00:00"
    assert first["key"] == REDACTED_PLACEHOLDER
    assert first["nested"]["api_key"] == REDACTED_PLACEHOLDER
    assert first["nested"]["tokens"] == [REDACTED_PLACEHOLDER, "", REDACTED_PLACEHOLDER]
    assert first["nested"]["note"] == f"echoed {REDACTED_PLACEHOLDER}"
    assert first["nested"]["count"] == 4
    assert result["records"][1]["service"] == "ServiceBeta"
    assert result["records"][1]["metadata"]["status"] == "open"
    assert result["records"][1]["metadata"]["tuple_tokens"] == (
        REDACTED_PLACEHOLDER,
        "not configured",
    )
    assert result["records"][2] == {
        "service": "ServiceGamma",
        "secret": REDACTED_PLACEHOLDER,
        "owner": "acme",
    }
    assert result["empty_key_record"]["key"] == ""

    # Original input structure was not mutated.
    assert payload["records"][0]["key"] == snapshot["first_key"]
    assert payload["records"][0]["nested"]["api_key"] == snapshot["nested_api_key"]


def test_legacy_fixture_redacted_without_modifying_file(tmp_path: Path):
    fixture = tmp_path / "found_keys.json"
    legacy_records = [
        {
            "key": MARKER_ALPHA,
            "type": "LegacyServiceA",
            "owner": "acme",
            "repo": "acme/legacy-one",
            "repo_url": "https://github.com/acme/legacy-one",
            "file_url": "https://github.com/acme/legacy-one/blob/main/.env",
            "path": ".env",
            "valid": True,
            "raw_context": {"token": MARKER_BETA, "summary": f"matched {MARKER_ALPHA}"},
        },
        {
            "key": REDACTED_PLACEHOLDER,
            "type": "LegacyServiceB",
            "owner": "acme",
            "repo": "acme/legacy-two",
            "path": "app.py",
            "valid": False,
        },
        {
            "key": "",
            "type": "LegacyServiceC",
            "owner": "acme",
            "repo": "acme/legacy-three",
            "path": "empty.py",
            "valid": False,
        },
    ]
    raw_text = json.dumps(legacy_records, indent=2)
    fixture.write_text(raw_text, encoding="utf-8")
    before_bytes = fixture.read_bytes()
    before_hash = hashlib.sha256(before_bytes).hexdigest()

    loaded = json.loads(fixture.read_text(encoding="utf-8"))
    report = redact_report_data(loaded)
    report_json = json.dumps(report)

    assert MARKER_ALPHA not in report_json
    assert MARKER_BETA not in report_json
    assert report[0]["key"] == REDACTED_PLACEHOLDER
    assert report[0]["type"] == "LegacyServiceA"
    assert report[0]["repo"] == "acme/legacy-one"
    assert report[0]["path"] == ".env"
    assert report[0]["valid"] is True
    assert report[0]["raw_context"]["token"] == REDACTED_PLACEHOLDER
    assert report[0]["raw_context"]["summary"] == f"matched {REDACTED_PLACEHOLDER}"
    assert report[1]["key"] == REDACTED_PLACEHOLDER
    assert report[2]["key"] == ""

    after_bytes = fixture.read_bytes()
    after_hash = hashlib.sha256(after_bytes).hexdigest()
    assert after_bytes == before_bytes
    assert after_hash == before_hash


def test_collect_secret_values_ignores_empty_and_already_redacted():
    records = [
        {"key": MARKER_ALPHA, "service": "A"},
        {"key": "", "service": "B"},
        {"key": None, "service": "C"},
        {"key": REDACTED_PLACEHOLDER, "service": "D"},
        {"key": "not configured", "service": "E"},
        {"nested": {"token": MARKER_BETA}},
    ]
    assert collect_secret_values(records) == (MARKER_ALPHA, MARKER_BETA)


def test_dashboard_template_does_not_slice_server_redacted_keys():
    template_path = Path("api/dashboard/templates/dashboard.html")
    content = template_path.read_text(encoding="utf-8")
    assert "k.key.slice(" not in content

