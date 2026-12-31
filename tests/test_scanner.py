import time

import pytest
import requests

from ApiInstructor import Scanner, TokenConfig
from api.db import Database


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data if json_data is not None else {}
        self.text = text
        self.headers = headers or {}

    def json(self):
        return self._json


@pytest.fixture
def no_network_validators(monkeypatch):
    monkeypatch.setattr("ApiInstructor.VALIDATORS", {})


def two_token_config():
    return TokenConfig(tokens=["token-a", "token-b"])


def test_search_returns_json_on_success(monkeypatch):
    scanner = Scanner(two_token_config())

    def fake_get(url, headers, params, timeout):
        assert headers["Authorization"] == "token token-a"
        return FakeResponse(status_code=200, json_data={"items": []})

    monkeypatch.setattr(scanner._session, "get", fake_get)
    assert scanner.search_github("query") == {"items": []}


def test_search_rotates_token_on_rate_limit(monkeypatch):
    config = two_token_config()
    scanner = Scanner(config)
    calls = []

    def fake_get(url, headers, params, timeout):
        calls.append(headers)
        if len(calls) == 1:
            return FakeResponse(status_code=403)
        return FakeResponse(status_code=200, json_data={"items": []})

    monkeypatch.setattr(scanner._session, "get", fake_get)
    assert scanner.search_github("query") == {"items": []}
    assert config.current_idx == 1
    assert calls[1]["Authorization"] == "token token-b"


def test_search_backs_off_when_all_tokens_exhausted(monkeypatch):
    import threading

    stop_event = threading.Event()
    scanner = Scanner(TokenConfig(tokens=["token-a"]), stop_event=stop_event)
    sleeps = []

    def fake_get(url, headers, params, timeout):
        return FakeResponse(status_code=403)

    def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 5:
            stop_event.set()

    monkeypatch.setattr(scanner._session, "get", fake_get)
    monkeypatch.setattr(time, "sleep", fake_sleep)

    assert scanner.search_github("query") is None
    assert len(sleeps) == 5


def test_search_returns_none_on_network_error(monkeypatch):
    scanner = Scanner(two_token_config())

    def fake_get(url, headers, params, timeout):
        raise requests.Timeout("boom")

    monkeypatch.setattr(scanner._session, "get", fake_get)
    assert scanner.search_github("query") is None


def test_search_stops_when_stop_event_set(monkeypatch):
    import threading

    scanner = Scanner(two_token_config(), stop_event=threading.Event())
    scanner.stop_event.set()

    def fake_get(url, headers, params, timeout):
        raise AssertionError("should not be called")

    monkeypatch.setattr(scanner._session, "get", fake_get)
    assert scanner.search_github("query") is None


def test_get_file_content_falls_back_to_default_branch(monkeypatch):
    scanner = Scanner(two_token_config())
    item = {
        "repository": {"full_name": "owner/repo", "default_branch": "main"},
        "html_url": "https://github.com/owner/repo/blob/abc123/file.env",
        "path": "file.env",
    }
    responses = iter([FakeResponse(status_code=404), FakeResponse(status_code=200, text="SECRET")])

    def fake_get(url, timeout):
        return next(responses)

    monkeypatch.setattr(scanner._session, "get", fake_get)
    assert scanner.get_file_content(item) == "SECRET"


def test_scan_results_stores_found_keys(tmp_path, monkeypatch, no_network_validators):
    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    scanner = Scanner(config, db=db, result_file=str(tmp_path / "out.json"))
    item = {
        "html_url": "https://github.com/owner/repo/blob/main/.env",
        "repository": {
            "full_name": "owner/repo",
            "owner": {"login": "owner"},
            "html_url": "https://github.com/owner/repo",
            "default_branch": "main",
        },
        "path": ".env",
    }
    scanner.get_file_content = lambda item: "export const KEY='sk-12345678901234567890abcdefABCD';"
    results = {"items": [item]}

    found = scanner.scan_results(results)

    assert len(found) == 1
    assert found[0]["type"] == "OpenAI"
    assert db.key_exists(found[0]["key"])


def test_scan_results_skips_example_files(tmp_path):
    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    scanner = Scanner(config, db=db, result_file=str(tmp_path / "out.json"))
    scanner.get_file_content = lambda item: "sk-12345678901234567890abcdefABCD"
    results = {
        "items": [
            {
                "html_url": "https://github.com/o/r/blob/main/.env.example",
                "repository": {
                    "full_name": "o/r",
                    "owner": {"login": "o"},
                    "html_url": "https://github.com/o/r",
                },
                "path": ".env.example",
            }
        ]
    }

    assert scanner.scan_results(results) == []


def test_scan_text_results_finds_issue_keys(tmp_path, no_network_validators):
    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    scanner = Scanner(config, db=db, result_file=str(tmp_path / "out.json"))
    results = {
        "items": [
            {
                "title": "Found a key",
                "body": "The token is ghp_1234567890abcdef1234567890abcdef1234567890",
                "repository_url": "https://api.github.com/repos/owner/repo",
                "html_url": "https://github.com/owner/repo/issues/1",
            }
        ]
    }

    found = scanner.scan_text_results(results, "issue")

    assert len(found) == 1
    assert found[0]["repo"] == "owner/repo"
    assert db.key_exists(found[0]["key"])


def test_save_results_writes_json_and_db(tmp_path):
    import json
    import re

    from api.db import ALLOWED_JSON_RECORD_FIELDS, REDACTED_VALUE

    rec_id_re = re.compile(r"^rec_[0-9a-f]{32}$")
    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    out = tmp_path / "out.json"
    scanner = Scanner(config, db=db, result_file=str(out))
    marker_a = "DEMO_SAVE_MARKER_ALPHA_11"
    marker_b = "SYNTH_SAVE_MARKER_BETA_22"
    imported_id = "FAKE_IMPORTED_ID_MARKER_123"
    extra_marker = "DEMO_ARBITRARY_EXTRA_99"
    records = [
        {
            "record_id": imported_id,
            "key": marker_a,
            "type": "OpenAI",
            "valid": True,
            "repo": f"acme/{marker_a}",
            "owner": "acme",
            "path": f"cfg/{marker_a}.env",
            "file_url": f"https://github.com/acme/demo/blob/main/{marker_a}/a.py?token={marker_a}",
            "repo_url": f"https://github.com/acme/{marker_a}",
            "raw_secret": extra_marker,
            "snippet": f"secret={extra_marker}",
            "authorization": f"Bearer {extra_marker}",
            "extra_debug_note": extra_marker,
        },
        {
            "record_id": imported_id,
            "key": marker_b,
            "type": "OpenAI",
            "valid": False,
            "repo": {"nested": extra_marker},
            "path": [extra_marker],
            "raw_secret": extra_marker,
        },
    ]

    scanner.save_results(records)

    assert out.exists()
    raw_json = out.read_text(encoding="utf-8")
    for marker in (marker_a, marker_b, imported_id, extra_marker):
        assert marker not in raw_json
    saved = json.loads(raw_json)
    assert len(saved) == 2
    assert {r["key"] for r in saved} == {REDACTED_VALUE}
    assert len({r["record_id"] for r in saved}) == 2
    allowed_keys = set(ALLOWED_JSON_RECORD_FIELDS) | {"record_id", "key"}
    for entry in saved:
        assert rec_id_re.match(entry["record_id"])
        assert set(entry.keys()) <= allowed_keys
    assert "repo" not in saved[1]
    assert "path" not in saved[1]
    assert (
        saved[0]["file_url"]
        == f"https://github.com/acme/demo/blob/main/{REDACTED_VALUE}/a.py?token={REDACTED_VALUE}"
    )
    assert saved[0]["repo_url"] == f"https://github.com/acme/{REDACTED_VALUE}"
    assert saved[0]["repo"] == f"acme/{REDACTED_VALUE}"
    assert saved[0]["path"] == f"cfg/{REDACTED_VALUE}.env"
    assert saved[0]["owner"] == "acme"
    # Caller's in-memory records were not mutated.
    assert records[0]["key"] == marker_a
    assert records[0]["record_id"] == imported_id
    assert records[0]["raw_secret"] == extra_marker

    # Same Scanner instance may update its own newly created minimized output file.
    scanner.save_results(records)
    assert len(json.loads(out.read_text(encoding="utf-8"))) == 2

    assert db.key_exists(marker_a)
    assert db.key_exists(marker_b)
    db._conn.execute("PRAGMA wal_checkpoint(FULL)")
    db.close()
    for path in tmp_path.iterdir():
        if path.is_file() and path.name.startswith("scan.db"):
            raw = path.read_bytes()
            for marker in (marker_a, marker_b, imported_id, extra_marker):
                assert marker.encode() not in raw


def test_save_results_scrubs_previous_record_secrets_from_json_and_sqlite(tmp_path):
    import json

    from api.db import REDACTED_VALUE

    m1 = "DEMO_CROSS_BATCH_ONE_701"
    m2 = "SYNTH_CROSS_BATCH_TWO_802"
    m3 = "TEST_CROSS_DB_THREE_903"
    m1_preview = f"{m1[:12]}...{m1[-6:]}"

    config = two_token_config()
    db = Database(str(tmp_path / "cross.db"))
    db.initialize()
    # Cross-path: M3 is already known via db.add_key() before Scanner.save_results().
    db.add_key(m3, "PreexistingSvc", True, repo="acme/pre", owner="acme", path="pre.env")

    out = tmp_path / "cross.json"
    scanner = Scanner(config, db=db, result_file=str(out))

    rec1 = {
        "key": m1,
        "type": f"Svc-{m2}",
        "valid": True,
        "repo": "acme/one",
        "owner": "acme",
        "path": f"one/{m2}.env",
        "file_url": f"https://github.com/acme/one/blob/main/{m2}.env?ref=main",
        "repo_url": "https://github.com/acme/one",
    }
    rec2 = {
        "key": m2,
        "type": "SvcTwo",
        "valid": False,
        "repo": f"acme/{m1}",
        "owner": f"owner-{m1_preview}",
        "path": f"two/{m1}.env",
        "file_url": f"https://github.com/acme/two/blob/main/{m1}.env?note={m1_preview}",
        "repo_url": f"https://github.com/acme/{m1}",
    }
    # 1. Single-batch bidirectional cross-record scrubbing.
    scanner.save_results([rec1, rec2])

    # 2. Multi-call cross-batch leak + 3. Cross-path leak from db.known_secrets.
    rec3 = {
        "key": "DEMO_CROSS_LATER_FOUR_904",
        "type": f"Svc-{m3}",
        "valid": True,
        "repo": f"acme/{m1}",
        "owner": "acme",
        "path": f"three/{m3}.env",
        "file_url": f"https://github.com/acme/three/{m1}/{m3}.env?ref=main",
        "repo_url": f"https://github.com/acme/{m3}",
    }
    scanner.save_results([rec1, rec2, rec3])

    raw_json = out.read_text(encoding="utf-8")
    all_markers = (m1, m2, m3, m1_preview, "DEMO_CROSS_LATER_FOUR_904")
    for marker in all_markers:
        assert marker not in raw_json

    saved = json.loads(raw_json)
    assert len(saved) == 3
    assert {r["key"] for r in saved} == {REDACTED_VALUE}
    assert saved[0]["type"] == f"Svc-{REDACTED_VALUE}"
    assert saved[0]["owner"] == "acme"
    assert saved[1]["repo"] == f"acme/{REDACTED_VALUE}"
    assert saved[1]["owner"] == f"owner-{REDACTED_VALUE}"
    assert saved[2]["type"] == f"Svc-{REDACTED_VALUE}"
    assert saved[2]["repo"] == f"acme/{REDACTED_VALUE}"
    assert saved[2]["path"] == f"three/{REDACTED_VALUE}.env"
    assert saved[2]["file_url"] == (
        f"https://github.com/acme/three/{REDACTED_VALUE}/{REDACTED_VALUE}.env?ref=main"
    )

    # Caller dicts were not mutated.
    assert rec1["key"] == m1
    assert rec1["type"] == f"Svc-{m2}"
    assert rec2["repo"] == f"acme/{m1}"
    assert rec3["path"] == f"three/{m3}.env"

    rows = db.get_keys()
    assert len(rows) == 4
    for row in rows:
        assert row["key"] == REDACTED_VALUE
        for value in row.values():
            if isinstance(value, str):
                for marker in all_markers:
                    assert marker not in value

    db._conn.execute("PRAGMA wal_checkpoint(FULL)")
    db.close()
    for path in tmp_path.iterdir():
        if path.is_file() and path.name.startswith("cross."):
            raw = path.read_bytes()
            for marker in all_markers:
                assert marker.encode() not in raw


def test_save_results_swallows_serialization_error(tmp_path, monkeypatch):
    import ApiInstructor

    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    out = tmp_path / "out.json"
    scanner = Scanner(config, db=db, result_file=str(out))

    def boom(*args, **kwargs):
        raise TypeError("not serializable")

    monkeypatch.setattr(ApiInstructor.json, "dumps", boom)

    scanner.save_results(
        [{"key": "DEMO_SERIALIZE_MARKER_1", "type": "OpenAI", "valid": True, "extra": object()}]
    )
    assert db.key_exists("DEMO_SERIALIZE_MARKER_1")
    assert not out.exists()
    db.close()


def test_legacy_json_is_not_auto_loaded_or_overwritten(tmp_path):
    import hashlib
    import json

    config = two_token_config()
    db = Database(str(tmp_path / "scan.db"))
    db.initialize()
    legacy_marker = "DEMO_LEGACY_JSON_MARKER_777"
    legacy_id = "LEGACY_IMPORTED_ID_888"
    legacy_file = tmp_path / "found_keys.json"
    legacy_file.write_text(
        json.dumps(
            [
                {
                    "record_id": legacy_id,
                    "key": legacy_marker,
                    "type": "OpenAI",
                    "valid": True,
                    "raw_secret": legacy_marker,
                }
            ]
        ),
        encoding="utf-8",
    )
    before_hash = hashlib.sha256(legacy_file.read_bytes()).hexdigest()
    before_files = sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("found_keys"))

    scanner = Scanner(config, db=db, result_file=str(legacy_file))
    assert scanner.existing_keys == set()
    assert scanner._load_previous_results() == []
    assert scanner.existing_keys == set()
    assert legacy_marker not in scanner.existing_keys

    with pytest.raises(RuntimeError, match="pre-existing output file"):
        scanner.save_results([{"key": "DEMO_NEW_MARKER_1", "type": "OpenAI", "valid": False}])

    assert hashlib.sha256(legacy_file.read_bytes()).hexdigest() == before_hash
    after_files = sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("found_keys"))
    assert after_files == before_files

    # Writing to a fresh output path succeeds without touching the legacy file.
    fresh_file = tmp_path / "fresh_output.json"
    fresh_scanner = Scanner(config, db=db, result_file=str(fresh_file))
    fresh_scanner.save_results([{"key": "DEMO_NEW_MARKER_2", "type": "OpenAI", "valid": False}])
    assert fresh_file.exists()
    assert hashlib.sha256(legacy_file.read_bytes()).hexdigest() == before_hash
    db.close()


def test_first_save_preserves_output_created_by_another_writer(tmp_path, monkeypatch):
    out = tmp_path / "shared.json"
    scanner = Scanner(two_token_config(), result_file=str(out))

    def open_after_other_writer(path, mode, *, encoding):
        out.write_text("other writer's results", encoding="utf-8")
        return open(path, mode, encoding=encoding)

    monkeypatch.setattr("ApiInstructor.open", open_after_other_writer, raising=False)

    with pytest.raises(RuntimeError, match="pre-existing output file"):
        scanner.save_results([])

    assert out.read_text(encoding="utf-8") == "other writer's results"


def test_run_tolerates_corrupt_progress_file(tmp_path):
    config = two_token_config()
    out = tmp_path / "out.json"
    out.write_text("{not valid json", encoding="utf-8")

    scanner = Scanner(config, result_file=str(out))

    assert scanner._load_previous_results() == []
    assert out.read_text(encoding="utf-8") == "{not valid json"
