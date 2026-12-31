import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from api.db import REDACTED_VALUE, Database

MARKER_ALPHA = "DEMO_ONLY_ALPHA_MARKER_101"
MARKER_BETA = "SYNTH_FICTIONAL_BETA_202"
MARKER_GAMMA = "TEST_DUMMY_GAMMA_303"
MARKER_URL_TOK = "SYNTH_URL_SECRET_404"


def make_db(tmp_path, name="test.db"):
    db = Database(str(tmp_path / name))
    db.initialize()
    return db


def _collect_disk_bytes(directory: Path, prefix: str | None = None) -> dict[str, bytes]:
    found = {}
    for path in directory.iterdir():
        if not path.is_file():
            continue
        if prefix and not path.name.startswith(prefix):
            continue
        found[path.name] = path.read_bytes()
    return found


def _assert_markers_absent(blobs: dict[str, bytes], markers: tuple[str, ...]) -> None:
    for filename, data in blobs.items():
        for marker in markers:
            assert marker.encode() not in data, f"Raw marker leaked in {filename}"
            if len(marker) > 12:
                assert marker[:12].encode() not in data, f"Marker prefix leaked in {filename}"


def test_add_and_retrieve_keys_stores_redacted_placeholder(tmp_path):
    db = make_db(tmp_path)
    db.add_key(MARKER_ALPHA, "OpenAI", True, repo="owner/repo", path=".env")
    db.add_key(MARKER_BETA, "OpenAI", False, repo="owner/repo", path="app.py")

    keys = db.get_keys()
    assert len(keys) == 2
    assert {k["key"] for k in keys} == {REDACTED_VALUE}
    assert len({k["record_id"] for k in keys}) == 2
    for row in keys:
        assert row["record_id"].startswith("rec_")
        assert MARKER_ALPHA not in row["record_id"]
        assert MARKER_BETA not in row["record_id"]

    valid = db.get_keys(valid_only=True)
    assert len(valid) == 1
    assert valid[0]["key"] == REDACTED_VALUE
    assert valid[0]["path"] == ".env"
    assert valid[0]["severity"] == "critical"

    filtered = db.get_keys(service="OpenAI")
    assert len(filtered) == 2
    db.close()


def test_multiple_distinct_records_with_overlapping_metadata_do_not_collide(tmp_path):
    db = make_db(tmp_path)
    shared = dict(
        service="ServiceAlpha",
        valid=True,
        file_url=f"https://github.com/acme/shared/blob/main/.env?token={MARKER_URL_TOK}&ref=main",
        repo="acme/shared",
        owner="acme",
        repo_url="https://github.com/acme/shared",
        path=".env",
    )
    assert db.add_key(MARKER_ALPHA, **shared) is True
    assert db.add_key(MARKER_BETA, **shared) is True
    assert db.add_key(MARKER_GAMMA, **shared) is True

    rows = db.get_keys(service="ServiceAlpha")
    assert len(rows) == 3
    record_ids = {r["record_id"] for r in rows}
    assert len(record_ids) == 3
    assert {r["key"] for r in rows} == {REDACTED_VALUE}
    assert {r["repo"] for r in rows} == {"acme/shared"}
    assert {r["owner"] for r in rows} == {"acme"}
    assert {r["path"] for r in rows} == {".env"}
    assert {r["valid"] for r in rows} == {1}
    assert {r["file_url"] for r in rows} == {
        f"https://github.com/acme/shared/blob/main/.env?token={REDACTED_VALUE}&ref=main"
    }
    # cluster_id is non-sensitive and derived strictly from metadata, not the raw key.
    assert len({r["cluster_id"] for r in rows}) == 1
    assert all(r["cluster_id"] for r in rows)
    db.close()


def test_add_key_is_idempotent_in_memory_within_session(tmp_path):
    db = make_db(tmp_path)
    db.add_key(MARKER_ALPHA, "OpenAI", True)
    db.add_key(MARKER_ALPHA, "OpenAI", False)

    rows = db.get_keys(service="OpenAI")
    assert len(rows) == 1
    assert rows[0]["valid"] == 0
    assert rows[0]["key"] == REDACTED_VALUE
    db.close()


def test_key_exists_and_clear_invalid_keep_raw_keys_in_memory_only(tmp_path):
    db = make_db(tmp_path)
    assert not db.key_exists(MARKER_ALPHA)
    db.add_key(MARKER_ALPHA, "GitHub", False, repo="acme/demo")
    db.add_key(MARKER_BETA, "GitHub", True, repo="acme/demo")

    assert db.key_exists(MARKER_ALPHA)
    assert db.key_exists(MARKER_BETA)

    cleared = db.clear_invalid_keys()
    assert cleared == 1
    assert db.is_blocked(MARKER_ALPHA)
    assert not db.is_blocked(MARKER_BETA)
    assert not db.add_key(MARKER_ALPHA, "GitHub", True, repo="acme/demo")

    blocked_rows = db._conn.execute("SELECT record_id FROM blocked_keys").fetchall()
    assert len(blocked_rows) == 1
    assert MARKER_ALPHA not in blocked_rows[0]["record_id"]
    assert blocked_rows[0]["record_id"].startswith("rec_")

    remaining = db.get_keys()
    assert len(remaining) == 1
    assert remaining[0]["valid"] == 1
    db.close()


def test_new_db_and_sidecars_contain_no_fictional_markers(tmp_path):
    db_path = tmp_path / "minimized.db"
    db = Database(str(db_path))
    db.initialize()

    db.add_key(
        MARKER_ALPHA,
        "ServiceOne",
        True,
        file_url=f"https://github.com/acme/one/blob/main/a.py?token={MARKER_URL_TOK}",
        repo="acme/one",
        owner="acme",
        path="a.py",
    )
    db.add_key(MARKER_BETA, "ServiceOne", False, repo="acme/one", path="a.py")
    db.add_activity(
        f"VALID ServiceOne key: {MARKER_ALPHA[:12]}...{MARKER_ALPHA[-6:]} in acme/one",
        "success",
    )
    db.add_activity(f"Re-check raw {MARKER_BETA} and token={MARKER_GAMMA}", "warning")
    db.add_activity("Scan started", "info")
    db.log_scan(f"token={MARKER_GAMMA} org:acme", 1, 5, 1)
    db.save_progress(0, 2, f"Authorization: Bearer {MARKER_GAMMA}")
    db.clear_invalid_keys()

    # Check active database file AND any WAL/SHM/journal sidecars BEFORE close.
    markers = (MARKER_ALPHA, MARKER_BETA, MARKER_GAMMA, MARKER_URL_TOK)
    active_blobs = _collect_disk_bytes(tmp_path, prefix="minimized.db")
    assert "minimized.db" in active_blobs
    _assert_markers_absent(active_blobs, markers)

    # Verify benign activity text is preserved.
    messages = [r["message"] for r in db.get_activity()]
    assert "Scan started" in messages
    assert any("acme/one" in m and REDACTED_VALUE in m for m in messages)

    # Checkpoint WAL and close, then re-verify all files on disk.
    db._conn.execute("PRAGMA wal_checkpoint(FULL)")
    db.close()
    closed_blobs = _collect_disk_bytes(tmp_path, prefix="minimized.db")
    _assert_markers_absent(closed_blobs, markers)


def test_whitespace_key_and_url_path_secret_are_handled_safely(tmp_path):
    db_path = tmp_path / "hardened.db"
    db = Database(str(db_path))
    db.initialize()

    assert db.add_key("   ", "ServiceSpace", False, repo="acme/ws", path="a.py") is True
    assert db.add_key("   ", "ServiceSpace", True, repo="acme/ws", path="a.py") is True
    assert not db.key_exists("   ")
    assert "   " not in db._known_secrets

    assert db.add_key(
        MARKER_ALPHA,
        "ServicePath",
        True,
        file_url=f"https://github.com/acme/demo/blob/main/{MARKER_ALPHA}/cfg.py",
        repo=f"acme/{MARKER_ALPHA}",
        owner=f"owner-{MARKER_ALPHA}",
        repo_url=f"https://github.com/acme/{MARKER_ALPHA}",
        path=f"secrets/{MARKER_ALPHA}.env",
    ) is True

    rows = db.get_keys(service="ServicePath")
    assert len(rows) == 1
    assert rows[0]["key"] == REDACTED_VALUE
    assert rows[0]["file_url"] == f"https://github.com/acme/demo/blob/main/{REDACTED_VALUE}/cfg.py"
    assert rows[0]["repo_url"] == f"https://github.com/acme/{REDACTED_VALUE}"
    assert rows[0]["repo"] == f"acme/{REDACTED_VALUE}"
    assert rows[0]["owner"] == f"owner-{REDACTED_VALUE}"
    assert rows[0]["path"] == f"secrets/{REDACTED_VALUE}.env"

    ws_rows = db.get_keys(service="ServiceSpace")
    assert len(ws_rows) == 2
    assert len({r["record_id"] for r in ws_rows}) == 2

    db._conn.execute("PRAGMA wal_checkpoint(FULL)")
    db.close()
    _assert_markers_absent(_collect_disk_bytes(tmp_path, prefix="hardened.db"), (MARKER_ALPHA,))


def test_initialize_refuses_legacy_db_without_modifying_or_creating_sidecars(tmp_path):
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        )"""
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", (MARKER_ALPHA, "LegacySvc"))
    conn.commit()
    conn.close()

    before_hash = hashlib.sha256(legacy_db.read_bytes()).hexdigest()

    db = Database(str(legacy_db))
    try:
        with pytest.raises(RuntimeError, match="record_id"):
            db.initialize()
    finally:
        db.close()

    assert hashlib.sha256(legacy_db.read_bytes()).hexdigest() == before_hash
    assert not (tmp_path / "legacy.db-wal").exists()
    assert not (tmp_path / "legacy.db-shm").exists()


def test_previous_record_secret_is_scrubbed_from_later_record_metadata(tmp_path):
    db_path = tmp_path / "cross_record.db"
    db = Database(str(db_path))
    db.initialize()

    marker_one = "DEMO_CROSS_FIRST_MARKER_501"
    marker_two = "SYNTH_CROSS_SECOND_MARKER_602"
    marker_one_preview = f"{marker_one[:12]}...{marker_one[-6:]}"

    assert db.add_key(
        marker_one,
        "ServiceFirst",
        True,
        repo="acme/first",
        owner="acme",
        path="first.env",
    )
    assert db.add_key(
        marker_two,
        f"Service-{marker_one}",
        False,
        file_url=f"https://github.com/acme/second/{marker_one}/cfg.py?token={marker_one_preview}",
        repo=f"acme/{marker_one}",
        owner=f"owner-{marker_one_preview}",
        repo_url=f"https://github.com/acme/{marker_one}",
        path=f"paths/{marker_one}.env",
    )

    assert set(db.known_secrets) == {marker_one, marker_two}
    rows = db.get_keys()
    assert len(rows) == 2
    for row in rows:
        assert row["key"] == REDACTED_VALUE
        for value in row.values():
            if isinstance(value, str):
                assert marker_one not in value
                assert marker_two not in value
                assert marker_one_preview not in value

    second = next(r for r in rows if r["service"].startswith("Service-"))
    assert second["service"] == f"Service-{REDACTED_VALUE}"
    assert second["repo"] == f"acme/{REDACTED_VALUE}"
    assert second["owner"] == f"owner-{REDACTED_VALUE}"
    assert second["path"] == f"paths/{REDACTED_VALUE}.env"
    assert second["file_url"] == (
        f"https://github.com/acme/second/{REDACTED_VALUE}/cfg.py?token={REDACTED_VALUE}"
    )
    assert second["repo_url"] == f"https://github.com/acme/{REDACTED_VALUE}"
    assert second["cluster_id"]
    assert second["content_hash"]

    # Active WAL/SHM and post-checkpoint files contain no markers or previews.
    markers = (marker_one, marker_two, marker_one_preview)
    _assert_markers_absent(_collect_disk_bytes(tmp_path, prefix="cross_record.db"), markers)
    db._conn.execute("PRAGMA wal_checkpoint(FULL)")
    db.close()
    assert db.known_secrets == ()
    _assert_markers_absent(_collect_disk_bytes(tmp_path, prefix="cross_record.db"), markers)


def test_unrelated_legacy_files_are_untouched(tmp_path):
    legacy_db = tmp_path / "legacy_found_keys.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        )"""
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", (MARKER_ALPHA, "LegacySvc"))
    conn.commit()
    conn.close()

    legacy_json = tmp_path / "legacy_found_keys.json"
    legacy_json.write_text(
        json.dumps([{"key": MARKER_BETA, "type": "LegacySvc", "valid": True}]),
        encoding="utf-8",
    )

    before_db_hash = hashlib.sha256(legacy_db.read_bytes()).hexdigest()
    before_json_hash = hashlib.sha256(legacy_json.read_bytes()).hexdigest()

    new_db = make_db(tmp_path, name="fresh_minimized.db")
    new_db.add_key(MARKER_GAMMA, "FreshSvc", True, repo="acme/fresh", path=".env")
    new_db.close()

    assert legacy_db.exists()
    assert legacy_json.exists()
    assert hashlib.sha256(legacy_db.read_bytes()).hexdigest() == before_db_hash
    assert hashlib.sha256(legacy_json.read_bytes()).hexdigest() == before_json_hash


def test_progress_round_trip(tmp_path):
    db = make_db(tmp_path)
    assert db.load_progress() is None

    db.save_progress(3, 7, "ghp_ extension:env")
    progress = db.load_progress()
    assert progress["query_index"] == 3
    assert progress["page"] == 7
    assert progress["query_text"] == "ghp_ extension:env"

    db.save_progress(0, 1, "")
    assert db.load_progress()["query_index"] == 0

    db.clear_progress()
    assert db.load_progress() is None
    db.close()


def test_activity_log(tmp_path):
    db = make_db(tmp_path)
    db.add_activity("hello world", "info")
    rows = db.get_activity()
    assert len(rows) == 1
    assert rows[0]["message"] == "hello world"
    assert rows[0]["level"] == "info"
    db.close()


def test_stats(tmp_path):
    db = make_db(tmp_path)
    db.add_key(MARKER_ALPHA, "OpenAI", True)
    db.add_key(MARKER_BETA, "OpenAI", False)

    stats = db.get_stats()
    assert stats["total"] == 2
    assert stats["valid"] == 1
    assert stats["invalid"] == 1
    db.close()


def test_scan_log(tmp_path):
    db = make_db(tmp_path)
    db.log_scan("query", 1, 10, 3)
    rows = db._conn.execute("SELECT * FROM scan_log").fetchall()
    assert len(rows) == 1
    assert rows[0]["items_returned"] == 10
    db.close()
