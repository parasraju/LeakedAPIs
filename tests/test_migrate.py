import hashlib
import json
import re
import sqlite3
from contextlib import closing

import pytest

from api.db import REDACTED_VALUE
from migrate import migrate

_REC_ID_RE = re.compile(r"^rec_[0-9a-f]{32}$")


def test_migrate_imports_minimized_keys_without_modifying_source(tmp_path):
    marker_one = "DEMO_MIGRATE_MARKER_101"
    marker_two = "SYNTH_MIGRATE_MARKER_202"
    imported_id_marker = "FAKE_IMPORTED_ID_MARKER_123"
    extra_marker = "DEMO_EXTRA_FIELD_MARKER_303"
    json_path = tmp_path / "found_keys.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "record_id": imported_id_marker,
                    "key": marker_one,
                    "type": "OpenAI",
                    "file_url": f"https://github.com/o/r/{marker_one}?token={marker_one}",
                    "repo_url": f"https://github.com/o/{marker_one}",
                    "repo": f"o/{marker_one}",
                    "owner": "o",
                    "path": f"cfg/{marker_one}.env",
                    "valid": True,
                    "raw_secret": extra_marker,
                    "snippet": f"Authorization: Bearer {extra_marker}",
                    "extra_debug_note": extra_marker,
                },
                {
                    "record_id": imported_id_marker,
                    "key": marker_two,
                    "repo": {"nested": extra_marker},
                    "path": [extra_marker],
                    "raw_secret": extra_marker,
                },
            ]
        ),
        encoding="utf-8",
    )
    before_hash = hashlib.sha256(json_path.read_bytes()).hexdigest()
    db_path = tmp_path / "migrated.db"

    migrate(str(db_path), str(json_path))

    conn = sqlite3.connect(str(db_path))
    col_names = [col[1] for col in conn.execute("PRAGMA table_info(keys)").fetchall()]
    assert col_names == [
        "id",
        "record_id",
        "key",
        "service",
        "file_url",
        "repo",
        "owner",
        "repo_url",
        "path",
        "valid",
        "checked_at",
        "first_seen",
        "last_seen",
    ]
    rows = conn.execute(
        "SELECT record_id, key, service, file_url, repo_url, repo, owner, path, valid "
        "FROM keys ORDER BY id"
    ).fetchall()
    assert len(rows) == 2
    assert rows[0][0] != rows[1][0]
    assert _REC_ID_RE.match(rows[0][0])
    assert _REC_ID_RE.match(rows[1][0])
    assert rows[0][1:] == (
        REDACTED_VALUE,
        "OpenAI",
        f"https://github.com/o/r/{REDACTED_VALUE}?token={REDACTED_VALUE}",
        f"https://github.com/o/{REDACTED_VALUE}",
        f"o/{REDACTED_VALUE}",
        "o",
        f"cfg/{REDACTED_VALUE}.env",
        1,
    )
    assert rows[1][1:] == (REDACTED_VALUE, "?", "", "", "", "", "", 0)
    activity = conn.execute("SELECT message FROM activity_log").fetchall()
    assert "Migrated 2 keys" in activity[0][0]
    conn.close()

    for path in tmp_path.iterdir():
        if path.is_file() and path.name.startswith("migrated.db"):
            raw = path.read_bytes()
            for marker in (marker_one, marker_two, imported_id_marker, extra_marker):
                assert marker.encode() not in raw
    assert hashlib.sha256(json_path.read_bytes()).hexdigest() == before_hash


def test_migrate_refuses_legacy_db_without_modifying_files(tmp_path):
    marker = "DEMO_LEGACY_MIGRATE_999"
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        """CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        )"""
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", (marker, "LegacySvc"))
    conn.commit()
    conn.close()

    json_path = tmp_path / "found_keys.json"
    json_path.write_text(json.dumps([{"key": marker, "type": "OpenAI"}]), encoding="utf-8")

    before_db_hash = hashlib.sha256(legacy_db.read_bytes()).hexdigest()
    before_json_hash = hashlib.sha256(json_path.read_bytes()).hexdigest()

    with pytest.raises(RuntimeError, match="record_id"):
        migrate(str(legacy_db), str(json_path))

    assert hashlib.sha256(legacy_db.read_bytes()).hexdigest() == before_db_hash
    assert hashlib.sha256(json_path.read_bytes()).hexdigest() == before_json_hash


def test_migrate_scrubs_cross_record_secrets_without_modifying_source(tmp_path):
    m1 = "DEMO_MIGRATE_CROSS_ONE_111"
    m2 = "SYNTH_MIGRATE_CROSS_TWO_222"
    m1_preview = f"{m1[:12]}...{m1[-6:]}"
    json_path = tmp_path / "cross_found_keys.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "key": m1,
                    "type": f"Svc-{m2}",
                    "repo": f"acme/{m2}",
                    "owner": "acme",
                    "path": f"one/{m2}.env",
                    "file_url": f"https://github.com/acme/{m2}/blob/main/a.env",
                    "repo_url": f"https://github.com/acme/{m2}",
                    "valid": True,
                },
                {
                    "key": m2,
                    "type": f"Svc-{m1_preview}",
                    "repo": f"acme/{m1}",
                    "owner": f"owner-{m1}",
                    "path": f"two/{m1_preview}.env",
                    "file_url": f"https://github.com/acme/{m1}/blob/main/b.env?x={m1_preview}",
                    "repo_url": f"https://github.com/acme/{m1}",
                    "valid": False,
                },
            ]
        ),
        encoding="utf-8",
    )
    before_hash = hashlib.sha256(json_path.read_bytes()).hexdigest()
    db_path = tmp_path / "cross_migrated.db"

    migrate(str(db_path), str(json_path))

    conn = sqlite3.connect(str(db_path))
    rows = conn.execute(
        "SELECT key, service, repo, owner, path, file_url, repo_url, valid "
        "FROM keys ORDER BY id"
    ).fetchall()
    conn.close()

    assert rows == [
        (
            REDACTED_VALUE,
            f"Svc-{REDACTED_VALUE}",
            f"acme/{REDACTED_VALUE}",
            "acme",
            f"one/{REDACTED_VALUE}.env",
            f"https://github.com/acme/{REDACTED_VALUE}/blob/main/a.env",
            f"https://github.com/acme/{REDACTED_VALUE}",
            1,
        ),
        (
            REDACTED_VALUE,
            f"Svc-{REDACTED_VALUE}",
            f"acme/{REDACTED_VALUE}",
            f"owner-{REDACTED_VALUE}",
            f"two/{REDACTED_VALUE}.env",
            f"https://github.com/acme/{REDACTED_VALUE}/blob/main/b.env?x={REDACTED_VALUE}",
            f"https://github.com/acme/{REDACTED_VALUE}",
            0,
        ),
    ]
    for path in tmp_path.iterdir():
        if path.is_file() and path.name.startswith("cross_migrated.db"):
            raw = path.read_bytes()
            for marker in (m1, m2, m1_preview):
                assert marker.encode() not in raw
    assert hashlib.sha256(json_path.read_bytes()).hexdigest() == before_hash


def test_migrate_tolerates_missing_json(tmp_path):
    db_path = tmp_path / "migrated.db"
    migrate(str(db_path), str(tmp_path / "does-not-exist.json"))

    conn = sqlite3.connect(str(db_path))
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='keys'"
    ).fetchall()
    assert tables
    conn.close()


def test_migrate_retry_keeps_the_original_rows_and_activity(tmp_path):
    json_path = tmp_path / "found_keys.json"
    json_path.write_text(
        json.dumps([{"key": "DEMO_MIGRATE_RETRY_101", "type": "OpenAI"}]),
        encoding="utf-8",
    )
    db_path = tmp_path / "migrated.db"

    migrate(str(db_path), str(json_path))
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute("SELECT * FROM keys").fetchall()
        activity = conn.execute("SELECT * FROM activity_log").fetchall()
        assert len(rows) == len(activity) == 1

        migrate(str(db_path), str(json_path))

        assert conn.execute("SELECT * FROM keys").fetchall() == rows
        assert conn.execute("SELECT * FROM activity_log").fetchall() == activity
