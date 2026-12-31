import hashlib
import json
import sqlite3

import pytest

from api.db import REDACTED_VALUE
from migrate import migrate


def test_migrate_imports_minimized_keys_without_modifying_source(tmp_path):
    marker_one = "DEMO_MIGRATE_MARKER_101"
    marker_two = "SYNTH_MIGRATE_MARKER_202"
    json_path = tmp_path / "found_keys.json"
    json_path.write_text(
        json.dumps(
            [
                {
                    "record_id": "   ",
                    "key": marker_one,
                    "type": "OpenAI",
                    "file_url": f"https://github.com/o/r/{marker_one}?token={marker_one}",
                    "repo_url": f"https://github.com/o/{marker_one}",
                    "repo": "o/r",
                    "valid": True,
                },
                {"record_id": 12345, "key": marker_two},
            ]
        ),
        encoding="utf-8",
    )
    before_hash = hashlib.sha256(json_path.read_bytes()).hexdigest()
    db_path = tmp_path / "migrated.db"

    migrate(str(db_path), str(json_path))

    conn = sqlite3.connect(str(db_path))
    rows = conn.execute(
        "SELECT record_id, key, service, file_url, repo_url, valid FROM keys ORDER BY id"
    ).fetchall()
    assert len(rows) == 2
    assert rows[0][0] != rows[1][0]
    assert rows[0][0].startswith("rec_")
    assert rows[1][0].startswith("rec_")
    assert rows[0][1:] == (
        REDACTED_VALUE,
        "OpenAI",
        f"https://github.com/o/r/{REDACTED_VALUE}?token={REDACTED_VALUE}",
        f"https://github.com/o/{REDACTED_VALUE}",
        1,
    )
    assert rows[1][1:] == (REDACTED_VALUE, "?", "", "", 0)
    activity = conn.execute("SELECT message FROM activity_log").fetchall()
    assert "Migrated 2 keys" in activity[0][0]
    conn.close()

    raw_db_bytes = db_path.read_bytes()
    assert marker_one.encode() not in raw_db_bytes
    assert marker_two.encode() not in raw_db_bytes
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


def test_migrate_tolerates_missing_json(tmp_path):
    db_path = tmp_path / "migrated.db"
    migrate(str(db_path), str(tmp_path / "does-not-exist.json"))

    conn = sqlite3.connect(str(db_path))
    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='keys'"
    ).fetchall()
    assert tables
    conn.close()
