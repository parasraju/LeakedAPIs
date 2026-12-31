"""Tests for opt-in local history retention cleanup."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from api.cli import parse_args, run_prune_history
from api.db import REDACTED_VALUE, Database
from api.retention import RetentionCleanupError, compute_cutoff_utc, prune_history

FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
RETENTION_DAYS = 30
EXPECTED_CUTOFF = "2026-05-16T12:00:00Z"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_minimized_db(tmp_path: Path, name: str = "history.db") -> Path:
    db_path = tmp_path / name
    db = Database(str(db_path))
    db.initialize()
    db.close()
    return db_path


def _insert_history_row(
    db_path: Path,
    *,
    table: str,
    timestamp: str | None,
    payload: str,
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        if table == "scan_log":
            conn.execute(
                "INSERT INTO scan_log (query, page, items_returned, keys_found, scanned_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (payload, 1, 2, 0, timestamp),
            )
        elif table == "activity_log":
            conn.execute(
                "INSERT INTO activity_log (message, level, created_at) VALUES (?, ?, ?)",
                (payload, "info", timestamp),
            )
        else:
            raise AssertionError(f"Unexpected table: {table}")
        conn.commit()
    finally:
        conn.close()


def _table_rows(db_path: Path, table: str) -> list[tuple]:
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
    finally:
        conn.close()


def test_cli_validation_requires_explicit_db_and_positive_days():
    with pytest.raises(SystemExit):
        parse_args(["prune-history", "--days", "30"])
    with pytest.raises(SystemExit):
        parse_args(["prune-history", "--db", "example.db"])
    for bad in ("0", "-1", "-30", "abc", "1.5"):
        with pytest.raises(SystemExit):
            parse_args(["prune-history", "--db", "example.db", "--days", bad])


def test_api_validation_rejects_invalid_inputs(tmp_path):
    db_path = _create_minimized_db(tmp_path)

    for bad_days in (0, -5, True, False, 1.5, "30"):
        with pytest.raises(ValueError, match="positive integer"):
            prune_history(db_path, bad_days, now=FIXED_NOW)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="explicit database path"):
        prune_history("   ", 30, now=FIXED_NOW)

    with pytest.raises(ValueError, match="existing file"):
        prune_history(tmp_path, 30, now=FIXED_NOW)

    naive_now = datetime(2026, 6, 15, 12, 0, 0)  # noqa: DTZ001
    with pytest.raises(ValueError, match="timezone-aware"):
        compute_cutoff_utc(30, now=naive_now)


def test_cutoff_boundary_deletes_only_strictly_older_rows(tmp_path):
    db_path = _create_minimized_db(tmp_path)

    # Strictly older than 2026-05-16T12:00:00Z (both SQLite and ISO-8601 UTC formats).
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-05-16 11:59:59",
        payload="DEMO_OLD_SCAN_SQLITE",
    )
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-05-16T11:59:59Z",
        payload="DEMO_OLD_SCAN_ISO",
    )
    # Exactly at cutoff or newer or invalid/NULL -> must be preserved.
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-05-16 12:00:00",
        payload="DEMO_EQ_SCAN_SQLITE",
    )
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-05-16T12:00:00Z",
        payload="DEMO_EQ_SCAN_ISO",
    )
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-05-16T12:00:01Z",
        payload="DEMO_NEW_SCAN",
    )
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp=None,
        payload="DEMO_NULL_SCAN",
    )

    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-05-16 11:59:59",
        payload="DEMO_OLD_ACT_SQLITE",
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-05-16T14:00:00+02:00",
        payload="DEMO_EQ_ACT_OFFSET",
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-05-16T12:00:01+00:00",
        payload="DEMO_NEW_ACT",
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="not-a-timestamp",
        payload="DEMO_BAD_TS_ACT",
    )

    preview = prune_history(db_path, RETENTION_DAYS, apply=False, now=FIXED_NOW)
    assert preview.mode == "preview"
    assert preview.cutoff_utc == EXPECTED_CUTOFF
    assert preview.scan_log == 2
    assert preview.activity_log == 1
    assert preview.total == 3
    assert len(_table_rows(db_path, "scan_log")) == 6
    assert len(_table_rows(db_path, "activity_log")) == 4

    applied = prune_history(db_path, RETENTION_DAYS, apply=True, now=FIXED_NOW)
    assert applied.mode == "applied"
    assert applied.cutoff_utc == EXPECTED_CUTOFF
    assert applied.scan_log == 2
    assert applied.activity_log == 1
    assert applied.total == 3

    remaining_scans = [r[1] for r in _table_rows(db_path, "scan_log")]
    assert remaining_scans == [
        "DEMO_EQ_SCAN_SQLITE",
        "DEMO_EQ_SCAN_ISO",
        "DEMO_NEW_SCAN",
        "DEMO_NULL_SCAN",
    ]
    remaining_acts = [r[1] for r in _table_rows(db_path, "activity_log")]
    assert remaining_acts == [
        "DEMO_EQ_ACT_OFFSET",
        "DEMO_NEW_ACT",
        "DEMO_BAD_TS_ACT",
    ]


def test_preview_is_readonly_without_sidecars_or_leaked_data(tmp_path, capsys):
    db_path = _create_minimized_db(tmp_path, "preview.db")
    secret_marker = "SYNTH_PREVIEW_ROW_MARKER_101"
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-04-01T00:00:00Z",
        payload=secret_marker,
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-04-01T00:00:00Z",
        payload=secret_marker,
    )

    before_files = sorted(p.name for p in tmp_path.iterdir())
    before_hash = _sha256(db_path)

    args = parse_args(["prune-history", "--db", str(db_path), "--days", "30"])
    code = run_prune_history(args, now=FIXED_NOW)
    out = capsys.readouterr().out
    assert code == 0
    assert "preview" in out.lower()
    assert EXPECTED_CUTOFF in out
    assert "scan_log: 1" in out
    assert "activity_log: 1" in out
    assert secret_marker not in out

    json_args = parse_args(["prune-history", "--db", str(db_path), "--days", "30", "--json"])
    json_code = run_prune_history(json_args, now=FIXED_NOW)
    json_out = capsys.readouterr().out
    assert json_code == 0
    payload = json.loads(json_out)
    assert payload == {
        "mode": "preview",
        "retention_days": 30,
        "cutoff_utc": EXPECTED_CUTOFF,
        "scan_log": 1,
        "activity_log": 1,
        "total": 2,
    }
    assert secret_marker not in json_out

    assert sorted(p.name for p in tmp_path.iterdir()) == before_files
    assert _sha256(db_path) == before_hash
    assert len(_table_rows(db_path, "scan_log")) == 1
    assert len(_table_rows(db_path, "activity_log")) == 1


def test_preview_reads_uncheckpointed_wal_rows_without_modifying(tmp_path):
    db_path = tmp_path / "active_wal.db"
    db = Database(str(db_path))
    db.initialize()
    try:
        db._conn.execute(
            "INSERT INTO scan_log (query, page, items_returned, keys_found, scanned_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("DEMO_WAL_OLD_SCAN", 1, 1, 0, "2026-04-01T00:00:00Z"),
        )
        db._conn.execute(
            "INSERT INTO activity_log (message, level, created_at) VALUES (?, ?, ?)",
            ("DEMO_WAL_OLD_ACT", "info", "2026-04-01T00:00:00Z"),
        )
        db._conn.commit()

        result = prune_history(db_path, RETENTION_DAYS, apply=False, now=FIXED_NOW)
        assert result.mode == "preview"
        assert result.scan_log == 1
        assert result.activity_log == 1
        assert db._conn.execute("SELECT COUNT(*) FROM scan_log").fetchone()[0] == 1
        assert db._conn.execute("SELECT COUNT(*) FROM activity_log").fetchone()[0] == 1
    finally:
        db.close()


def test_apply_preserves_findings_progress_blocked_and_json(tmp_path, capsys):
    db_path = tmp_path / "cleanup.db"
    db = Database(str(db_path))
    db.initialize()
    db.add_key("DEMO_ONLY_VALID_1", "OpenAI", True, repo="acme/demo", path=".env")
    db.add_key("DEMO_ONLY_INVALID_2", "GitHub", False, repo="acme/demo", path="old.py")
    assert db.clear_invalid_keys() == 1
    db.save_progress(2, 5, "demo query")
    db.close()

    json_path = tmp_path / "found_keys.json"
    json_path.write_text(
        json.dumps([{"record_id": "rec_demo", "key": REDACTED_VALUE, "type": "OpenAI"}]),
        encoding="utf-8",
    )
    json_hash_before = _sha256(json_path)

    marker_old = "DEMO_OLD_SECRET_MARKER_202"
    marker_recent = "DEMO_RECENT_MARKER_303"
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-04-01T00:00:00Z",
        payload=marker_old,
    )
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-06-10T00:00:00Z",
        payload=marker_recent,
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-04-01T00:00:00Z",
        payload=marker_old,
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-06-10T00:00:00Z",
        payload=marker_recent,
    )

    conn = sqlite3.connect(str(db_path))
    keys_before = conn.execute("SELECT * FROM keys ORDER BY id").fetchall()
    blocked_before = conn.execute("SELECT * FROM blocked_keys ORDER BY record_id").fetchall()
    progress_before = conn.execute("SELECT * FROM scan_progress ORDER BY id").fetchall()
    conn.close()

    args = parse_args(["prune-history", "--db", str(db_path), "--days", "30", "--apply"])
    code = run_prune_history(args, now=FIXED_NOW)
    out = capsys.readouterr().out
    assert code == 0
    assert "applied" in out.lower()
    assert "scan_log: 1 row(s) deleted" in out
    assert "activity_log: 1 row(s) deleted" in out
    assert "Total: 2 row(s) deleted" in out
    assert marker_old not in out
    assert marker_recent not in out

    conn = sqlite3.connect(str(db_path))
    assert conn.execute("SELECT * FROM keys ORDER BY id").fetchall() == keys_before
    assert conn.execute("SELECT * FROM blocked_keys ORDER BY record_id").fetchall() == (
        blocked_before
    )
    assert conn.execute("SELECT * FROM scan_progress ORDER BY id").fetchall() == progress_before
    assert [r[1] for r in conn.execute("SELECT * FROM scan_log ORDER BY id").fetchall()] == [
        marker_recent
    ]
    assert [r[1] for r in conn.execute("SELECT * FROM activity_log ORDER BY id").fetchall()] == [
        marker_recent
    ]
    conn.close()
    assert _sha256(json_path) == json_hash_before

    # Repeat run deletes zero rows and leaves history unchanged.
    repeat = prune_history(db_path, RETENTION_DAYS, apply=True, now=FIXED_NOW)
    assert repeat.scan_log == 0
    assert repeat.activity_log == 0
    assert repeat.total == 0
    assert len(_table_rows(db_path, "scan_log")) == 1
    assert len(_table_rows(db_path, "activity_log")) == 1


def test_apply_rolls_back_both_tables_on_failure_with_safe_error(tmp_path, caplog):
    db_path = _create_minimized_db(tmp_path, "rollback.db")
    trigger_secret = "DEMO_TRIGGER_SECRET_999"
    _insert_history_row(
        db_path,
        table="scan_log",
        timestamp="2026-04-01T00:00:00Z",
        payload="DEMO_ROLLBACK_SCAN",
    )
    _insert_history_row(
        db_path,
        table="activity_log",
        timestamp="2026-04-01T00:00:00Z",
        payload="DEMO_ROLLBACK_ACT",
    )

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        f"""
        CREATE TRIGGER fail_activity_delete
        BEFORE DELETE ON activity_log
        BEGIN
            SELECT RAISE(ABORT, '{trigger_secret}');
        END;
        """
    )
    conn.commit()
    conn.close()

    with pytest.raises(RetentionCleanupError) as exc_info:
        prune_history(db_path, RETENTION_DAYS, apply=True, now=FIXED_NOW)
    assert trigger_secret not in str(exc_info.value)

    args = parse_args(["prune-history", "--db", str(db_path), "--days", "30", "--apply"])
    with caplog.at_level("ERROR"):
        code = run_prune_history(args, now=FIXED_NOW)
    assert code == 1
    assert trigger_secret not in caplog.text
    assert "rolled back" in caplog.text.lower()

    # Both tables must remain intact because both deletions share one transaction.
    assert len(_table_rows(db_path, "scan_log")) == 1
    assert len(_table_rows(db_path, "activity_log")) == 1


def test_missing_database_refused_without_creating_files(tmp_path, caplog):
    missing_path = tmp_path / "does_not_exist.db"
    for extra in ([], ["--apply"]):
        args = parse_args(["prune-history", "--db", str(missing_path), "--days", "30", *extra])
        with caplog.at_level("ERROR"):
            code = run_prune_history(args, now=FIXED_NOW)
        assert code == 1
    assert list(tmp_path.iterdir()) == []


def test_legacy_and_unsupported_schemas_refused_without_modification(tmp_path):
    # Legacy schema: keys table lacks record_id even when history tables exist.
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.executescript(
        """
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        );
        CREATE TABLE scan_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", ("DEMO_LEGACY_KEY", "Legacy"))
    conn.execute(
        "INSERT INTO scan_log (query, scanned_at) VALUES (?, ?)",
        ("DEMO_LEGACY_SCAN", "2020-01-01T00:00:00Z"),
    )
    conn.execute(
        "INSERT INTO activity_log (message, created_at) VALUES (?, ?)",
        ("DEMO_LEGACY_ACT", "2020-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()

    legacy_hash = _sha256(legacy_db)
    for apply_flag in (False, True):
        with pytest.raises(RetentionCleanupError, match="record_id"):
            prune_history(legacy_db, RETENTION_DAYS, apply=apply_flag, now=FIXED_NOW)
        assert _sha256(legacy_db) == legacy_hash
        assert not (tmp_path / "legacy.db-wal").exists()
        assert not (tmp_path / "legacy.db-shm").exists()

    # Empty SQLite database lacking required tables.
    empty_db = tmp_path / "empty.db"
    conn = sqlite3.connect(str(empty_db))
    conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()

    empty_hash = _sha256(empty_db)
    for apply_flag in (False, True):
        with pytest.raises(RetentionCleanupError, match="Unsupported database schema"):
            prune_history(empty_db, RETENTION_DAYS, apply=apply_flag, now=FIXED_NOW)
        assert _sha256(empty_db) == empty_hash
        assert not (tmp_path / "empty.db-wal").exists()
        assert not (tmp_path / "empty.db-shm").exists()

    # Non-SQLite text file containing a synthetic marker.
    not_sqlite = tmp_path / "not_a_db.db"
    marker = "DEMO_NOT_SQLITE_MARKER_888"
    not_sqlite.write_text(f"plain text {marker}", encoding="utf-8")
    not_sqlite_hash = _sha256(not_sqlite)
    with pytest.raises(RetentionCleanupError, match="not a readable SQLite database") as exc_info:
        prune_history(not_sqlite, RETENTION_DAYS, apply=True, now=FIXED_NOW)
    assert marker not in str(exc_info.value)
    assert _sha256(not_sqlite) == not_sqlite_hash


def test_preview_and_legacy_refusal_preserve_wal_db_without_shm(tmp_path):
    # Supported WAL database where activity_log row exists only in -wal (and no -shm exists).
    src_dir = tmp_path / "src_supported"
    src_dir.mkdir()
    src_db = src_dir / "wal_supported.db"
    db = Database(str(src_db))
    db.initialize()
    db._conn.execute(
        "INSERT INTO scan_log (query, page, items_returned, keys_found, scanned_at) "
        "VALUES (?, ?, ?, ?, ?)",
        ("DEMO_WAL_MAIN_SCAN", 1, 1, 0, "2026-04-01T00:00:00Z"),
    )
    db._conn.commit()
    db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db._conn.execute(
        "INSERT INTO activity_log (message, level, created_at) VALUES (?, ?, ?)",
        ("DEMO_WAL_ONLY_ACT", "info", "2026-04-01T00:00:00Z"),
    )
    db._conn.commit()
    supported_db_bytes = src_db.read_bytes()
    supported_wal_bytes = Path(f"{src_db}-wal").read_bytes()
    db.close()

    no_shm_dir = tmp_path / "no_shm_supported"
    no_shm_dir.mkdir()
    target_db = no_shm_dir / "wal_supported.db"
    target_wal = Path(f"{target_db}-wal")
    target_db.write_bytes(supported_db_bytes)
    target_wal.write_bytes(supported_wal_bytes)

    before_files = sorted(p.name for p in no_shm_dir.iterdir())
    before_db_hash = _sha256(target_db)
    before_wal_hash = _sha256(target_wal)

    result = prune_history(target_db, RETENTION_DAYS, apply=False, now=FIXED_NOW)
    assert result.mode == "preview"
    assert result.scan_log == 1
    assert result.activity_log == 1
    assert sorted(p.name for p in no_shm_dir.iterdir()) == before_files
    assert not Path(f"{target_db}-shm").exists()
    assert _sha256(target_db) == before_db_hash
    assert _sha256(target_wal) == before_wal_hash

    # Legacy WAL database with -wal and no -shm must be refused without creating -shm.
    legacy_src_dir = tmp_path / "src_legacy"
    legacy_src_dir.mkdir()
    legacy_src = legacy_src_dir / "legacy_wal.db"
    conn = sqlite3.connect(str(legacy_src))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        );
        CREATE TABLE scan_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", ("DEMO_LEGACY_KEY", "Legacy"))
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute(
        "INSERT INTO activity_log (message, created_at) VALUES (?, ?)",
        ("DEMO_LEGACY_WAL_ACT", "2020-01-01T00:00:00Z"),
    )
    conn.commit()
    legacy_db_bytes = legacy_src.read_bytes()
    legacy_wal_bytes = Path(f"{legacy_src}-wal").read_bytes()
    conn.close()

    legacy_no_shm_dir = tmp_path / "no_shm_legacy"
    legacy_no_shm_dir.mkdir()
    legacy_target = legacy_no_shm_dir / "legacy_wal.db"
    legacy_target_wal = Path(f"{legacy_target}-wal")
    legacy_target.write_bytes(legacy_db_bytes)
    legacy_target_wal.write_bytes(legacy_wal_bytes)

    legacy_before_files = sorted(p.name for p in legacy_no_shm_dir.iterdir())
    legacy_db_hash = _sha256(legacy_target)
    legacy_wal_hash = _sha256(legacy_target_wal)

    for apply_flag in (False, True):
        with pytest.raises(RetentionCleanupError, match="record_id"):
            prune_history(legacy_target, RETENTION_DAYS, apply=apply_flag, now=FIXED_NOW)
        assert sorted(p.name for p in legacy_no_shm_dir.iterdir()) == legacy_before_files
        assert not Path(f"{legacy_target}-shm").exists()
        assert _sha256(legacy_target) == legacy_db_hash
        assert _sha256(legacy_target_wal) == legacy_wal_hash


def test_out_of_range_retention_days_raises_validation_error(tmp_path, caplog):
    db_path = _create_minimized_db(tmp_path, "overflow.db")
    before_hash = _sha256(db_path)

    for huge_days in (1_000_000, 10**12):
        with pytest.raises(ValueError, match="out of range"):
            compute_cutoff_utc(huge_days, now=FIXED_NOW)

    args = parse_args(["prune-history", "--db", str(db_path), "--days", "1000000"])
    with caplog.at_level("ERROR"):
        code = run_prune_history(args, now=FIXED_NOW)
    assert code == 1
    assert "out of range" in caplog.text.lower()
    assert _sha256(db_path) == before_hash


def test_wal_only_legacy_schema_refused_and_no_disk_copy_when_deserialize_unavailable(
    tmp_path, monkeypatch
):
    import tempfile

    import api.retention as retention_mod

    # Main file stays empty of tables; legacy keys table exists ONLY in committed -wal.
    src_dir = tmp_path / "src_wal_only_legacy"
    src_dir.mkdir()
    src_db = src_dir / "wal_only_legacy.db"
    marker = "DEMO_WAL_ONLY_LEGACY_MARKER"
    conn = sqlite3.connect(str(src_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executescript(
        """
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            service TEXT NOT NULL
        );
        CREATE TABLE scan_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            query TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.execute("INSERT INTO keys (key, service) VALUES (?, ?)", (marker, "Legacy"))
    conn.commit()
    db_bytes = src_db.read_bytes()
    wal_bytes = Path(f"{src_db}-wal").read_bytes()
    conn.close()

    stage_dir = tmp_path / "staged_wal_only_legacy"
    stage_dir.mkdir()
    target_db = stage_dir / "wal_only_legacy.db"
    target_wal = Path(f"{target_db}-wal")
    target_db.write_bytes(db_bytes)
    target_wal.write_bytes(wal_bytes)

    before_files = sorted(p.name for p in stage_dir.iterdir())
    before_db_hash = _sha256(target_db)
    before_wal_hash = _sha256(target_wal)

    # With native deserialize: refuses legacy schema visible only in -wal without creating -shm.
    for apply_flag in (False, True):
        with pytest.raises(RetentionCleanupError, match="record_id") as exc_info:
            prune_history(target_db, RETENTION_DAYS, apply=apply_flag, now=FIXED_NOW)
        assert marker not in str(exc_info.value)
        assert sorted(p.name for p in stage_dir.iterdir()) == before_files
        assert not Path(f"{target_db}-shm").exists()
        assert _sha256(target_db) == before_db_hash
        assert _sha256(target_wal) == before_wal_hash

    # Simulate Python 3.10 without deserialize(): must fail safely without copying to temp dir.
    def _forbid_mkdtemp(*args, **kwargs):
        raise AssertionError("Temporary directory copy must not be used for WAL inspection.")

    monkeypatch.setattr(retention_mod, "_supports_in_memory_deserialize", lambda: False)
    monkeypatch.setattr(tempfile, "mkdtemp", _forbid_mkdtemp)

    for apply_flag in (False, True):
        with pytest.raises(RetentionCleanupError, match="Cannot safely inspect") as exc_info:
            prune_history(target_db, RETENTION_DAYS, apply=apply_flag, now=FIXED_NOW)
        assert marker not in str(exc_info.value)
        assert sorted(p.name for p in stage_dir.iterdir()) == before_files
        assert not Path(f"{target_db}-shm").exists()
        assert _sha256(target_db) == before_db_hash
        assert _sha256(target_wal) == before_wal_hash


def test_concurrent_wal_change_during_snapshot_fails_safely(tmp_path, monkeypatch):
    import api.retention as retention_mod

    src_dir = tmp_path / "src_concurrent"
    src_dir.mkdir()
    src_db = src_dir / "concurrent.db"
    db = Database(str(src_db))
    db.initialize()
    db._conn.execute(
        "INSERT INTO activity_log (message, level, created_at) VALUES (?, ?, ?)",
        ("DEMO_CONCURRENT_ACT", "info", "2026-04-01T00:00:00Z"),
    )
    db._conn.commit()
    db_bytes = src_db.read_bytes()
    wal_bytes = Path(f"{src_db}-wal").read_bytes()
    db.close()

    stage_dir = tmp_path / "staged_concurrent"
    stage_dir.mkdir()
    target_db = stage_dir / "concurrent.db"
    target_wal = Path(f"{target_db}-wal")
    target_db.write_bytes(db_bytes)
    target_wal.write_bytes(wal_bytes)

    before_files = sorted(p.name for p in stage_dir.iterdir())
    before_db_hash = _sha256(target_db)
    before_wal_hash = _sha256(target_wal)

    tick = 0
    real_sig = retention_mod._file_signature

    def _changing_sig(path: Path):
        nonlocal tick
        sig = real_sig(path)
        if sig is None:
            return None
        tick += 1
        return (sig[0], sig[1] + tick, sig[2])

    monkeypatch.setattr(retention_mod, "_file_signature", _changing_sig)

    with pytest.raises(RetentionCleanupError, match="concurrently"):
        prune_history(target_db, RETENTION_DAYS, apply=False, now=FIXED_NOW)

    assert sorted(p.name for p in stage_dir.iterdir()) == before_files
    assert not Path(f"{target_db}-shm").exists()
    assert _sha256(target_db) == before_db_hash
    assert _sha256(target_wal) == before_wal_hash
