"""Opt-in retention cleanup for local ``scan_log`` and ``activity_log`` history."""

from __future__ import annotations

import logging
import sqlite3
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .db import ensure_minimized_schema_compatible

logger = logging.getLogger(__name__)

_SCAN_LOG_OLD_WHERE = (
    "typeof(scanned_at) = 'text' "
    "AND strftime('%Y-%m-%d %H:%M:%f', scanned_at) < strftime('%Y-%m-%d %H:%M:%f', ?)"
)
_ACTIVITY_LOG_OLD_WHERE = (
    "typeof(created_at) = 'text' "
    "AND strftime('%Y-%m-%d %H:%M:%f', created_at) < strftime('%Y-%m-%d %H:%M:%f', ?)"
)


class RetentionCleanupError(RuntimeError):
    """Raised when retention cleanup cannot proceed safely or is rolled back."""


@dataclass(frozen=True)
class RetentionCleanupResult:
    """Summary counts and cutoff metadata for a retention cleanup run."""

    mode: str
    retention_days: int
    cutoff_utc: str
    scan_log: int
    activity_log: int

    @property
    def total(self) -> int:
        return self.scan_log + self.activity_log

    def to_dict(self) -> dict[str, str | int]:
        return {
            "mode": self.mode,
            "retention_days": self.retention_days,
            "cutoff_utc": self.cutoff_utc,
            "scan_log": self.scan_log,
            "activity_log": self.activity_log,
            "total": self.total,
        }


def validate_retention_days(retention_days: int) -> int:
    """Validate that retention_days is a positive integer (rejecting booleans)."""
    if (
        isinstance(retention_days, bool)
        or not isinstance(retention_days, int)
        or retention_days <= 0
    ):
        raise ValueError("Retention period must be a positive integer number of days.")
    return retention_days


def compute_cutoff_utc(retention_days: int, now: datetime | None = None) -> str:
    """Return the UTC cutoff timestamp for rows strictly older than retention_days."""
    days = validate_retention_days(retention_days)
    if now is None:
        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
    else:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Reference timestamp must be timezone-aware.")
        now_utc = now.astimezone(timezone.utc)
    try:
        cutoff = now_utc - timedelta(days=days)
    except OverflowError as exc:
        raise ValueError("Retention period is out of range for a valid UTC cutoff.") from exc
    return cutoff.isoformat().replace("+00:00", "Z")


def _resolve_existing_db_file(db_path: str | Path) -> Path:
    if db_path is None or not str(db_path).strip():
        raise ValueError("An explicit database path is required.")
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError("Database file does not exist.")
    if not path.is_file():
        raise ValueError("Database path must point to an existing file.")
    return path.resolve()


def _wal_checksum(data: bytes, big_endian: bool, s0: int = 0, s1: int = 0) -> tuple[int, int]:
    fmt = ">II" if big_endian else "<II"
    mask = 0xFFFFFFFF
    for offset in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(fmt, data, offset)
        s0 = (s0 + x0 + s1) & mask
        s1 = (s1 + x1 + s0) & mask
    return s0, s1


def _merge_wal_in_memory(db_bytes: bytes, wal_bytes: bytes) -> bytes | None:
    """Apply committed WAL frames onto a copy of ``db_bytes`` without touching disk."""
    if not wal_bytes:
        merged = bytearray(db_bytes)
        if len(merged) >= 20 and merged[:16] == b"SQLite format 3\x00":
            merged[18] = 1
            merged[19] = 1
        return bytes(merged)
    if len(wal_bytes) < 32:
        return None
    magic, version, page_size, _ckpt, salt1, salt2, hdr_c0, hdr_c1 = struct.unpack_from(
        ">8I", wal_bytes, 0
    )
    if magic == 0x377F0682:
        big_endian = False
    elif magic == 0x377F0683:
        big_endian = True
    else:
        return None
    if version != 3007000 or page_size < 512 or (page_size & (page_size - 1)) != 0:
        return None
    calc0, calc1 = _wal_checksum(wal_bytes[:24], big_endian)
    if (calc0, calc1) != (hdr_c0, hdr_c1):
        return None

    frame_size = 24 + page_size
    s0, s1 = calc0, calc1
    pending: dict[int, bytes] = {}
    committed: dict[int, bytes] = {}
    committed_db_pages: int | None = None

    offset = 32
    while offset + frame_size <= len(wal_bytes):
        pgno, db_pages, f_salt1, f_salt2, f_c0, f_c1 = struct.unpack_from(
            ">6I", wal_bytes, offset
        )
        if f_salt1 != salt1 or f_salt2 != salt2 or pgno == 0:
            break
        frame_hdr = wal_bytes[offset : offset + 8]
        page_data = wal_bytes[offset + 24 : offset + frame_size]
        s0, s1 = _wal_checksum(frame_hdr, big_endian, s0, s1)
        s0, s1 = _wal_checksum(page_data, big_endian, s0, s1)
        if (s0, s1) != (f_c0, f_c1):
            break
        pending[pgno] = page_data
        if db_pages > 0:
            committed.update(pending)
            pending.clear()
            committed_db_pages = db_pages
        offset += frame_size

    merged = bytearray(db_bytes)
    if committed_db_pages is not None:
        target_len = committed_db_pages * page_size
        if len(merged) < target_len:
            merged.extend(b"\x00" * (target_len - len(merged)))
        elif len(merged) > target_len:
            del merged[target_len:]

        for pgno, page_data in committed.items():
            if pgno <= committed_db_pages:
                start = (pgno - 1) * page_size
                merged[start : start + page_size] = page_data

    # Switch journal format bytes from WAL (2, 2) to rollback (1, 1) for deserialize().
    if len(merged) >= 20 and merged[:16] == b"SQLite format 3\x00":
        merged[18] = 1
        merged[19] = 1

    return bytes(merged)


def _supports_in_memory_deserialize() -> bool:
    return hasattr(sqlite3.Connection, "deserialize")


def _file_signature(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return (st.st_size, st.st_mtime_ns, st.st_ino)


def _read_consistent_wal_snapshot(
    db_path: Path,
    wal_path: Path,
    shm_path: Path,
    max_attempts: int = 3,
) -> tuple[bytes, bytes]:
    concurrent_msg = (
        "Database changed concurrently while taking a read-only snapshot; retry when idle."
    )
    for _ in range(max_attempts):
        db_sig_before = _file_signature(db_path)
        wal_sig_before = _file_signature(wal_path)
        shm_before = shm_path.exists()
        if db_sig_before is None or wal_sig_before is None or shm_before:
            raise RetentionCleanupError(concurrent_msg)

        try:
            db_bytes = db_path.read_bytes()
            wal_bytes = wal_path.read_bytes()
        except OSError as exc:
            raise RetentionCleanupError("Unable to open database in read-only mode.") from exc

        db_sig_after = _file_signature(db_path)
        wal_sig_after = _file_signature(wal_path)
        shm_after = shm_path.exists()
        if (
            db_sig_before == db_sig_after
            and wal_sig_before == wal_sig_after
            and not shm_after
            and len(db_bytes) == db_sig_before[0]
            and len(wal_bytes) == wal_sig_before[0]
        ):
            return db_bytes, wal_bytes

    raise RetentionCleanupError(concurrent_msg)


def _open_uri_readonly(uri: str) -> sqlite3.Connection:
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only=ON")
        return conn
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise RetentionCleanupError("Unable to open database in read-only mode.") from exc


@contextmanager
def _readonly_connection(resolved_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a read-only view without creating ``-wal`` or ``-shm`` sidecar files."""
    wal_path = Path(f"{resolved_path}-wal")
    shm_path = Path(f"{resolved_path}-shm")
    journal_path = Path(f"{resolved_path}-journal")

    has_wal = wal_path.exists()
    has_shm = shm_path.exists()
    has_journal = journal_path.exists()

    if has_wal and not has_shm:
        try:
            wal_size = wal_path.stat().st_size
        except OSError as exc:
            raise RetentionCleanupError("Unable to inspect database sidecar files.") from exc

        if wal_size == 0:
            conn = _open_uri_readonly(f"{resolved_path.as_uri()}?mode=ro&immutable=1")
            try:
                yield conn
            finally:
                conn.close()
            return

        if not _supports_in_memory_deserialize():
            raise RetentionCleanupError(
                "Cannot safely inspect an uncheckpointed WAL database without an existing "
                "-shm file in this Python version."
            )

        db_bytes, wal_bytes = _read_consistent_wal_snapshot(resolved_path, wal_path, shm_path)
        merged = _merge_wal_in_memory(db_bytes, wal_bytes)
        if merged is None:
            raise RetentionCleanupError("Database file is not a readable SQLite database.")

        conn = sqlite3.connect(":memory:")
        try:
            if merged:
                conn.deserialize(merged)
            conn.execute("PRAGMA query_only=ON")
        except sqlite3.Error as exc:
            conn.close()
            raise RetentionCleanupError(
                "Database file is not a readable SQLite database."
            ) from exc

        try:
            yield conn
        finally:
            conn.close()
        return

    if (has_wal and has_shm) or has_journal:
        uri = f"{resolved_path.as_uri()}?mode=ro"
    else:
        uri = f"{resolved_path.as_uri()}?mode=ro&immutable=1"

    conn = _open_uri_readonly(uri)
    try:
        yield conn
    finally:
        conn.close()


def validate_retention_schema(conn: sqlite3.Connection) -> None:
    """Reject legacy, incomplete, or unreadable SQLite schemas before reading/deleting."""
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    except sqlite3.Error as exc:
        raise RetentionCleanupError(
            "Database file is not a readable SQLite database."
        ) from exc

    if "keys" not in tables:
        raise RetentionCleanupError(
            "Unsupported database schema: missing required 'keys' table."
        )

    try:
        ensure_minimized_schema_compatible(conn)
    except RuntimeError as exc:
        raise RetentionCleanupError(str(exc)) from exc

    try:
        if "scan_log" not in tables:
            raise RetentionCleanupError(
                "Unsupported database schema: 'scan_log' table or 'scanned_at' column is missing."
            )
        scan_cols = {row[1] for row in conn.execute("PRAGMA table_info(scan_log)").fetchall()}
        if "scanned_at" not in scan_cols:
            raise RetentionCleanupError(
                "Unsupported database schema: 'scan_log' table or 'scanned_at' column is missing."
            )

        if "activity_log" not in tables:
            raise RetentionCleanupError(
                "Unsupported database schema: 'activity_log' table or "
                "'created_at' column is missing."
            )
        activity_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(activity_log)").fetchall()
        }
        if "created_at" not in activity_cols:
            raise RetentionCleanupError(
                "Unsupported database schema: 'activity_log' table or "
                "'created_at' column is missing."
            )

        if "blocked_keys" in tables:
            blocked_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(blocked_keys)").fetchall()
            }
            if "record_id" not in blocked_cols:
                raise RetentionCleanupError(
                    "Legacy database schema detected ('blocked_keys' table lacks 'record_id')."
                )
    except sqlite3.Error as exc:
        raise RetentionCleanupError(
            "Database file is not a readable SQLite database."
        ) from exc


def _rollback_quietly(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            logger.debug("SQLite rollback failed during cleanup error handling.")


def prune_history(
    db_path: str | Path,
    retention_days: int,
    *,
    apply: bool = False,
    now: datetime | None = None,
) -> RetentionCleanupResult:
    """Preview or atomically delete old ``scan_log`` and ``activity_log`` rows.

    Defaults to a read-only preview. Only performs ordinary SQLite row deletion
    when ``apply=True``.
    """
    resolved_path = _resolve_existing_db_file(db_path)
    days = validate_retention_days(retention_days)
    cutoff_utc = compute_cutoff_utc(days, now=now)

    with _readonly_connection(resolved_path) as ro_conn:
        validate_retention_schema(ro_conn)
        if not apply:
            try:
                scan_count = ro_conn.execute(
                    f"SELECT COUNT(*) FROM scan_log WHERE {_SCAN_LOG_OLD_WHERE}",
                    (cutoff_utc,),
                ).fetchone()[0]
                activity_count = ro_conn.execute(
                    f"SELECT COUNT(*) FROM activity_log WHERE {_ACTIVITY_LOG_OLD_WHERE}",
                    (cutoff_utc,),
                ).fetchone()[0]
            except sqlite3.Error as exc:
                raise RetentionCleanupError(
                    "Unable to preview history retention counts."
                ) from exc
            return RetentionCleanupResult(
                mode="preview",
                retention_days=days,
                cutoff_utc=cutoff_utc,
                scan_log=scan_count,
                activity_log=activity_count,
            )

    try:
        rw_conn = sqlite3.connect(
            f"{resolved_path.as_uri()}?mode=rw",
            uri=True,
            isolation_level=None,
        )
    except sqlite3.Error as exc:
        raise RetentionCleanupError(
            "Unable to open database for history cleanup."
        ) from exc

    try:
        rw_conn.execute("PRAGMA busy_timeout=5000")
        rw_conn.execute("BEGIN IMMEDIATE")
        validate_retention_schema(rw_conn)
        cur_scan = rw_conn.execute(
            f"DELETE FROM scan_log WHERE {_SCAN_LOG_OLD_WHERE}",
            (cutoff_utc,),
        )
        scan_deleted = max(cur_scan.rowcount, 0)
        cur_activity = rw_conn.execute(
            f"DELETE FROM activity_log WHERE {_ACTIVITY_LOG_OLD_WHERE}",
            (cutoff_utc,),
        )
        activity_deleted = max(cur_activity.rowcount, 0)
        rw_conn.execute("COMMIT")
    except RetentionCleanupError:
        _rollback_quietly(rw_conn)
        raise
    except sqlite3.Error as exc:
        _rollback_quietly(rw_conn)
        raise RetentionCleanupError(
            "History cleanup failed and was rolled back; no rows were deleted."
        ) from exc
    finally:
        rw_conn.close()

    return RetentionCleanupResult(
        mode="applied",
        retention_days=days,
        cutoff_utc=cutoff_utc,
        scan_log=scan_deleted,
        activity_log=activity_deleted,
    )
