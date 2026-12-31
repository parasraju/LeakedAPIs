"""Opt-in retention cleanup for local ``scan_log`` and ``activity_log`` history."""

from __future__ import annotations

import logging
import sqlite3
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
    cutoff = now_utc - timedelta(days=days)
    if cutoff.microsecond == 0:
        return cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    return cutoff.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _resolve_existing_db_file(db_path: str | Path) -> Path:
    if db_path is None or not str(db_path).strip():
        raise ValueError("An explicit database path is required.")
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError("Database file does not exist.")
    if not path.is_file():
        raise ValueError("Database path must point to an existing file.")
    return path.resolve()


def _open_readonly(resolved_path: Path) -> sqlite3.Connection:
    # Avoid creating -wal/-shm sidecars when inspecting a cleanly closed WAL database.
    has_sidecar = (
        Path(f"{resolved_path}-wal").exists() or Path(f"{resolved_path}-journal").exists()
    )
    if has_sidecar:
        uri = f"{resolved_path.as_uri()}?mode=ro"
    else:
        uri = f"{resolved_path.as_uri()}?mode=ro&immutable=1"

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.execute("PRAGMA query_only=ON")
        return conn
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        raise RetentionCleanupError("Unable to open database in read-only mode.") from exc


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

    ro_conn = _open_readonly(resolved_path)
    try:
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
    finally:
        ro_conn.close()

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
