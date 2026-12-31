"""Manual one-off migration of legacy ``found_keys.json`` into minimized SQLite records."""

import json
import logging
import sqlite3
from pathlib import Path

from api.db import (
    REDACTED_VALUE,
    ensure_minimized_schema_compatible,
    generate_record_id,
    is_redacted_value,
    sanitize_text,
    sanitize_url,
)

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL UNIQUE,
    key TEXT NOT NULL DEFAULT '[REDACTED]',
    service TEXT NOT NULL, file_url TEXT, repo TEXT, owner TEXT,
    repo_url TEXT, path TEXT, valid INTEGER NOT NULL DEFAULT 0,
    checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scan_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, query TEXT, page INTEGER,
    items_returned INTEGER DEFAULT 0, keys_found INTEGER DEFAULT 0,
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS activity_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, message TEXT,
    level TEXT DEFAULT 'info', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
"""


def migrate(db_path: str = "found_keys.db", json_path: str = "found_keys.json") -> None:
    db = sqlite3.connect(db_path)
    try:
        ensure_minimized_schema_compatible(db)
        with db:
            db.executescript(SCHEMA)

        json_file = Path(json_path)
        if not json_file.exists():
            logger.info("No %s found - starting fresh", json_path)
            return
        with open(json_file, encoding="utf-8") as f:
            data = json.load(f)

        all_secrets = tuple(
            {
                key_val
                for entry in data
                if isinstance(entry, dict)
                for key_val in (entry.get("key"),)
                if isinstance(key_val, str) and key_val.strip() and not is_redacted_value(key_val)
            }
        )

        count = 0
        with db:
            for entry in data:
                record_id = generate_record_id()
                raw_service = entry.get("type")
                raw_file_url = entry.get("file_url")
                raw_repo = entry.get("repo")
                raw_owner = entry.get("owner")
                raw_repo_url = entry.get("repo_url")
                raw_path = entry.get("path")
                safe_service = sanitize_text(
                    raw_service if isinstance(raw_service, str) and raw_service else "?",
                    all_secrets,
                )
                safe_file_url = sanitize_text(
                    sanitize_url(raw_file_url if isinstance(raw_file_url, str) else ""),
                    all_secrets,
                )
                safe_repo = sanitize_text(
                    raw_repo if isinstance(raw_repo, str) else "", all_secrets
                )
                safe_owner = sanitize_text(
                    raw_owner if isinstance(raw_owner, str) else "", all_secrets
                )
                safe_repo_url = sanitize_text(
                    sanitize_url(raw_repo_url if isinstance(raw_repo_url, str) else ""),
                    all_secrets,
                )
                safe_path = sanitize_text(
                    raw_path if isinstance(raw_path, str) else "", all_secrets
                )
                try:
                    db.execute(
                        """INSERT OR IGNORE INTO keys
                        (record_id, key, service, file_url, repo, owner, repo_url, path, valid)
                        VALUES (?,?,?,?,?,?,?,?,?)""",
                        (
                            record_id,
                            REDACTED_VALUE,
                            safe_service,
                            safe_file_url,
                            safe_repo,
                            safe_owner,
                            safe_repo_url,
                            safe_path,
                            1 if entry.get("valid") else 0,
                        ),
                    )
                except sqlite3.Error as e:
                    logger.warning("Skipping malformed entry %s: %s", REDACTED_VALUE, e)
                    continue
                count += 1
            db.execute(
                "INSERT INTO activity_log (message, level) VALUES (?, ?)",
                (f"Migrated {count} keys from {json_path}", "info"),
            )
        logger.info("Migrated %d keys", count)
    finally:
        db.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    migrate()
