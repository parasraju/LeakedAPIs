import hashlib
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

REDACTED_VALUE = "[REDACTED]"

ALLOWED_JSON_RECORD_FIELDS = (
    "type",
    "valid",
    "file_url",
    "repo",
    "owner",
    "repo_url",
    "path",
)

_ALREADY_REDACTED_LITERALS = frozenset({"[redacted]", "<redacted>", "redacted", "not configured"})
_MASK_ONLY_RE = re.compile(r"(?:\*{3,}|•+)")
_VALUE_TOKEN = r"(?:\[REDACTED\]|<REDACTED>|[^\s\"'`,;}\]]+)"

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


def generate_record_id() -> str:
    """Return an opaque, non-sensitive record ID not derived from any secret."""
    return f"rec_{uuid.uuid4().hex}"


def _is_redacted(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if stripped.lower() in _ALREADY_REDACTED_LITERALS:
        return True
    if _MASK_ONLY_RE.fullmatch(stripped):
        return True
    return "••••" in stripped


def _replace_if_raw(prefix: str, value: str, suffix: str = "") -> str:
    if not value or _is_redacted(value):
        return f"{prefix}{value}{suffix}"
    return f"{prefix}{REDACTED_VALUE}{suffix}"


def sanitize_url(url: str) -> str:
    """Redact sensitive query parameter values from a URL while preserving path metadata."""
    if not url or not isinstance(url, str):
        return url
    return _URL_SECRET_PARAM_RE.sub(
        lambda m: _replace_if_raw(m.group(1), m.group(2)),
        url,
    )


def minimize_json_record(entry: dict, known_secrets: tuple[str, ...] = ()) -> dict:
    """Return a new JSON record with only allowlisted metadata, a fresh ID, and redacted key."""
    key_val = entry.get("key")
    combined = [
        s
        for s in known_secrets
        if isinstance(s, str) and s.strip() and not _is_redacted(s)
    ]
    if isinstance(key_val, str) and key_val.strip() and not _is_redacted(key_val):
        combined.append(key_val)
    secrets = tuple(combined)
    minimized: dict = {
        "record_id": generate_record_id(),
        "key": REDACTED_VALUE,
    }
    for field in ALLOWED_JSON_RECORD_FIELDS:
        if field not in entry:
            continue
        value = entry[field]
        if field == "valid":
            if isinstance(value, bool):
                minimized[field] = value
            continue
        if not isinstance(value, str):
            continue
        if field in ("file_url", "repo_url"):
            value = sanitize_url(value)
        minimized[field] = sanitize_text(value, secrets)
    return minimized


def sanitize_text(text: str, known_secrets: tuple[str, ...] = ()) -> str:
    """Scrub known secret values, previews, and credential assignments from local log text."""
    if not text or not isinstance(text, str):
        return text

    result = text
    for secret in sorted(
        {
            s
            for s in known_secrets
            if isinstance(s, str) and s.strip() and not _is_redacted(s)
        },
        key=len,
        reverse=True,
    ):
        if secret in result:
            result = result.replace(secret, REDACTED_VALUE)
        if len(secret) > 12:
            preview_full = f"{secret[:12]}...{secret[-6:]}"
            if preview_full in result:
                result = result.replace(preview_full, REDACTED_VALUE)
            preview_head = f"{secret[:12]}..."
            if preview_head in result:
                result = result.replace(preview_head, REDACTED_VALUE)

    result = _URL_SECRET_PARAM_RE.sub(
        lambda m: _replace_if_raw(m.group(1), m.group(2)),
        result,
    )
    result = _RECHECK_PREVIEW_RE.sub(
        lambda m: _replace_if_raw(m.group(1), m.group(2)),
        result,
    )
    result = _ASSIGNMENT_RE.sub(
        lambda m: _replace_if_raw(f"{m.group(1)}{m.group(2)}", m.group(3), m.group(4)),
        result,
    )
    result = _AUTH_SCHEME_RE.sub(
        lambda m: _replace_if_raw(m.group(1), m.group(2)),
        result,
    )
    return result


def is_redacted_value(value: str) -> bool:
    """Return True when ``value`` is already a recognized redaction placeholder."""
    return _is_redacted(value)


def ensure_minimized_schema_compatible(conn: sqlite3.Connection) -> None:
    """Fail fast without mutating a legacy ``keys`` table that lacks ``record_id``."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='keys'"
    ).fetchone()
    if row is None:
        return
    columns = {col[1] for col in conn.execute("PRAGMA table_info(keys)").fetchall()}
    if "record_id" not in columns:
        raise RuntimeError(
            "Legacy database schema detected ('keys' table lacks 'record_id'). "
            "Use a fresh database path instead of opening or migrating into a legacy file; "
            "see SECURITY.md for owner-controlled manual cleanup steps."
        )


class Database:
    def __init__(self, db_path: str = "found_keys.db"):
        self.db_path = Path(db_path)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._lock = threading.Lock()
        # In-memory-only deduplication/block tracking; raw secrets are never written to disk.
        self._seen_keys: dict[str, str] = {}
        self._blocked_keys: set[str] = set()
        self._known_secrets: set[str] = set()

    def initialize(self):
        with self._lock:
            # Check metadata only BEFORE enabling WAL or running DDL so legacy DBs stay untouched.
            ensure_minimized_schema_compatible(self._conn)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS keys (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id   TEXT NOT NULL UNIQUE,
                key         TEXT NOT NULL DEFAULT '[REDACTED]',
                service     TEXT NOT NULL,
                file_url    TEXT,
                repo        TEXT,
                owner       TEXT,
                repo_url    TEXT,
                path        TEXT,
                valid       INTEGER NOT NULL DEFAULT 0,
                checked_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                first_seen  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_seen   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS scan_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                query           TEXT,
                page            INTEGER,
                items_returned  INTEGER DEFAULT 0,
                keys_found      INTEGER DEFAULT 0,
                scanned_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS activity_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                message     TEXT,
                level       TEXT DEFAULT 'info',
                created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_keys_service   ON keys(service);
            CREATE INDEX IF NOT EXISTS idx_keys_valid     ON keys(valid);
            CREATE INDEX IF NOT EXISTS idx_keys_record_id ON keys(record_id);
            CREATE TABLE IF NOT EXISTS scan_progress (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                query_index     INTEGER NOT NULL DEFAULT 0,
                page            INTEGER NOT NULL DEFAULT 1,
                query_text      TEXT,
                updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_activity_time ON activity_log(created_at);
            CREATE TABLE IF NOT EXISTS blocked_keys (
                record_id   TEXT PRIMARY KEY,
                blocked_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            -- severity and cluster for Phase 3/4, add column if missing (idempotent)
            CREATE TABLE IF NOT EXISTS _migrate_check (id INTEGER);
            """)
            self._conn.commit()
            for ddl in (
                "ALTER TABLE keys ADD COLUMN severity TEXT DEFAULT 'low'",
                "ALTER TABLE keys ADD COLUMN cluster_id TEXT",
                "ALTER TABLE keys ADD COLUMN content_hash TEXT",
            ):
                try:
                    self._conn.execute(ddl)
                except sqlite3.OperationalError:
                    # Column already exists.
                    continue
            self._conn.commit()

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return bool(key) and key in self._blocked_keys

    @property
    def known_secrets(self) -> tuple[str, ...]:
        """Return previously seen raw secret values tracked in memory only."""
        with self._lock:
            return tuple(self._known_secrets)

    def _severity(self, service: str, valid: bool, path: str) -> str:
        if not valid:
            return "low"
        critical = {
            "OpenAI",
            "Stripe",
            "AWSKey",
            "GitHub",
            "SlackBot",
            "Pinecone",
            "Supabase",
            "Firebase",
        }
        high = {"Anthropic", "GoogleGemini", "SendGrid", "GitLab", "Cloudflare", "Twilio"}
        pl = path.lower()
        is_env = ".env" in pl or "credentials" in pl or "secret" in pl
        if service in critical and is_env:
            return "critical"
        if service in critical:
            return "high"
        if service in high and is_env:
            return "high"
        return "medium"

    def _cluster_id(self, service: str, repo: str, path: str) -> str:
        # Derive cluster metadata strictly from non-sensitive location/service fields.
        if not (service or repo or path):
            return ""
        return hashlib.sha256(f"{service}:{repo}:{path}".encode()).hexdigest()[:8]

    def add_key(
        self,
        key: str,
        service: str,
        valid: bool,
        file_url: str = "",
        repo: str = "",
        owner: str = "",
        repo_url: str = "",
        path: str = "",
    ) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            trackable = isinstance(key, str) and bool(key.strip()) and not _is_redacted(key)
            if trackable:
                self._known_secrets.add(key)
                if key in self._blocked_keys:
                    return False
                existing_id = self._seen_keys.get(key)
            else:
                existing_id = None

            secrets = tuple(self._known_secrets)
            safe_service = sanitize_text(service, secrets)
            safe_file_url = sanitize_text(sanitize_url(file_url), secrets)
            safe_repo = sanitize_text(repo, secrets)
            safe_owner = sanitize_text(owner, secrets)
            safe_repo_url = sanitize_text(sanitize_url(repo_url), secrets)
            safe_path = sanitize_text(path, secrets)
            severity = self._severity(safe_service, valid, safe_path)
            cluster = self._cluster_id(safe_service, safe_repo, safe_path)
            content_h = (
                hashlib.md5(f"{safe_repo}:{safe_path}".encode()).hexdigest()[:12]
                if safe_repo
                else ""
            )

            if existing_id is not None:
                self._conn.execute(
                    """
                    UPDATE keys
                    SET last_seen=?, checked_at=?, valid=?, severity=?, cluster_id=?,
                        content_hash=?, file_url=?, repo=?, owner=?, repo_url=?, path=?,
                        service=?, key=?
                    WHERE record_id=?
                    """,
                    (
                        now,
                        now,
                        int(valid),
                        severity,
                        cluster,
                        content_h,
                        safe_file_url,
                        safe_repo,
                        safe_owner,
                        safe_repo_url,
                        safe_path,
                        safe_service,
                        REDACTED_VALUE,
                        existing_id,
                    ),
                )
            else:
                record_id = generate_record_id()
                self._conn.execute(
                    """
                    INSERT INTO keys
                    (record_id, key, service, file_url, repo, owner, repo_url, path,
                     valid, severity, cluster_id, content_hash, first_seen, last_seen, checked_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record_id,
                        REDACTED_VALUE,
                        safe_service,
                        safe_file_url,
                        safe_repo,
                        safe_owner,
                        safe_repo_url,
                        safe_path,
                        int(valid),
                        severity,
                        cluster,
                        content_h,
                        now,
                        now,
                        now,
                    ),
                )
                if trackable:
                    self._seen_keys[key] = record_id
            self._conn.commit()
            return True

    def key_exists(self, key: str) -> bool:
        with self._lock:
            return bool(key) and key in self._seen_keys

    def get_keys(
        self, service: str | None = None, valid_only: bool = False, limit: int = 200
    ) -> list[dict]:
        with self._lock:
            sql = "SELECT * FROM keys WHERE 1=1"
            params = []
            if service:
                sql += " AND service=?"
                params.append(service)
            if valid_only:
                sql += " AND valid=1"
            sql += " ORDER BY last_seen DESC LIMIT ?"
            params.append(limit)
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def log_scan(self, query: str, page: int, items_returned: int, keys_found: int):
        with self._lock:
            safe_query = sanitize_text(query, tuple(self._known_secrets))
            self._conn.execute(
                "INSERT INTO scan_log (query, page, items_returned, keys_found) VALUES (?, ?, ?, ?)",
                (safe_query, page, items_returned, keys_found),
            )
            self._conn.commit()

    def add_activity(self, message: str, level: str = "info"):
        with self._lock:
            safe_message = sanitize_text(message, tuple(self._known_secrets))
            self._conn.execute(
                "INSERT INTO activity_log (message, level) VALUES (?, ?)",
                (safe_message, level),
            )
            self._conn.commit()

    def get_activity(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM activity_log ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_stats(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
            valid = self._conn.execute("SELECT COUNT(*) FROM keys WHERE valid=1").fetchone()[0]
            invalid = self._conn.execute("SELECT COUNT(*) FROM keys WHERE valid=0").fetchone()[0]
            services = self._conn.execute(
                "SELECT service, COUNT(*) as cnt FROM keys GROUP BY service ORDER BY cnt DESC"
            ).fetchall()
            recent = self._conn.execute(
                "SELECT * FROM activity_log ORDER BY created_at DESC LIMIT 10"
            ).fetchall()
            return {
                "total": total,
                "valid": valid,
                "invalid": invalid,
                "services": [dict(s) for s in services],
                "recent_activity": [dict(r) for r in recent],
            }

    def save_progress(self, query_index: int, page: int, query_text: str = ""):
        with self._lock:
            safe_query_text = sanitize_text(query_text, tuple(self._known_secrets))
            self._conn.execute("DELETE FROM scan_progress")
            self._conn.execute(
                "INSERT INTO scan_progress (query_index, page, query_text) VALUES (?, ?, ?)",
                (query_index, page, safe_query_text),
            )
            self._conn.commit()

    def load_progress(self):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scan_progress ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row:
                return {
                    "query_index": row["query_index"],
                    "page": row["page"],
                    "query_text": row["query_text"],
                }
            return None

    def clear_progress(self):
        with self._lock:
            self._conn.execute("DELETE FROM scan_progress")
            self._conn.commit()

    def clear_invalid_keys(self) -> int:
        with self._lock:
            rows = self._conn.execute("SELECT record_id FROM keys WHERE valid=0").fetchall()
            record_ids = [r["record_id"] for r in rows if r["record_id"]]
            if record_ids:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO blocked_keys (record_id) VALUES (?)",
                    [(rid,) for rid in record_ids],
                )
                id_set = set(record_ids)
                for raw_key, rid in list(self._seen_keys.items()):
                    if rid in id_set:
                        self._blocked_keys.add(raw_key)
                        del self._seen_keys[raw_key]
            cur = self._conn.execute("DELETE FROM keys WHERE valid=0")
            count = cur.rowcount
            self._conn.commit()
            return count

    def close(self):
        with self._lock:
            self._seen_keys.clear()
            self._blocked_keys.clear()
            self._known_secrets.clear()
            self._conn.close()
