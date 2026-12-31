# Security and responsible disclosure

## Safe testing

Only use material you own or have explicit permission to assess. Keep test examples fictional and nonfunctional. Do not validate, use, collect, or distribute real third-party credentials.

## Report a vulnerability

If a report could reveal secrets or other private data, do not open a public issue or PR with that information. Use GitHub's private vulnerability reporting option **if it is available** under this repository's Security tab, or contact the repository owner through a verified private channel. Share only the minimum necessary, redacted information. Never attach actual credentials, logs, credential databases, or screenshots displaying sensitive values.

A safe example: "A synthetic placeholder `DEMO_ONLY_NOT_A_KEY` was visible in a test report where a redacted value was expected."

## If you accidentally expose a real credential

Stop testing. If you own the credential, revoke or rotate it with its issuer and review your own account logs. If it belongs to another person, notify the owner or issuer privately without attempting to use or test it. Removing a secret from a file or commit does not make the credential safe again.

## Local data minimization and legacy cleanup

New local records created by `Database` (`api/db.py`), `Scanner.save_results` (`ApiInstructor.py`), and manual `migrate.py` runs use a minimized format:

- Each row in `keys` and each entry written by `Scanner.save_results()` is assigned a freshly generated, opaque `record_id` (`rec_<uuid4 hex>`) that is **not** derived from any credential value. Any imported or external `record_id` is ignored. The `UNIQUE` constraint is on `record_id`, not `key`, so multiple redacted records with overlapping metadata can coexist without colliding.
- JSON output written by `Scanner.save_results()` uses an explicit allowlist (`type`, `valid`, `file_url`, `repo`, `owner`, `repo_url`, `path`) plus internally generated `record_id` and fixed `"key": "[REDACTED]"`; arbitrary extra fields are dropped without mutating caller objects.
- The `key` column and JSON `"key"` field store only the fixed placeholder `[REDACTED]`. Raw credentials are kept only in memory when needed for an active run's deduplication, blocking, or validation, and are never persisted to SQLite tables, sidecars (`-wal`, `-shm`, `-journal`), JSON outputs, or local logs.
- Non-sensitive metadata is preserved: `service`/`type`, `owner`, `repo`, `path`, URLs with sensitive query parameters and embedded secret path segments redacted, `valid`, `severity`, `cluster_id` (derived only from sanitized `service`/`repo`/`path`), `content_hash`, and timestamps. Allowed string fields are also scrubbed of any known raw secret value before persistence.
- Local `activity_log`, `scan_log`, and `scan_progress` writes are scrubbed before persistence so known secrets, preview snippets, credential assignments, and sensitive URL query parameters are replaced with `[REDACTED]`.

The optional `prune-history` CLI command performs ordinary SQLite row deletion on `scan_log` and `activity_log` only (defaulting to a read-only preview and requiring `--apply` to delete). It refuses missing files and unsupported legacy schemas without creating or modifying files, and is not a substitute for credential revocation, secure disk erasure, or manual legacy file cleanup.

### Compatibility with legacy local data

Older databases used `key TEXT NOT NULL UNIQUE` and could retain raw credential values in `keys`, `blocked_keys`, or `activity_log`, and older `found_keys.json` files retained raw `"key"` values.

- This project does **not** automatically read, load, export, transform, overwrite, or delete existing user databases or JSON files.
- `Scanner` does not automatically load pre-existing `found_keys.json` files into memory during initialization or scanning, and `Scanner.save_results()` raises a `RuntimeError` rather than overwriting a pre-existing output file it did not create.
- Point new runs at a fresh database path (for example `--output found_keys_minimized.db`) and a fresh JSON path. Calling `Database.initialize()` or `migrate.py` on a legacy database whose `keys` table lacks `record_id` raises a `RuntimeError` without reading rows, altering the schema, or creating `-wal`/`-shm` sidecar files.
- In-memory deduplication/blocking (`key_exists`, `is_blocked`) applies to the current process only; restarting starts with an empty in-memory set rather than persisting raw secrets on disk.
- Manual JSON import requires an empty destination database. Retrying a completed import against the same destination leaves its records unchanged.

### Safe, owner-controlled manual cleanup

If you own legacy local files created by an older version:

1. Stop any running scanner or dashboard process so SQLite closes its sidecar files cleanly.
2. Decide whether you need a private, offline backup before removing anything (never commit or upload backups, logs, or databases).
3. Explicitly inspect only the paths you own — typically `found_keys.db`, `found_keys.db-wal`, `found_keys.db-shm`, `found_keys.db-journal`, and `found_keys.json`.
4. Choose whether to archive them offline, delete them, or move them aside and start fresh with a new minimized database path.
5. Remember that deleting local files does not protect an actually exposed credential — revoke or rotate any real credential with its issuer.
