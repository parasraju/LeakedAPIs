import hashlib
import importlib
import json
import re
from pathlib import Path

import pytest

from api.db import ALLOWED_JSON_RECORD_FIELDS, REDACTED_VALUE, Database


@pytest.fixture
def dash_app(tmp_path):
    app_module = importlib.import_module("api.dashboard.app")
    app_module._db = Database(str(tmp_path / "dash.db"))
    app_module._db.initialize()
    app_module._scanner_status.update(running=False, progress="Idle")
    app_module._stop_event = None
    app_module._scan_tokens = None

    yield app_module

    app_module._db.close()


@pytest.fixture
def client(dash_app):
    return dash_app.app.test_client()


def test_index_renders_dashboard(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.content_type


def test_stats_endpoint(client):
    r = client.get("/api/stats")
    assert r.status_code == 200
    data = r.get_json()
    assert data["total"] >= 0


def test_keys_endpoint(client):
    r = client.get("/api/keys")
    assert r.status_code == 200
    assert isinstance(r.get_json(), list)


def test_scan_status_endpoint(client):
    r = client.get("/api/scan/status")
    assert r.status_code == 200
    assert r.get_json()["running"] is False


def test_scan_start_requires_tokens(client):
    r = client.post("/api/scan/start", json={})
    assert r.status_code == 400


def test_scan_start_rejects_short_tokens(client):
    r = client.post("/api/scan/start", json={"tokens": ["short"]})
    assert r.status_code == 400


def test_revalidate_empty_db(client):
    r = client.post("/api/keys/revalidate")
    assert r.status_code == 200
    assert r.get_json() == {"rechecked": 0}


def test_report_key_requires_fields(client):
    r = client.post("/api/keys/report", json={})
    assert r.status_code == 400


def test_report_key_rejects_path_traversal(client):
    r = client.post(
        "/api/keys/report",
        json={"owner": "..", "repo": "evil", "key": "k", "token": "t"},
    )
    assert r.status_code == 400


def test_revalidate_skips_redacted_records_without_validator_calls_or_changes(
    dash_app, client, monkeypatch
):
    import api.validators as validators_mod

    db = dash_app._db
    marker_one = "DEMO_RECHECK_MARKER_ONE_111"
    marker_two = "SYNTH_RECHECK_MARKER_TWO_222"
    db.add_key(marker_one, "ServiceOne", True, repo="acme/one", owner="acme", path=".env")
    db.add_key(marker_two, "ServiceTwo", False, repo="acme/two", owner="acme", path="app.py")
    # Also insert a blank/whitespace row directly to verify non-revalidatable edge case.
    db._conn.execute(
        "INSERT INTO keys (record_id, key, service, repo, valid) VALUES (?, ?, ?, ?, ?)",
        ("rec_00000000000000000000000000000001", "   ", "ServiceOne", "acme/blank", 0),
    )
    db._conn.commit()

    before_keys = [dict(r) for r in db._conn.execute("SELECT * FROM keys ORDER BY id").fetchall()]
    before_blocked = [
        dict(r) for r in db._conn.execute("SELECT * FROM blocked_keys ORDER BY record_id").fetchall()
    ]

    calls = []

    def fail_if_called(val):
        calls.append(val)
        raise AssertionError("Validator must not be called for redacted or blank records")

    monkeypatch.setitem(validators_mod.VALIDATORS, "ServiceOne", fail_if_called)
    monkeypatch.setitem(validators_mod.VALIDATORS, "ServiceTwo", fail_if_called)

    r = client.post("/api/keys/revalidate")
    assert r.status_code == 200
    data = r.get_json()
    assert data["rechecked"] == 0
    assert data["skipped_redacted"] == 3
    assert "cannot be revalidated" in data["message"].lower()
    assert calls == []

    after_keys = [dict(r) for r in db._conn.execute("SELECT * FROM keys ORDER BY id").fetchall()]
    after_blocked = [
        dict(r) for r in db._conn.execute("SELECT * FROM blocked_keys ORDER BY record_id").fetchall()
    ]
    assert after_keys == before_keys
    assert after_blocked == before_blocked

    activity_messages = [a["message"] for a in db.get_activity(limit=20)]
    assert any("cannot be revalidated" in m.lower() for m in activity_messages)
    assert all(marker_one not in m and marker_two not in m for m in activity_messages)


def test_revalidate_mixed_batch_skips_only_redacted_and_redacts_activity(
    dash_app, client, monkeypatch
):
    import api.validators as validators_mod

    db = dash_app._db
    marker_redacted = "DEMO_MIXED_REDACTED_333"
    marker_raw = "SYNTH_MIXED_RAW_444"
    db.add_key(marker_redacted, "ServiceMix", False, repo="acme/redacted", path=".env")
    # Simulate a legacy-style unredacted row in the same DB to verify mixed handling.
    db._conn.execute(
        "INSERT INTO keys (record_id, key, service, repo, valid) VALUES (?, ?, ?, ?, ?)",
        ("rec_00000000000000000000000000000002", marker_raw, "ServiceMix", "acme/raw", 0),
    )
    db._conn.commit()

    seen = []

    def fake_validator(val):
        seen.append(val)
        return True

    monkeypatch.setitem(validators_mod.VALIDATORS, "ServiceMix", fake_validator)

    r = client.post("/api/keys/revalidate")
    assert r.status_code == 200
    data = r.get_json()
    assert data["rechecked"] == 1
    assert data["skipped_redacted"] == 1
    assert "cannot be revalidated" in data["message"].lower()
    assert seen == [marker_raw]

    activity_messages = [a["message"] for a in db.get_activity(limit=20)]
    assert all(marker_raw not in m and marker_raw[:12] not in m for m in activity_messages)
    assert all(marker_redacted not in m for m in activity_messages)
    assert any(REDACTED_VALUE in m and "re-check" in m.lower() for m in activity_messages)


def test_consecutive_dashboard_scans_use_fresh_output_and_keep_legacy_json(
    dash_app, tmp_path, monkeypatch
):
    import ApiInstructor

    legacy_marker = "DEMO_LEGACY_DASH_JSON_555"
    scan_markers = ["SYNTH_SCAN_ONE_MARKER_666", "TEST_SCAN_TWO_MARKER_777"]
    rec_id_re = re.compile(r"^rec_[0-9a-f]{32}$")

    legacy_file = tmp_path / "found_keys.json"
    legacy_file.write_text(
        json.dumps([{"key": legacy_marker, "type": "OpenAI", "valid": True}]),
        encoding="utf-8",
    )
    before_legacy_hash = hashlib.sha256(legacy_file.read_bytes()).hexdigest()

    class DummyRateResponse:
        status_code = 200

        def json(self):
            return {"resources": {"core": {"remaining": 100, "limit": 100}, "search": {"remaining": 30, "limit": 30}}}

    monkeypatch.setattr(dash_app.requests, "get", lambda *a, **kw: DummyRateResponse())

    created_paths = []
    scan_counter = {"idx": 0}
    orig_init = ApiInstructor.Scanner.__init__

    def tracked_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        created_paths.append(Path(self.result_file))

    def fake_run(self):
        idx = scan_counter["idx"]
        scan_counter["idx"] += 1
        marker = scan_markers[idx]
        entries = [
            {
                "key": marker,
                "type": "ServiceScan",
                "valid": True,
                "repo": f"acme/scan-{idx}",
                "owner": "acme",
                "path": "cfg.env",
                "file_url": f"https://github.com/acme/scan-{idx}/blob/main/cfg.env?token={marker}",
                "repo_url": f"https://github.com/acme/scan-{idx}",
            }
        ]
        self.save_results(entries)
        # Repeat save within the same scan must also succeed on the owned fresh file.
        self.save_results(entries)

    monkeypatch.setattr(ApiInstructor.Scanner, "__init__", tracked_init)
    monkeypatch.setattr(ApiInstructor.Scanner, "run", fake_run)

    for _ in range(2):
        dash_app._start_scan(["fake-token-1234567890"], max_pages=1)
        dash_app._scanner_thread.join(timeout=5)
        if dash_app._stop_event:
            dash_app._stop_event.set()
        assert not dash_app._scanner_thread.is_alive()
        assert dash_app._scanner_status["running"] is False
        assert dash_app._scanner_status["progress"] == "Idle"

    assert len(created_paths) == 2
    assert created_paths[0] != created_paths[1]
    assert all(p != legacy_file for p in created_paths)
    assert all(p.parent == tmp_path and p.exists() for p in created_paths)

    allowed_keys = set(ALLOWED_JSON_RECORD_FIELDS) | {"record_id", "key"}
    for path, marker in zip(created_paths, scan_markers):
        raw_bytes = path.read_bytes()
        assert marker.encode() not in raw_bytes
        assert legacy_marker.encode() not in raw_bytes
        payload = json.loads(raw_bytes.decode("utf-8"))
        assert len(payload) == 1
        assert set(payload[0].keys()) <= allowed_keys
        assert payload[0]["key"] == REDACTED_VALUE
        assert rec_id_re.match(payload[0]["record_id"])

    assert hashlib.sha256(legacy_file.read_bytes()).hexdigest() == before_legacy_hash
    activity_messages = [a["message"] for a in dash_app._db.get_activity(limit=20)]
    assert all("crashed" not in m.lower() and "error" not in m.lower() for m in activity_messages)
