import hashlib
import importlib
import json

import pytest

from api.dashboard.redaction import REDACTED_PLACEHOLDER
from api.db import Database


SYNTH_ALPHA = "DEMO_ONLY_ALPHA_MARKER_111"
SYNTH_BETA = "SYNTH_FICTIONAL_BETA_222"
SYNTH_SHORT = "FAKE77"
SYNTH_TOKEN = "DEMO_ONLY_GH_TOKEN_333"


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


def test_keys_endpoint_redacts_sensitive_values_and_preserves_metadata(dash_app, client):
    db = dash_app._db
    db.add_key(
        key=SYNTH_ALPHA,
        service="ServiceOne",
        valid=True,
        file_url="https://github.com/acme/demo-a/blob/main/config.py",
        repo="acme/demo-a",
        owner="acme",
        repo_url="https://github.com/acme/demo-a",
        path="config.py",
    )
    db.add_key(
        key=SYNTH_BETA,
        service="ServiceTwo",
        valid=False,
        file_url="https://github.com/acme/demo-b/blob/main/settings.py",
        repo="acme/demo-b",
        owner="acme",
        repo_url="https://github.com/acme/demo-b",
        path="settings.py",
    )
    db.add_key(
        key="",
        service="ServiceEmpty",
        valid=False,
        repo="acme/demo-empty",
        owner="acme",
        path="empty.env",
    )
    db.add_key(
        key=REDACTED_PLACEHOLDER,
        service="ServiceAlreadyRedacted",
        valid=False,
        repo="acme/demo-redacted",
        owner="acme",
        path="redacted.env",
    )

    r = client.get("/api/keys")
    assert r.status_code == 200
    raw_bytes = r.data
    assert SYNTH_ALPHA.encode() not in raw_bytes
    assert SYNTH_BETA.encode() not in raw_bytes
    assert SYNTH_ALPHA[:12].encode() not in raw_bytes
    assert SYNTH_BETA[:12].encode() not in raw_bytes

    items = r.get_json()
    by_service = {item["service"]: item for item in items}
    assert by_service["ServiceOne"]["key"] == REDACTED_PLACEHOLDER
    assert by_service["ServiceOne"]["repo"] == "acme/demo-a"
    assert by_service["ServiceOne"]["owner"] == "acme"
    assert by_service["ServiceOne"]["path"] == "config.py"
    assert by_service["ServiceOne"]["valid"] == 1
    assert by_service["ServiceOne"]["last_seen"]
    assert by_service["ServiceTwo"]["key"] == REDACTED_PLACEHOLDER
    assert by_service["ServiceTwo"]["repo"] == "acme/demo-b"
    assert by_service["ServiceEmpty"]["key"] == ""
    assert by_service["ServiceAlreadyRedacted"]["key"] == REDACTED_PLACEHOLDER


def test_activity_and_stats_redact_raw_and_preview_values(dash_app, client):
    db = dash_app._db
    db.add_key(
        key=SYNTH_ALPHA,
        service="ServiceOne",
        valid=True,
        repo="acme/demo-a",
        owner="acme",
        path="config.py",
    )
    db.add_activity(f"VALID ServiceOne key: {SYNTH_ALPHA[:12]}...{SYNTH_ALPHA[-6:]} in acme/demo-a", "success")
    db.add_activity(f"ServiceOne: Valid (re-check) {SYNTH_ALPHA[:12]}...", "info")
    db.add_activity(f"Legacy entry with raw {SYNTH_ALPHA} and token={SYNTH_BETA}", "warning")
    db.add_activity("Re-checked 1 keys", "info")

    for endpoint in ("/api/activity", "/api/stats"):
        r = client.get(endpoint)
        assert r.status_code == 200
        body = r.get_data(as_text=True)
        assert SYNTH_ALPHA not in body
        assert SYNTH_BETA not in body
        assert SYNTH_ALPHA[:12] not in body
        assert REDACTED_PLACEHOLDER in body
        assert "acme/demo-a" in body
        assert "Re-checked 1 keys" in body

    stats = client.get("/api/stats").get_json()
    assert stats["total"] == 1
    assert stats["valid"] == 1
    assert stats["invalid"] == 0
    assert stats["services"] == [{"service": "ServiceOne", "cnt": 1}]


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


def test_revalidate_redacts_activity_and_warning_log(dash_app, client, monkeypatch, caplog):
    import api.validators as validators_mod

    seen = []

    def fake_validator(k):
        seen.append(k)
        return True

    monkeypatch.setitem(validators_mod.VALIDATORS, "ServiceKnown", fake_validator)
    monkeypatch.delitem(validators_mod.VALIDATORS, "ServiceUnknown", raising=False)

    dash_app._db.add_key(key=SYNTH_ALPHA, service="ServiceKnown", valid=False, repo="acme/demo-a")
    dash_app._db.add_key(key=SYNTH_SHORT, service="ServiceUnknown", valid=False, repo="acme/demo-b")

    with caplog.at_level("WARNING"):
        r = client.post("/api/keys/revalidate")

    assert r.status_code == 200
    assert r.get_json() == {"rechecked": 1}
    assert seen == [SYNTH_ALPHA]
    assert SYNTH_SHORT not in caplog.text
    assert REDACTED_PLACEHOLDER in caplog.text

    activity = client.get("/api/activity").get_data(as_text=True)
    assert SYNTH_ALPHA not in activity
    assert SYNTH_ALPHA[:12] not in activity
    assert SYNTH_SHORT not in activity
    assert REDACTED_PLACEHOLDER in activity
    assert "ServiceKnown" in activity


def test_report_key_requires_fields(client):
    r = client.post("/api/keys/report", json={})
    assert r.status_code == 400


def test_report_key_rejects_path_traversal(client):
    r = client.post(
        "/api/keys/report",
        json={"owner": "..", "repo": "evil", "key": "k", "token": "t"},
    )
    assert r.status_code == 400


def test_report_key_redacts_issue_body_and_error_text(dash_app, client, monkeypatch):
    captured = {}

    class DummyResponse:
        def __init__(self, status_code, payload=None, text=""):
            self.status_code = status_code
            self._payload = payload or {}
            self.text = text

        def json(self):
            return self._payload

    def fake_post(url, headers=None, json=None, timeout=15):
        captured["url"] = url
        captured["json"] = json
        return DummyResponse(201, {"html_url": "https://github.com/acme/demo/issues/7"})

    monkeypatch.setattr(dash_app.requests, "post", fake_post)

    r = client.post(
        "/api/keys/report",
        json={
            "owner": "acme",
            "repo": "demo",
            "key": SYNTH_SHORT,
            "service": "ServiceDemo",
            "file_url": f"https://github.com/acme/demo/blob/main/a.py?token={SYNTH_TOKEN}",
            "path": "a.py",
            "token": SYNTH_TOKEN,
        },
    )
    assert r.status_code == 200
    issue_body = captured["json"]["body"]
    assert SYNTH_SHORT not in issue_body
    assert SYNTH_TOKEN not in issue_body
    assert REDACTED_PLACEHOLDER in issue_body
    assert "ServiceDemo" in issue_body
    assert "a.py" in issue_body

    def fake_post_error(url, headers=None, json=None, timeout=15):
        return DummyResponse(500, text=f"bad key={SYNTH_ALPHA} token={SYNTH_TOKEN}")

    monkeypatch.setattr(dash_app.requests, "post", fake_post_error)
    r_err = client.post(
        "/api/keys/report",
        json={
            "owner": "acme",
            "repo": "demo",
            "key": SYNTH_ALPHA,
            "service": "ServiceDemo",
            "path": "a.py",
            "token": SYNTH_TOKEN,
        },
    )
    assert r_err.status_code == 500
    err_body = r_err.get_data(as_text=True)
    assert SYNTH_ALPHA not in err_body
    assert SYNTH_TOKEN not in err_body
    assert REDACTED_PLACEHOLDER in err_body


def test_keys_endpoint_with_legacy_fixture_leaves_file_untouched(dash_app, client, tmp_path):
    fixture = tmp_path / "found_keys.json"
    legacy_data = [
        {
            "key": SYNTH_ALPHA,
            "type": "LegacyService",
            "owner": "acme",
            "repo": "acme/legacy",
            "repo_url": "https://github.com/acme/legacy",
            "file_url": "https://github.com/acme/legacy/blob/main/app.py",
            "path": "app.py",
            "valid": True,
        },
        {
            "key": SYNTH_BETA,
            "type": "LegacyOther",
            "owner": "acme",
            "repo": "acme/legacy-2",
            "path": ".env",
            "valid": False,
        },
    ]
    fixture.write_text(json.dumps(legacy_data, indent=2), encoding="utf-8")
    before_bytes = fixture.read_bytes()
    before_hash = hashlib.sha256(before_bytes).hexdigest()

    for entry in json.loads(fixture.read_text(encoding="utf-8")):
        dash_app._db.add_key(
            key=entry["key"],
            service=entry["type"],
            valid=bool(entry["valid"]),
            file_url=entry.get("file_url", ""),
            repo=entry.get("repo", ""),
            owner=entry.get("owner", ""),
            repo_url=entry.get("repo_url", ""),
            path=entry.get("path", ""),
        )

    r = client.get("/api/keys")
    assert r.status_code == 200
    raw_text = r.get_data(as_text=True)
    assert SYNTH_ALPHA not in raw_text
    assert SYNTH_BETA not in raw_text
    assert REDACTED_PLACEHOLDER in raw_text
    assert "acme/legacy" in raw_text

    assert fixture.read_bytes() == before_bytes
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == before_hash
