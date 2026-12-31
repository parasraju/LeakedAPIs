import importlib

import pytest

from api.db import Database


@pytest.fixture
def client(tmp_path):
    app_module = importlib.import_module("api.dashboard.app")
    app_module._db = Database(str(tmp_path / "dash.db"))
    app_module._db.initialize()
    app_module._scanner_status.update(running=False, progress="Idle")
    app_module._stop_event = None
    app_module._scan_tokens = None

    yield app_module.app.test_client()

    app_module._db.close()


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


def test_keys_and_activity_redact_raw_credential_values(client):
    app_module = importlib.import_module("api.dashboard.app")
    marker = "DEMO_ONLY_NOT_A_KEY_999"
    app_module._db.add_key(
        key=marker,
        service="openai",
        valid=False,
        file_url="https://example.com/file.py",
        repo="owner/demo",
        owner="owner",
        repo_url="https://example.com/owner/demo",
        path="file.py",
    )

    keys_resp = client.get("/api/keys")
    assert keys_resp.status_code == 200
    assert marker not in keys_resp.get_data(as_text=True)
    rows = keys_resp.get_json()
    assert len(rows) == 1
    assert rows[0]["service"] == "openai"
    assert rows[0]["repo"] == "owner/demo"
    assert "••••••••" in rows[0]["key"]

    reval_resp = client.post("/api/keys/revalidate")
    assert reval_resp.status_code == 200

    act_resp = client.get("/api/activity")
    assert act_resp.status_code == 200
    assert marker not in act_resp.get_data(as_text=True)


def test_dashboard_html_has_no_raw_key_copy_or_reveal_controls(client):
    r = client.get("/")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert "navigator.clipboard.writeText('${k.key}')" not in html
