"""Offline tests for the synthetic, read-only dashboard demo."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

import demo_dashboard

SCRIPT = Path(demo_dashboard.__file__).resolve()
CANARY = "DEMO_ONLY_CANARY_VALUE"

# Runs the real entry point in a fresh interpreter. An audit hook fails any read of
# the working directory, any file write, any subprocess and any outbound connection.
HARNESS = r"""
import http.client, json, os, runpy, sys, threading, time

sys.dont_write_bytecode = True
script, port = sys.argv[1], int(sys.argv[2])
workdir = os.path.realpath(os.getcwd())
violations = []


def audit(event, args):
    problem = None
    if event == "open" and isinstance(args[0], (str, bytes)):
        path = os.path.realpath(os.fsdecode(args[0]))
        writing = bool((args[2] or 0) & (os.O_WRONLY | os.O_RDWR))
        if path.startswith(workdir + os.sep):
            problem = "opened " + path
        elif writing and path != os.path.realpath(os.devnull):
            problem = "wrote " + path
    elif event == "socket.connect" and tuple(args[1][:2]) != ("127.0.0.1", port):
        problem = "connected to %r" % (args[1],)
    elif event in ("sqlite3.connect", "subprocess.Popen", "os.system"):
        problem = event
    if problem:
        violations.append(problem)
        raise RuntimeError(problem)


def probe():
    results = {}
    try:
        for name, method, path in [
            ("populated", "GET", "/"),
            ("error", "GET", "/?state=error"),
            ("post", "POST", "/api/scan/start"),
        ]:
            for _ in range(100):
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(method, path)
                    break
                except OSError:
                    time.sleep(0.05)
            response = conn.getresponse()
            results[name] = [response.status, response.read().decode()]
        results["app_modules"] = sorted(
            m for m in sys.modules
            if m.split(".")[0] in ("api", "ApiInstructor", "dashboard", "requests", "sqlite3")
        )
    finally:
        results["violations"] = violations
        print(json.dumps(results), flush=True)
        os._exit(0)


sys.addaudithook(audit)
threading.Thread(target=probe, daemon=True).start()
sys.argv = [script, "--port", str(port)]
runpy.run_path(script, run_name="__main__")
"""


@pytest.fixture
def client():
    return demo_dashboard.app.test_client()


def _free_port():
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_real_entry_point_is_isolated(tmp_path, monkeypatch):
    decoys = {
        ".env": f"GITHUB_TOKEN={CANARY}\n",
        ".flaskenv": "FLASK_DEBUG=1\n",
        "found_keys.db": CANARY,
        "found_keys.json": json.dumps([{"key": CANARY}]),
    }
    for name, content in decoys.items():
        (tmp_path / name).write_text(content)
    for name in ("GITHUB_TOKEN", "OPENAI_API_KEY"):
        monkeypatch.setenv(name, CANARY)

    done = subprocess.run(
        [sys.executable, "-c", HARNESS, str(SCRIPT), str(_free_port())],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert done.stdout, done.stderr
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["violations"] == []
    assert result["app_modules"] == []
    assert result["populated"][0] == 200
    assert result["error"][0] == 200
    assert result["post"][0] == 404
    assert CANARY not in done.stdout + done.stderr
    assert {p.name: p.read_text() for p in tmp_path.iterdir()} == decoys


@pytest.mark.parametrize("state", ["populated", "empty", "stale", "error"])
def test_every_state_is_labelled_as_a_demo(client, state):
    response = client.get(f"/?state={state}")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert demo_dashboard.BANNER in page
    assert demo_dashboard.STATES[state][0] in page
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert "<script" not in page
    assert "<form" not in page
    assert "http://" not in page and "https://" not in page


def test_populated_and_stale_show_only_redacted_keys(client):
    for state in ("populated", "stale"):
        page = client.get(f"/?state={state}").get_data(as_text=True)
        assert page.count(f"<td>{demo_dashboard.REDACTED}</td>") == 3
    assert all(row["key"] == demo_dashboard.REDACTED for row in demo_dashboard.FIXTURE_KEYS)


def test_empty_and_error_states_show_no_records(client):
    for state in ("empty", "error"):
        page = client.get(f"/?state={state}").get_data(as_text=True)
        assert "<table" not in page
        assert "Total: 0" in page


def test_output_is_deterministic_and_state_does_not_stick(client):
    first = client.get("/").data
    client.get("/?state=error")
    assert client.get("/").data == first


def test_unknown_state_is_rejected(client):
    assert client.get("/?state=other").status_code == 404


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_mutating_requests_are_rejected(client, method):
    assert getattr(client, method)("/").status_code == 405


@pytest.mark.parametrize(
    "path",
    [
        "/api/scan/start",
        "/api/keys",
        "/api/keys/revalidate",
        "/api/keys/clear-invalid",
        "/api/keys/report",
        "/api/models/discover",
        "/static/style.css",
    ],
)
def test_production_routes_do_not_exist(client, path):
    assert client.post(path).status_code == 404
    assert client.get(path).status_code == 404


@pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "abc"])
def test_main_rejects_invalid_port(bad_port):
    with pytest.raises(SystemExit) as exc_info:
        demo_dashboard.main(["--port", bad_port])
    assert exc_info.value.code == 2
