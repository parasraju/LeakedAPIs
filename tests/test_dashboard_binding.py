"""Offline unit tests for the loopback-only dashboard binding boundary."""

from __future__ import annotations

import importlib
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def dash_module():
    return importlib.import_module("api.dashboard.app")


@pytest.mark.parametrize(
    ("raw_host", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.2", "127.0.0.2"),
        ("::1", "::1"),
        ("[::1]", "::1"),
        ("localhost", "127.0.0.1"),
        ("LOCALHOST", "127.0.0.1"),
        ("localhost.", "127.0.0.1"),
    ],
)
def test_start_dashboard_allows_loopback_hosts(dash_module, raw_host: str, expected: str) -> None:
    fake_db = MagicMock()
    with patch.object(dash_module.app, "run") as mock_run:
        dash_module.start_dashboard(fake_db, host=raw_host, port=5055, tokens=None)
    mock_run.assert_called_once_with(host=expected, port=5055, debug=False, use_reloader=False)


def test_start_dashboard_defaults_to_ipv4_loopback(dash_module) -> None:
    fake_db = MagicMock()
    with patch.object(dash_module.app, "run") as mock_run:
        dash_module.start_dashboard(fake_db)
    mock_run.assert_called_once_with(host="127.0.0.1", port=5000, debug=False, use_reloader=False)


@pytest.mark.parametrize(
    "bad_host",
    [
        "0.0.0.0",
        "::",
        "[::]",
        "*",
        "192.0.2.1",
        "10.0.0.1",
        "example.com",
        "127.0.0.1:5000",
        "::1%eth0",
        "[::1%eth0]",
        "::ffff:127.0.0.1",
        "[::ffff:127.0.0.1]",
        "",
        "   ",
        None,
    ],
)
def test_start_dashboard_rejects_non_loopback_hosts_before_startup(dash_module, bad_host) -> None:
    fake_db = MagicMock()
    with (
        patch.object(dash_module.app, "run") as mock_run,
        patch.object(dash_module, "_start_scan") as mock_scan,
    ):
        with pytest.raises(ValueError, match="loopback"):
            dash_module.start_dashboard(fake_db, host=bad_host, port=5000, tokens=["DEMO_ONLY_NOT_A_KEY"])
    mock_run.assert_not_called()
    mock_scan.assert_not_called()


def test_cli_dashboard_rejects_invalid_host_before_db_and_scanner() -> None:
    cli = importlib.import_module("api.cli")
    bad_host = "192.0.2.99"
    with (
        patch("sys.argv", ["api-instructor", "dashboard", "--host", bad_host, "--tokens", "DEMO_ONLY_NOT_A_KEY"]),
        patch.object(cli, "Database") as mock_db,
        patch("threading.Thread") as mock_thread,
        patch("api.dashboard.app.start_dashboard") as mock_start,
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli.main()
    message = str(exc_info.value)
    assert "loopback" in message
    assert bad_host not in message
    mock_db.assert_not_called()
    mock_thread.assert_not_called()
    mock_start.assert_not_called()


def test_api_instructor_start_dashboard_rejects_invalid_host_before_db_init() -> None:
    instructor = importlib.import_module("ApiInstructor")
    with (
        patch("api.db.Database") as mock_db,
        patch("api.dashboard.app.start_dashboard") as mock_start,
    ):
        with pytest.raises(ValueError, match="loopback"):
            instructor.start_dashboard(host="::1%eth0", port=5000, db_path="unused.db")
    mock_db.assert_not_called()
    mock_start.assert_not_called()


def test_validate_loopback_host_suppresses_chained_traceback_leak(dash_module) -> None:
    import traceback

    secret_host = "synthetic-malformed-host.invalid"
    try:
        dash_module.validate_loopback_host(secret_host)
    except ValueError as exc:
        assert exc.__cause__ is None
        assert exc.__suppress_context__ is True
        formatted = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        assert "loopback" in formatted
        assert secret_host not in formatted
    else:
        pytest.fail("Expected ValueError for malformed host")
