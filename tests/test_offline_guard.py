"""Regression tests for the default offline network guard."""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

import conftest as offline_conftest

# RFC 5737 TEST-NET-1 inert reserved address (never routable).
_RESERVED_TEST_IP = "192.0.2.1"


def test_socket_connect_to_reserved_address_is_denied() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError, match="Outbound network access is disabled"):
            sock.connect((_RESERVED_TEST_IP, 443))
    finally:
        sock.close()


def test_socket_create_connection_to_reserved_address_is_denied() -> None:
    with pytest.raises(RuntimeError, match="Outbound network access is disabled"):
        socket.create_connection((_RESERVED_TEST_IP, 443), timeout=1)


def test_external_dns_lookup_is_denied() -> None:
    with pytest.raises(RuntimeError, match="Outbound network access is disabled"):
        socket.getaddrinfo("invalid.example", 443)


@pytest.mark.parametrize(
    ("func_name", "arg"),
    [
        ("gethostbyname", "offline.example"),
        ("gethostbyname_ex", "offline.example"),
        ("gethostbyaddr", _RESERVED_TEST_IP),
    ],
)
def test_direct_dns_lookup_is_blocked_before_resolver(func_name: str, arg: str) -> None:
    stub_resolver = MagicMock(return_value=_RESERVED_TEST_IP)
    with patch.object(socket, func_name, stub_resolver):
        with pytest.MonkeyPatch.context() as mp:
            offline_conftest.install_outbound_network_guard(mp)
            with pytest.raises(offline_conftest.OfflineNetworkError, match="Outbound network access is disabled"):
                getattr(socket, func_name)(arg)
    stub_resolver.assert_not_called()


def test_guard_blocks_network_lookup_during_collection(tmp_path: Path) -> None:
    shutil.copy2(Path(__file__).with_name("conftest.py"), tmp_path / "conftest.py")
    (tmp_path / "test_import_time_lookup.py").write_text(
        "import socket\n"
        "socket.gethostbyname('offline.example')\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "OfflineNetworkError" in proc.stdout + proc.stderr


def test_requests_call_without_mock_is_denied() -> None:
    with pytest.raises(RuntimeError, match="Outbound network access is disabled"):
        requests.get(f"https://{_RESERVED_TEST_IP}/status", timeout=1)


def test_mocked_requests_continue_to_work() -> None:
    fake_response = MagicMock(status_code=200)
    fake_response.json.return_value = {"ok": True}
    with patch("requests.get", return_value=fake_response) as mock_get:
        resp = requests.get("https://invalid.example/health", timeout=1)
        assert resp.status_code == 200
        assert resp.json() == {"ok": True}
        mock_get.assert_called_once()
