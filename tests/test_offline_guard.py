"""Regression tests for the default offline network guard."""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest
import requests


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
