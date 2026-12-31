"""Test-only network guard ensuring the pytest suite runs offline by default."""

from __future__ import annotations

import socket

import pytest

_BLOCK_MESSAGE = "Outbound network access is disabled in unit tests; mock network calls locally."
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class OfflineNetworkError(RuntimeError):
    """Raised when a test attempts outbound network I/O."""


def _is_unix_socket(sock: socket.socket) -> bool:
    return hasattr(socket, "AF_UNIX") and sock.family == socket.AF_UNIX


@pytest.fixture(autouse=True)
def block_outbound_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deny outbound socket connections and external DNS lookups during tests."""

    def _blocked_connect(self: socket.socket, address: object) -> None:
        if _is_unix_socket(self):
            raise OfflineNetworkError("Unexpected Unix socket connect during test.")
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (target: {address!r})")

    def _blocked_connect_ex(self: socket.socket, address: object) -> int:
        if _is_unix_socket(self):
            raise OfflineNetworkError("Unexpected Unix socket connect_ex during test.")
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (target: {address!r})")

    def _blocked_sendto(self: socket.socket, data: bytes, *args: object) -> int:
        if _is_unix_socket(self):
            raise OfflineNetworkError("Unexpected Unix socket sendto during test.")
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (sendto args: {args!r})")

    def _blocked_create_connection(address: object, *args: object, **kwargs: object) -> socket.socket:
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (target: {address!r})")

    orig_getaddrinfo = socket.getaddrinfo

    def _guarded_getaddrinfo(host: object, *args: object, **kwargs: object):
        if host is None or host in _LOOPBACK_HOSTS:
            return orig_getaddrinfo(host, *args, **kwargs)
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (DNS lookup: {host!r})")

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked_connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", _blocked_sendto)
    monkeypatch.setattr(socket, "create_connection", _blocked_create_connection)
    monkeypatch.setattr(socket, "getaddrinfo", _guarded_getaddrinfo)
