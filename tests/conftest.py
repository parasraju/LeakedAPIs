"""Test-only network guard ensuring the pytest suite runs offline by default."""

from __future__ import annotations

import socket

import pytest

_BLOCK_MESSAGE = "Outbound network access is disabled in unit tests; mock network calls locally."
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_GUARD_PATCH: pytest.MonkeyPatch | None = None


class OfflineNetworkError(RuntimeError):
    """Raised when a test attempts outbound network I/O."""


def _is_unix_socket(sock: socket.socket) -> bool:
    return hasattr(socket, "AF_UNIX") and sock.family == socket.AF_UNIX


def _is_loopback_host(host: object) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", errors="ignore")
    if isinstance(host, str):
        return host.lower().rstrip(".") in _LOOPBACK_HOSTS
    return False


def install_outbound_network_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install outbound socket and DNS lookup guards onto the given monkeypatch."""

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
    orig_gethostbyname = socket.gethostbyname
    orig_gethostbyname_ex = socket.gethostbyname_ex
    orig_gethostbyaddr = socket.gethostbyaddr

    def _guarded_getaddrinfo(host: object, *args: object, **kwargs: object):
        if _is_loopback_host(host):
            return orig_getaddrinfo(host, *args, **kwargs)
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (DNS lookup: {host!r})")

    def _guarded_gethostbyname(hostname: object):
        if _is_loopback_host(hostname):
            return orig_gethostbyname(hostname)
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (DNS lookup: {hostname!r})")

    def _guarded_gethostbyname_ex(hostname: object):
        if _is_loopback_host(hostname):
            return orig_gethostbyname_ex(hostname)
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (DNS lookup: {hostname!r})")

    def _guarded_gethostbyaddr(ip_address: object):
        if _is_loopback_host(ip_address):
            return orig_gethostbyaddr(ip_address)
        raise OfflineNetworkError(f"{_BLOCK_MESSAGE} (DNS lookup: {ip_address!r})")

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked_connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", _blocked_sendto)
    monkeypatch.setattr(socket, "create_connection", _blocked_create_connection)
    monkeypatch.setattr(socket, "getaddrinfo", _guarded_getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", _guarded_gethostbyname)
    monkeypatch.setattr(socket, "gethostbyname_ex", _guarded_gethostbyname_ex)
    monkeypatch.setattr(socket, "gethostbyaddr", _guarded_gethostbyaddr)


def pytest_configure(config: pytest.Config) -> None:
    """Activate the offline guard before test modules are collected or fixtures run."""
    global _GUARD_PATCH
    if _GUARD_PATCH is None:
        _GUARD_PATCH = pytest.MonkeyPatch()
        install_outbound_network_guard(_GUARD_PATCH)


def pytest_unconfigure(config: pytest.Config) -> None:
    """Restore socket APIs only after all tests and fixture teardowns complete."""
    global _GUARD_PATCH
    if _GUARD_PATCH is not None:
        _GUARD_PATCH.undo()
        _GUARD_PATCH = None
