"""Tests for socket scanning and suspicious-port classification."""

from __future__ import annotations

from dataclasses import dataclass
import socket

from panopticon.scanner import classify_port_risk, scan_connections


@dataclass
class _Addr:
    ip: str
    port: int


@dataclass
class _FakeConn:
    type: int
    laddr: _Addr
    raddr: _Addr | None
    status: str
    pid: int | None


def test_classify_port_risk() -> None:
    level, reason = classify_port_risk("45.1.1.1", 4444, is_external=True)
    assert level == "ALERT"
    assert "Metasploit" in reason

    level, _ = classify_port_risk("142.250.1.1", 443, is_external=True)
    assert level == "OK"

    level, _ = classify_port_risk("142.250.1.1", 22, is_external=True)
    assert level == "WARN"


def test_scan_connections_filters_external_and_listening() -> None:
    fake = [
        _FakeConn(socket.SOCK_STREAM, _Addr("127.0.0.1", 8080), None, "LISTEN", None),
        _FakeConn(socket.SOCK_STREAM, _Addr("127.0.0.1", 50000), _Addr("127.0.0.1", 5432), "ESTABLISHED", None),
        _FakeConn(socket.SOCK_STREAM, _Addr("192.168.0.10", 51000), _Addr("1.1.1.1", 443), "ESTABLISHED", None),
    ]

    all_snaps = scan_connections(only_external=False, conn_provider=lambda _k: fake)
    assert len(all_snaps) == 2

    ext_snaps = scan_connections(only_external=True, conn_provider=lambda _k: fake)
    assert len(ext_snaps) == 1
    assert ext_snaps[0].remote_ip == "1.1.1.1"
