"""Active TCP/UDP socket scanner and suspicious-port risk classifier."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import socket
from typing import Any

import psutil

from panopticon.geoip import is_local_or_special_ip

# Ports commonly associated with remote shells, unencrypted protocols, C2, or lateral movement.
SUSPICIOUS_PORTS: dict[int, str] = {
    21: "FTP (cleartext)",
    23: "Telnet (cleartext)",
    25: "SMTP (outbound spam risk)",
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    1433: "MSSQL",
    2375: "Docker API (unencrypted)",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit/C2 default",
    5555: "ADB/botnet common",
    6379: "Redis",
    6667: "IRC (botnet C2 common)",
    9001: "Tor ORPort",
    9050: "Tor SOCKS",
    1337: "Common reverse shell",
    31337: "Back Orifice / elite port",
}

STANDARD_WEB_PORTS: frozenset[int] = frozenset({53, 80, 123, 443, 853, 8080, 8443})


@dataclass(frozen=True, slots=True)
class ConnectionSnapshot:
    """Normalized representation of a single active OS network connection."""

    key: str
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    pid: int | None
    process_name: str
    is_external: bool
    risk_level: str  # "OK", "WARN", "ALERT"
    risk_reason: str = ""


def classify_port_risk(
    remote_ip: str,
    remote_port: int,
    *,
    is_external: bool,
) -> tuple[str, str]:
    """Classify risk level for an active remote endpoint."""
    if remote_port in SUSPICIOUS_PORTS:
        return "ALERT", SUSPICIOUS_PORTS[remote_port]
    if is_external and remote_port > 0 and remote_port not in STANDARD_WEB_PORTS:
        if remote_port >= 49152 or remote_port in {22, 2222, 8000, 9999}:
            return "WARN", f"Uncommon external port {remote_port}"
    return "OK", ""


def _resolve_process_name(pid: int | None, cache: dict[int, str]) -> str:
    if pid is None:
        return "system"
    if pid in cache:
        return cache[pid]
    try:
        name = psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        name = f"pid:{pid}"
    cache[pid] = name
    return name


def _proto_label(sock_type: int) -> str:
    if sock_type == socket.SOCK_STREAM:
        return "TCP"
    if sock_type == socket.SOCK_DGRAM:
        return "UDP"
    return str(sock_type)


def scan_connections(
    *,
    only_external: bool = False,
    conn_provider: Callable[[str], list[Any]] | None = None,
) -> list[ConnectionSnapshot]:
    """Capture active TCP/UDP connections without requiring root privileges."""
    provider = conn_provider if conn_provider is not None else psutil.net_connections
    try:
        raw_conns = provider("inet")
    except (psutil.AccessDenied, PermissionError):
        return []

    proc_cache: dict[int, str] = {}
    snapshots: list[ConnectionSnapshot] = []

    for conn in raw_conns:
        raddr = getattr(conn, "raddr", None)
        laddr = getattr(conn, "laddr", None)
        if not laddr or not raddr:
            continue

        local_ip = str(laddr.ip)
        local_port = int(laddr.port)
        remote_ip = str(raddr.ip)
        remote_port = int(raddr.port)
        is_external = not is_local_or_special_ip(remote_ip)

        if only_external and not is_external:
            continue

        proto = _proto_label(int(getattr(conn, "type", socket.SOCK_STREAM)))
        status = str(getattr(conn, "status", "NONE"))
        pid = getattr(conn, "pid", None)
        process_name = _resolve_process_name(pid, proc_cache)
        risk_level, risk_reason = classify_port_risk(
            remote_ip,
            remote_port,
            is_external=is_external,
        )
        key = f"{proto}:{local_ip}:{local_port}->{remote_ip}:{remote_port}"

        snapshots.append(
            ConnectionSnapshot(
                key=key,
                proto=proto,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                status=status,
                pid=pid,
                process_name=process_name,
                is_external=is_external,
                risk_level=risk_level,
                risk_reason=risk_reason,
            )
        )

    return snapshots
