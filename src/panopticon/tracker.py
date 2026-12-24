"""Sliding-window connection tracker and bounded threat-intel counters."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field

from panopticon.geoip import GeoInfo
from panopticon.scanner import ConnectionSnapshot


@dataclass(frozen=True, slots=True)
class TrafficEvent:
    """One diffed event produced when a connection opens, alerts, or closes."""

    kind: str  # "OPEN", "ALERT", "WARN", "CLOSE"
    process_name: str
    proto: str
    remote_ip: str
    remote_port: int
    country_code: str = "??"
    reason: str = ""


@dataclass(slots=True)
class TrafficTracker:
    """Diffs successive connection snapshots and keeps bounded rolling stats."""

    max_events: int = 120
    max_counter_keys: int = 512
    active: dict[str, ConnectionSnapshot] = field(default_factory=dict)
    geo_map: dict[str, GeoInfo] = field(default_factory=dict)
    country_counts: Counter[str] = field(default_factory=Counter)
    process_counts: Counter[str] = field(default_factory=Counter)
    port_counts: Counter[int] = field(default_factory=Counter)
    recent_events: deque[TrafficEvent] = field(init=False)
    total_seen: int = 0
    total_alerts: int = 0
    total_warnings: int = 0

    def __post_init__(self) -> None:
        self.recent_events = deque(maxlen=self.max_events)

    def _bump(self, counter: Counter, key: object) -> None:
        if key not in counter and len(counter) >= self.max_counter_keys:
            least_key, _ = counter.most_common()[-1]
            del counter[least_key]
        counter[key] += 1

    def set_geo(self, info: GeoInfo) -> None:
        if info.ip not in self.geo_map and len(self.geo_map) >= self.max_counter_keys:
            self.geo_map.pop(next(iter(self.geo_map)))
        prev = self.geo_map.get(info.ip)
        self.geo_map[info.ip] = info
        if prev is None or prev.country_code != info.country_code:
            self._bump(self.country_counts, info.country_code)

    def update(self, snapshots: list[ConnectionSnapshot]) -> list[TrafficEvent]:
        """Apply a new snapshot list and return newly emitted events."""
        current = {s.key: s for s in snapshots}
        emitted: list[TrafficEvent] = []

        # Detect newly opened connections
        for key, snap in current.items():
            if key in self.active:
                continue
            self.total_seen += 1
            self._bump(self.process_counts, snap.process_name)
            self._bump(self.port_counts, snap.remote_port)

            cc = self.geo_map[snap.remote_ip].country_code if snap.remote_ip in self.geo_map else (
                "LOCAL" if not snap.is_external else "??"
            )
            if snap.risk_level == "ALERT":
                self.total_alerts += 1
                ev = TrafficEvent(
                    kind="ALERT",
                    process_name=snap.process_name,
                    proto=snap.proto,
                    remote_ip=snap.remote_ip,
                    remote_port=snap.remote_port,
                    country_code=cc,
                    reason=snap.risk_reason,
                )
            elif snap.risk_level == "WARN":
                self.total_warnings += 1
                ev = TrafficEvent(
                    kind="WARN",
                    process_name=snap.process_name,
                    proto=snap.proto,
                    remote_ip=snap.remote_ip,
                    remote_port=snap.remote_port,
                    country_code=cc,
                    reason=snap.risk_reason,
                )
            else:
                ev = TrafficEvent(
                    kind="OPEN",
                    process_name=snap.process_name,
                    proto=snap.proto,
                    remote_ip=snap.remote_ip,
                    remote_port=snap.remote_port,
                    country_code=cc,
                )
            self.recent_events.append(ev)
            emitted.append(ev)

        # Detect closed connections
        for key, snap in list(self.active.items()):
            if key not in current:
                cc = self.geo_map[snap.remote_ip].country_code if snap.remote_ip in self.geo_map else (
                    "LOCAL" if not snap.is_external else "??"
                )
                ev = TrafficEvent(
                    kind="CLOSE",
                    process_name=snap.process_name,
                    proto=snap.proto,
                    remote_ip=snap.remote_ip,
                    remote_port=snap.remote_port,
                    country_code=cc,
                )
                self.recent_events.append(ev)
                emitted.append(ev)

        self.active = current
        return emitted
