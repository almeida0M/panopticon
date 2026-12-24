"""Tests for TrafficTracker diffing and bounded counters."""

from __future__ import annotations

from panopticon.geoip import GeoInfo
from panopticon.scanner import ConnectionSnapshot
from panopticon.tracker import TrafficTracker


def _snap(key: str, ip: str, port: int, risk: str = "OK", reason: str = "") -> ConnectionSnapshot:
    return ConnectionSnapshot(
        key=key,
        proto="TCP",
        local_ip="192.168.0.10",
        local_port=50000,
        remote_ip=ip,
        remote_port=port,
        status="ESTABLISHED",
        pid=1234,
        process_name="python3",
        is_external=True,
        risk_level=risk,
        risk_reason=reason,
    )


def test_tracker_emits_open_alert_and_close_events() -> None:
    tracker = TrafficTracker(max_events=5)
    tracker.set_geo(GeoInfo(ip="185.1.1.1", country_code="RU", country="Russia", asn="AS12345"))

    s1 = _snap("k1", "185.1.1.1", 4444, risk="ALERT", reason="Metasploit/C2 default")
    events1 = tracker.update([s1])
    assert len(events1) == 1
    assert events1[0].kind == "ALERT"
    assert events1[0].country_code == "RU"
    assert tracker.total_alerts == 1

    # Same snapshot -> no duplicate event
    assert tracker.update([s1]) == []

    # Removed snapshot -> CLOSE event
    events2 = tracker.update([])
    assert len(events2) == 1
    assert events2[0].kind == "CLOSE"
    assert tracker.country_counts["RU"] == 1
