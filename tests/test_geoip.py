"""Tests for panopticon GeoIP caching and offline fallback."""

from __future__ import annotations

from typing import Any

from panopticon.geoip import GeoIPLookup, is_local_or_special_ip


def test_local_ip_detection() -> None:
    assert is_local_or_special_ip("127.0.0.1") is True
    assert is_local_or_special_ip("192.168.1.5") is True
    assert is_local_or_special_ip("10.0.0.1") is True
    assert is_local_or_special_ip("8.8.8.8") is False


async def test_geoip_caches_and_bounds_entries() -> None:
    calls: list[str] = []

    def _fetcher(ip: str, timeout: float) -> dict[str, Any]:
        calls.append(ip)
        return {
            "status": "success",
            "countryCode": "US",
            "country": "United States",
            "city": "Mountain View",
            "as": "AS15169 Google LLC",
        }

    geo = GeoIPLookup(max_cache_size=2, _fetcher=_fetcher)
    info1 = await geo.lookup("8.8.8.8")
    info2 = await geo.lookup("8.8.8.8")

    assert info1.country_code == "US"
    assert info1.asn == "AS15169 Google LLC"
    assert info1 == info2
    assert calls == ["8.8.8.8"]

    await geo.lookup("1.1.1.1")
    await geo.lookup("9.9.9.9")
    assert len(geo._cache) == 2


def test_geoip_handles_failure_gracefully() -> None:
    def _boom(ip: str, timeout: float) -> dict[str, Any]:
        raise RuntimeError("offline")

    geo = GeoIPLookup(_fetcher=_boom)
    res = geo.lookup_sync("8.8.4.4")
    assert res.country_code == "??"
    assert res.country == "Unknown"
