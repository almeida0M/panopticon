"""Smoke test for PanopticonApp Textual dashboard."""

from __future__ import annotations

from panopticon.dashboard import PanopticonApp


async def test_panopticon_app_mounts_cleanly() -> None:
    app = PanopticonApp(interval=60.0, enable_geoip=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.query_one("#banner-art") is not None
        assert app.query_one("#kpi-alerts") is not None
        assert app.query_one("#intel-bar") is not None
