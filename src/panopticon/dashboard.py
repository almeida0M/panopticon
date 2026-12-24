"""Live Matrix/Radar Textual dashboard for local network surveillance."""

from __future__ import annotations

import asyncio
from collections import Counter
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Header, RichLog, Static

from panopticon.geoip import GeoIPLookup
from panopticon.logger import EventLogger
from panopticon.scanner import scan_connections
from panopticon.tracker import TrafficEvent, TrafficTracker

PANOPTICON_BANNER = (
    "██████╗  █████╗ ███╗   ██╗ ██████╗ ██████╗ ████████╗██╗ ██████╗ ██████╗ ███╗   ██╗\n"
    "██╔══██╗██╔══██╗████╗  ██║██╔═══██╗██╔══██╗╚══██╔══╝██║██╔════╝██╔═══██╗████╗  ██║\n"
    "██████╔╝███████║██╔██╗ ██║██║   ██║██████╔╝   ██║   ██║██║     ██║   ██║██╔██╗ ██║\n"
    "██╔═══╝ ██╔══██║██║╚██╗██║██║   ██║██╔═══╝    ██║   ██║██║     ██║   ██║██║╚██╗██║\n"
    "██║     ██║  ██║██║ ╚████║╚██████╔╝██║        ██║   ██║╚██████╗╚██████╔╝██║ ╚████║\n"
    "╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝        ╚═╝   ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝"
)

_RADAR_SWEEP: tuple[str, ...] = (
    "[bold #39ff88]◐[/] RADAR SWEEP: [bold #39ff88]N  NE  E  SE  S  SW  W  NW[/]  //  ALL SOCKETS OBSERVED",
    "[bold #27cc6b]◓[/] RADAR SWEEP: [#27cc6b]N[/]  [bold #39ff88]NE  E  SE  S  SW  W  NW[/]  //  ALL SOCKETS OBSERVED",
    "[bold #39ff88]◑[/] RADAR SWEEP: [#27cc6b]N  NE[/]  [bold #39ff88]E  SE  S  SW  W  NW[/]  //  ALL SOCKETS OBSERVED",
    "[bold #27cc6b]◒[/] RADAR SWEEP: [#27cc6b]N  NE  E[/]  [bold #39ff88]SE  S  SW  W  NW[/]  //  ALL SOCKETS OBSERVED",
)


def _format_top(counter: Counter, limit: int = 4) -> str:
    items = counter.most_common(limit)
    if not items:
        return "—"
    return "  |  ".join(f"{k}: {v}" for k, v in items)


def _format_event(ev: TrafficEvent) -> str:
    endpoint = f"{ev.remote_ip}:{ev.remote_port}"
    if ev.kind == "ALERT":
        return (
            f"[bold #ff4d6d]ALERT[/] [#a8ffcc]{ev.process_name}[/] → "
            f"[bold #ff4d6d]{endpoint}[/] [{ev.country_code}] [italic]{ev.reason}[/]"
        )
    if ev.kind == "WARN":
        return (
            f"[bold #ffb347]WARN [/] [#a8ffcc]{ev.process_name}[/] → "
            f"[#ffb347]{endpoint}[/] [{ev.country_code}] {ev.reason}"
        )
    if ev.kind == "OPEN":
        return (
            f"[#39ff88]OPEN [/] {ev.process_name} → "
            f"[#8effbc]{endpoint}[/] [{ev.country_code}] ({ev.proto})"
        )
    return f"[#2c6e49]CLOS [/] {ev.process_name} × {endpoint} [{ev.country_code}]"


class PanopticonApp(App[None]):
    """Full-screen Matrix/Radar local traffic monitor powered by Textual + psutil."""

    TITLE = "PANOPTICON // LIVE NETWORK RADAR"
    SUB_TITLE = "Seeing every active socket without root privileges"

    CSS = """
    Screen {
        background: #050a07;
        color: #8effbc;
    }

    Header {
        background: #0a1710;
        color: #39ff88;
    }

    Footer {
        background: #08120c;
        color: #4fb379;
    }

    #banner-box {
        height: auto;
        margin: 1 2 0 2;
        padding: 0 2;
        border: heavy #1f6b40;
        background: #07100b;
    }

    #banner-art {
        color: #39ff88;
        text-align: center;
        width: 1fr;
    }

    #radar-line {
        color: #4fb379;
        text-align: center;
        width: 1fr;
    }

    #kpi-row {
        height: 4;
        margin: 1 2 0 2;
    }

    .kpi {
        width: 1fr;
        height: 4;
        content-align: center middle;
        border: round #27804d;
        background: #08140d;
        color: #b7ffd3;
        margin: 0 1;
        text-style: bold;
    }

    #kpi-alerts {
        border: round #993344;
        color: #ff99aa;
    }

    #main-panels {
        height: 1fr;
        margin: 1 2;
    }

    #conns-panel {
        width: 3fr;
        border: heavy #1f6b40;
        background: #060e09;
        margin-right: 1;
    }

    #feed-panel {
        width: 2fr;
        border: heavy #1c5936;
        background: #060e09;
    }

    .panel-title {
        padding: 0 1;
        text-style: bold;
        color: #050a07;
        background: #39ff88;
    }

    DataTable {
        background: #060e09;
        color: #9fffc5;
    }

    DataTable > .datatable--header {
        background: #0f2618;
        color: #39ff88;
        text-style: bold;
    }

    DataTable > .datatable--cursor {
        background: #173d26;
        color: #e6fff0;
    }

    RichLog {
        background: #050a07;
        color: #8effbc;
        padding: 0 1;
    }

    #intel-bar {
        height: 4;
        margin: 0 2 1 2;
        border: round #1c5936;
        background: #08120c;
        padding: 0 2;
        color: #8effbc;
    }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("c", "clear_log", "Clear Feed"),
        ("e", "toggle_external", "External Only"),
    ]

    def __init__(
        self,
        *,
        interval: float = 1.0,
        enable_geoip: bool = True,
        only_external: bool = False,
        log_path: Path | None = None,
    ) -> None:
        super().__init__()
        self._interval = interval
        self._only_external = only_external
        self._geoip = GeoIPLookup(enabled=enable_geoip)
        self._tracker = TrafficTracker()
        self._event_logger = EventLogger(path=log_path)
        self._inflight_geo: set[str] = set()
        self._tick = 0

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="banner-box"):
            yield Static(PANOPTICON_BANNER, id="banner-art")
            yield Static(_RADAR_SWEEP[0], id="radar-line")
        with Horizontal(id="kpi-row"):
            yield Static("ACTIVE SOCKETS\n0", id="kpi-active", classes="kpi")
            yield Static("EXTERNAL IPs\n0", id="kpi-external", classes="kpi")
            yield Static("TOTAL SEEN\n0", id="kpi-seen", classes="kpi")
            yield Static("WARNINGS\n0", id="kpi-warns", classes="kpi")
            yield Static("ALERTS\n0", id="kpi-alerts", classes="kpi")
        with Horizontal(id="main-panels"):
            with Vertical(id="conns-panel"):
                yield Static("ACTIVE CONNECTIONS MATRIX", id="conns-title", classes="panel-title")
                yield DataTable(id="conns-table")
            with Vertical(id="feed-panel"):
                yield Static("LIVE SIGNAL & ALERT FEED", classes="panel-title")
                yield RichLog(id="signal-log", markup=True, wrap=True)
        yield Static("TOP COUNTRIES: —\nTOP APPS: —   //   TOP PORTS: —", id="intel-bar")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#conns-table", DataTable)
        table.add_columns("Risk", "Proto", "App", "Remote", "CC", "ASN", "Status")
        self.set_interval(self._interval, self._scan_tick)
        self.call_after_refresh(self._scan_tick)

    def action_clear_log(self) -> None:
        self.query_one("#signal-log", RichLog).clear()

    def action_toggle_external(self) -> None:
        self._only_external = not self._only_external
        mode = "EXTERNAL ONLY" if self._only_external else "ALL INET"
        self.query_one("#conns-title", Static).update(f"ACTIVE CONNECTIONS MATRIX ({mode})")

    def _schedule_geo(self, ip: str) -> None:
        if not self._geoip.enabled or ip in self._inflight_geo:
            return
        if self._geoip.get_cached(ip) is not None:
            info = self._geoip.get_cached(ip)
            if info is not None and ip not in self._tracker.geo_map:
                self._tracker.set_geo(info)
            return

        self._inflight_geo.add(ip)

        async def _resolve() -> None:
            try:
                info = await self._geoip.lookup(ip)
                self._tracker.set_geo(info)
                self._event_logger.log(
                    "geo_resolved",
                    remote_ip=info.ip,
                    country_code=info.country_code,
                    country=info.country,
                    asn=info.asn,
                )
            finally:
                self._inflight_geo.discard(ip)

        try:
            asyncio.get_running_loop().create_task(_resolve())
        except RuntimeError:
            self._inflight_geo.discard(ip)

    def _scan_tick(self) -> None:
        self._tick += 1
        self.query_one("#radar-line", Static).update(_RADAR_SWEEP[self._tick % len(_RADAR_SWEEP)])

        snaps = scan_connections(only_external=self._only_external)
        for snap in snaps:
            self._schedule_geo(snap.remote_ip)

        events = self._tracker.update(snaps)
        log = self.query_one("#signal-log", RichLog)
        for ev in events:
            log.write(_format_event(ev))
            self._event_logger.log(
                ev.kind.lower(),
                process=ev.process_name,
                proto=ev.proto,
                remote_ip=ev.remote_ip,
                remote_port=ev.remote_port,
                country_code=ev.country_code,
                reason=ev.reason,
            )

        t = self._tracker
        ext_ips = {s.remote_ip for s in snaps if s.is_external}
        self.query_one("#kpi-active", Static).update(f"ACTIVE SOCKETS\n{len(snaps)}")
        self.query_one("#kpi-external", Static).update(f"EXTERNAL IPs\n{len(ext_ips)}")
        self.query_one("#kpi-seen", Static).update(f"TOTAL SEEN\n{t.total_seen}")
        self.query_one("#kpi-warns", Static).update(f"WARNINGS\n{t.total_warnings}")
        self.query_one("#kpi-alerts", Static).update(f"ALERTS\n{t.total_alerts}")

        table = self.query_one("#conns-table", DataTable)
        table.clear()
        risk_order = {"ALERT": 0, "WARN": 1, "OK": 2}
        for s in sorted(snaps, key=lambda x: (risk_order.get(x.risk_level, 3), x.process_name)):
            geo = t.geo_map.get(s.remote_ip)
            cc = geo.country_code if geo is not None else ("LOCAL" if not s.is_external else "??")
            asn = geo.asn[:18] if geo is not None and geo.asn else "—"
            risk_label = (
                "[bold #ff4d6d]ALERT[/]"
                if s.risk_level == "ALERT"
                else ("[bold #ffb347]WARN[/]" if s.risk_level == "WARN" else "[#39ff88]OK[/]")
            )
            table.add_row(
                risk_label,
                s.proto,
                s.process_name[:16],
                f"{s.remote_ip}:{s.remote_port}",
                cc,
                asn,
                s.status,
            )

        self.query_one("#intel-bar", Static).update(
            f"TOP COUNTRIES: {_format_top(t.country_counts)}\n"
            f"TOP APPS: {_format_top(t.process_counts)}   //   "
            f"TOP PORTS: {_format_top(t.port_counts)}"
        )
