"""Command-line entrypoint for panopticon."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from panopticon import __version__
from panopticon.dashboard import PanopticonApp
from panopticon.scanner import scan_connections


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="panopticon",
        description="Live Matrix/Radar local network traffic monitor with GeoIP & port alerting.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Scan refresh interval in seconds (default: 1.0).",
    )
    parser.add_argument(
        "--only-external",
        action="store_true",
        help="Hide loopback/private connections and show only external IPs.",
    )
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Disable public ip-api.com GeoIP/ASN lookups (offline mode).",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Optional JSONL path for connection events and alerts.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Print one snapshot of active connections and exit (headless).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = parser_args = build_parser().parse_args(argv)
    if args.interval <= 0:
        raise ValueError("--interval must be > 0")

    if parser_args.once:
        snaps = scan_connections(only_external=args.only_external)
        print(f"Active connections: {len(snaps)}")
        for s in snaps:
            tag = f"[{s.risk_level}]"
            print(f"{tag:<7} {s.proto} {s.process_name:<16} {s.remote_ip}:{s.remote_port} ({s.status})")
        return 0

    app = PanopticonApp(
        interval=args.interval,
        enable_geoip=not args.no_geoip,
        only_external=args.only_external,
        log_path=args.log_file,
    )
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
