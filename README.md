# panopticon

> *See every active socket leaving your machine — in real time, right in your terminal.*

Live **Matrix/Radar-style** local network traffic monitor built with `Python`, `psutil`, and `Textual`. Resolves remote IPs to **Country + ASN** via a cached async-safe GeoIP resolver, flags suspicious ports (`4444`, `31337`, `9050`, `23`, `445`, etc.), and tracks live **Top Countries**, **Top Apps**, and **Top Ports** — all without requiring root privileges.

<p align="center">
  <img src="assets/panopticon-demo.gif" alt="panopticon live network radar demo" width="900" />
</p>

## Features

- **Live socket radar (`scanner.py`):** Monitors active TCP/UDP connections with `psutil` and gracefully handles `AccessDenied` / unprivileged execution.
- **Suspicious-port alerting:** Classifies endpoints as `OK`, `WARN`, or `ALERT` (Metasploit `4444`, Tor `9050`, reverse shells `1337`, `31337`, cleartext `23`/`21`, SMB `445`, etc.).
- **Non-blocking GeoIP + ASN (`geoip.py`):** Async-safe `ip-api.com` lookup via `asyncio.to_thread` with bounded LRU cache, offline fallback (`??`), and automatic `LOCAL` detection for private/loopback IPs.
- **Sliding-window diffing (`tracker.py`):** Emits `OPEN`, `WARN`, `ALERT`, and `CLOSE` events with bounded `Counter` stats (`TOP COUNTRIES`, `TOP APPS`, `TOP PORTS`).
- **Matrix/Radar Textual TUI (`dashboard.py`):** High-contrast phosphor-green dashboard with keyboard shortcuts (`q` quit, `c` clear feed, `e` toggle external-only).
- **Optional JSONL logging (`logger.py`):** Export every event and alert with `--log-file logs/traffic.jsonl`.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Launch the live Matrix/Radar dashboard
panopticon

# External IPs only, saving alerts to JSONL
panopticon --only-external --log-file logs/traffic.jsonl

# Offline mode (no external GeoIP queries)
panopticon --no-geoip

# Headless one-shot snapshot
panopticon --once
```

## Tests

```bash
pytest -v
```
