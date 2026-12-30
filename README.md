<p align="center">
  <img src="netmap/static/pwa/icon-192.png" alt="Netmap Pinger" width="88" height="88">
</p>

<h1 align="center">Netmap Pinger</h1>

<p align="center">
  <strong>A self-hosted network map with continuous ICMP monitoring.</strong><br>
  See which addresses stopped responding, when the outage started and what stayed online.
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README.ru.md">Русский</a><br>
  <a href="#features">Features</a> · <a href="#screenshots">Screenshots</a> ·
  <a href="#getting-started">Getting started</a> · <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-your_server-c45100">
  <img alt="Rust and FastAPI" src="https://img.shields.io/badge/backend-Rust%20%2F%20FastAPI-009688">
  <img alt="SQLite" src="https://img.shields.io/badge/storage-SQLite-356891">
  <img alt="ICMP · IPv4 / IPv6" src="https://img.shields.io/badge/ICMP-IPv4_%2F_IPv6-5265a2">
</p>

[![Office and data centre diagram with WAN, LAN and VPN status for the North Gate router](docs/screenshots/diagram.png)](docs/screenshots/diagram.png)

On the map above, **North Gate** is yellow. Its WAN address stopped responding at 14:24 Moscow time, while the LAN address and VPN endpoint stayed reachable. The [WAN history](docs/screenshots/history.png) shows two earlier outages in the past hour. [Compare all three addresses](docs/screenshots/comparison.png) to see where packet loss occurred.

Netmap Pinger runs on your server and keeps checking devices when every browser is closed. Build a map in the browser or bring an existing layout over from **Friendly Pinger**. The lines show the connections you draw. The colours show which addresses the monitoring server can reach.

> The web interface supports **English and Russian**. A new browser starts in Russian. Choose **Настройки → Оформление → Язык интерфейса / Language → English** to switch. The screenshots use the Graphite dark theme and fictional data.

## Features

### One network, two views

- **Map** keeps your device positions, link labels and bends. Move a group of nodes together or undo the last move or deletion.
- **Diagram** arranges devices by site and connection. Open the site overview, zoom into a location or follow a link to the devices at both ends.
- Search by name, address, site or comment. Select a status counter to narrow the list. On a phone, pinch to zoom and tap an address to see its history.

### Reachability by address

- Give a device multiple IPv4 addresses, IPv6 addresses and DNS names. Label each one by channel, such as WAN, LAN or VPN.
- A node is **green** when all addresses reply, **yellow** when only some reply and **red** when checks confirm that none replied. DNS errors, missing samples, stale results and paused checks have separate states.
- Mark devices that may be offline, such as laptops, to keep recording their history while excluding them from the **Need attention** filter.
- Run ping, traceroute, TCP port checks or forward and reverse iperf3 tests from the monitoring server. Save ports per node and override the map's iperf3 settings for a single test.

### Outages, latency and alerts

- Review a timeline for one address or an entire node. Find overlapping outages at a site, mark maintenance windows and share a link to the exact time range. Map permissions still apply.
- Explore **round-trip time (RTT)** and packet loss over three hours, a day, a week, a month or a year. Compare two to four addresses with a shared cursor and open the history for a selected interval.
- On the initial map, **Netwatch** can email you when all addresses on a monitored node stop replying for a configured time, then send a recovery email when one replies. Planned maintenance can mute new alerts while measurements continue.

### Editing, sharing and data

- Choose **Export** in the bottom bar to download the whole map or diagram as PNG, JPEG, SVG or a one-page PDF. For an editable **Friendly Pinger (.map)** file, use the saved positions or open **Diagram** to export its automatic layout.
- Import a prepared Friendly Pinger JSON bundle into a new database file. The file must not already exist. Preview changes before loading a Netmap JSON export, including which addresses will stop being checked.
- Give users or groups view or edit access to shared maps. Personal maps are visible only to their owners. Each map has its own topology, history and statistics.
- Concurrent edits are checked against the map revision. Preview and restore one of the last five topology snapshots saved before bulk replacements.
- Export topology and settings as JSON. To transfer a map with its history and ICMP statistics use [`netmap-pinger map-backup`](docs/rust.ru.md#проверка-и-перенос-данных) or [`netmap.map_backup`](netmap/map_backup.py).

## Screenshots

Click any image to open it at full size. The [gallery](docs/screenshots/README.md) includes both languages and instructions for reproducing the captures.

| Classic map | Node editor |
| :---: | :---: |
| [![Saved device positions, address indicators and node list](docs/screenshots/map.png)](docs/screenshots/map.png) | [![North Gate addresses, comments and channel labels](docs/screenshots/editor.png)](docs/screenshots/editor.png) |
| **Latency and packet loss** | **Address comparison** |
| [![Three hours of WAN round-trip times and packet loss](docs/screenshots/statistics.png)](docs/screenshots/statistics.png) | [![WAN, LAN and VPN on a shared time axis](docs/screenshots/comparison.png)](docs/screenshots/comparison.png) |
| **Outage history** | **Appearance** |
| [![WAN availability timeline with start and end times for each outage](docs/screenshots/history.png)](docs/screenshots/history.png) | [![Theme, language, text size and interface scale](docs/screenshots/appearance.png)](docs/screenshots/appearance.png) |

<p align="center">
  <a href="docs/screenshots/diagram-mobile.png"><img src="docs/screenshots/diagram-mobile.png" alt="Data centre diagram on a phone" width="260"></a>
  &nbsp;
  <a href="docs/screenshots/node-mobile.png"><img src="docs/screenshots/node-mobile.png" alt="North Gate address details on a phone" width="260"></a>
</p>

## Getting started

The [Rust server](docs/rust.ru.md) embeds the web UI and runs without Python. Build with `cargo build --release --locked` and start `target/release/netmap-pinger --port 55474`. It defaults to a separate local SQLite file. For multiple maps and sign-in, run `target/release/netmap-pinger --create-admin` before starting the server. To check a Python database without upgrading the original, run `target/release/netmap-pinger rehearse --db var/netmap.sqlite`.

For Linux installations the native `release` command checks a pinned Git commit, stages the executable, verifies a SQLite backup and rolls back a failed upgrade. See the [Rust deployment guide](docs/rust.ru.md#обновление-службы-на-rust) and the [systemd drop-in](netmap/deploy/rust.conf). Check `NETMAP_DB` before running either server. Both read this variable when you omit `--db`.

To run the [live browser check](tests/live.browser.cjs) against Rust without Python, install Node.js Playwright and Chromium, then run `cargo build --locked --features fixtures` and `node tests/live.browser.cjs`. The test uses an in-memory map and a synthetic diagnostic reply. Use the default build for deployment.

The following instructions cover the Python server and its separate release installer.

| Component | Requirement |
| --- | --- |
| Server | Python 3.11 or later on Linux or Windows, with local disk space for SQLite. |
| Monitoring and diagnostics | Linux uses `iputils-ping`, `traceroute` and `coreutils`. Windows uses the built-in `ping.exe` and `tracert.exe`. Hostnames are resolved with `getent` on Linux when available, otherwise with the system resolver. |
| Optional throughput tests | Install `iperf3` on the monitoring server and run `iperf3 -s` on the target. For a custom port, use `iperf3 -s -p 5521` and set **iperf3 port** to `5521` in the node editor. |
| Interface | A modern browser. No frontend build step is required. |

Clone the [repository](https://github.com/guru431/netmap-pinger) and run the commands for your system from the repository root.

**Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r netmap/requirements.txt
.venv/bin/python -m netmap.app --port 55474
```

**Windows · PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r netmap/requirements.txt
.\.venv\Scripts\python.exe -m netmap.app --port 55474
```

1. Open [http://127.0.0.1:55474/](http://127.0.0.1:55474/) and choose **Настройки → Оформление → English**. If the port is busy, use `--port 0` and open the URL printed by Uvicorn.
2. On the empty map, choose **Add a node**. Name it `Local server`, enter `127.0.0.1` and save. This checks the machine running Netmap Pinger.
3. Choose **Poll now** or wait for the next round. Open the node and choose **Statistics** to see the first measurements.

The default port is 8766. The database defaults to `var/netmap.sqlite`. Override it with `NETMAP_DB` or `--db`. Run **one Uvicorn worker per database**. A lock prevents two collectors from writing to the same database. Install `requirements-tools.txt` for offline YAML enrichment.

### Shared access

The local launch listens on loopback. For a shared installation, create the first administrator with `python -m netmap.accounts --db var/netmap.sqlite` in the active virtual environment. Point the service at the same database, set `NETMAP_ACCOUNTS=1` and list the allowed hostnames in `NETMAP_HOSTS`.

New personal maps start with all probes blocked unless the administrator sets a default policy. Serve the app over HTTPS, keep the backend socket private and grant access to each shared map. The [Linux examples](netmap/deploy/) include systemd units and an Apache virtual host. In legacy single-map mode, require Apache Basic Auth for both the page and the API.

### Development

On Windows, run `.\tools\windows-checks.ps1` in a fresh PowerShell session before installing dependencies. This keeps temporary files, browsers and package caches in the checkout's ignored `.tmp` directory. Use [the LLVM-MinGW option](docs/rust.ru.md#проверки) for that toolchain.

With the virtual environment active, install the development dependencies and run the fast tests.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q --durations=5
```

Run `python -m pytest -q -m "not manual" --timeout=300` to include integration tests. Run the separate browser suite with `node tests/layout.browser.cjs` after installing Playwright for Node.js, Chromium, Firefox and WebKit.

## Architecture

```mermaid
flowchart LR
    UI["Browser"] -->|HTTPS| Proxy["Apache"]
    Proxy -->|Unix socket| API["Rust (Axum) or FastAPI"]
    API --> Collector["ICMP collector"]
    API <--> DB[("Local SQLite")]
    Collector -->|ping| Nodes["Devices"]
    Collector --> DB
    DB --> Mail["Netwatch"]
    Mail -->|STARTTLS| SMTP["SMTP server"]
```

The [Rust](src/main.rs) and [FastAPI](netmap/app.py) servers share this Linux deployment model. Run one server per database. It serves the web UI, schedules measurements and delivers queued notifications when mail is configured. Topology, history and statistics share one local SQLite file. The [module guide](docs/architecture.md) covers both implementations.

## Documentation

| Read this | For |
| --- | --- |
| [Русское описание](README.ru.md) | Project overview and quick start in Russian |
| [User guide (Russian)](docs/guide.ru.md) | Map controls, monitoring, accounts, alerts and maintenance |
| [Project internals](docs/architecture.md) | Trace a map edit or an ICMP measurement through the code, or update the interface |
| [Screenshot gallery](docs/screenshots/README.md) | Desktop and mobile captures in both languages and how to reproduce them |
| [Friendly Pinger import](docs/guide.ru.md#импорт-friendly-pinger) · [Inventory tools](docs/guide.ru.md#дополнение-адресов-из-реестра) | Import format, address metadata and SmokePing labels |
| [Map backups](docs/guide.ru.md#перенос-карты) · [Deployment](docs/guide.ru.md#размещение) | Verification, restore, upgrades and rollback |
| [Browser tests](tests/layout.browser.cjs) · [Diagram checks](tests/diagram-quality.cjs) | Synthetic maps, interactions and layout quality |

## License

Netmap Pinger is available under the [MIT License](LICENSE).

## Contributors

[Codex](https://github.com/codex) and [Claude](https://github.com/claude) assist with this project.
