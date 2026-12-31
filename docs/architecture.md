# Netmap Pinger internals

Netmap Pinger became a standalone project on 2026-11-25, when it split from the `netmap/` module of Monitoring.
The original Monitoring repository holds earlier commits and installation records.
For the running services and their connections, see the [deployment diagram](../README.md#architecture).

## Following a map request

The [Rust server](rust.ru.md) is in [src](../src/main.rs). The former FastAPI implementation provides fixtures for [HTTP](../tests/test_rust_server.py), [account](../tests/test_rust_auth.py) and [transfer](../tests/test_rust_transfer.py) compatibility checks against existing SQLite data.

In Rust, [api.rs](../src/api.rs) checks the request origin, host and generation. [auth.rs](../src/auth.rs) verifies credentials outside the SQLite writer lock. [access.rs](../src/access.rs) selects an authorized map before reading a write body and checks it again under the lock. A default map selected for an upload stays fixed for that request. [admin.rs](../src/admin.rs) and [accounts.rs](../src/accounts.rs) implement account administration, grants, audit, quotas and probe policies.

[topology.rs](../src/api/topology.rs) decodes large uploads outside the SQLite writer lock. It rechecks access, the deployment marker and the map revision before applying changes. [model.rs](../src/model.rs) validates the graph and keeps existing measurement keys for IPv4-mapped IPv6 addresses. [names.rs](../src/model/names.rs) converts DNS labels for compatibility with the Python IDNA codec. The editor displays decoded names only if encoding them again reproduces the saved keys.

[runtime.rs](../src/runtime.rs) holds the writer, the active maps and up to eight recently viewed paused maps. [monitor.rs](../src/monitor.rs) runs a separate collector for each active map. A policy or ownership change invalidates the collector. Across topology edits, [members.rs](../src/monitor/members.rs) keeps only uninterrupted node and address bindings from the current round. Removing and re-adding a target requires a fresh measurement. Maps share a DNS cache and apply their own policies to the resolved IP. Only map 1 writes [Netwatch](../src/netwatch.rs) events. Reports pin a read transaction before releasing the writer. [migrations.rs](../src/migrations.rs) upgrades legacy tables. Test changes with [rehearse](../src/rehearse.rs) on a disposable copy.

[files.rs](../src/api/files.rs) handles conditional browser requests for embedded assets. It streams the Watch index after checking access to the initial map. History exports pin a SQLite read transaction on disk or copy an in-memory database with the Backup API before streaming. Both release the writer before waiting for a client. [dns.rs](../src/monitor/dns.rs) bounds outstanding system resolver calls, including ones whose callers timed out. The Rust mail worker keeps the outcomes of a batch until its SQLite transaction succeeds.

On Linux [release.rs](../src/release.rs) installs the running executable after matching its [build inputs](../build.rs) against Git. [install.rs](../src/release/install.rs) controls the deployment marker and rollback. [backup.rs](../src/release/backup.rs) handles snapshots and optional encrypted archives. While the marker exists the systemd listener permits measurements and reads. User changes, mail delivery and retention wait until verification finishes. See the [release procedure](rust.ru.md#обновление-службы-на-rust).

The browser's [API helper](../netmap/static/app.js) calls `mapEndpoint()` in [access.js](../netmap/static/access.js). Add new map routes to `mapAPIs` so requests carry the selected `map_id`. The browser closes a map after HTTP 404 only if the response carries `X-Netmap-Error: map-unavailable`. A stale revision or generation returns HTTP 409 with `X-Netmap-Error: revision-conflict`.

[import.rs](../src/import.rs) reads a [Friendly Pinger bundle](guide.ru.md#импорт-friendly-pinger) and [friendly.rs](../src/friendly.rs) exports saved or diagram coordinates. [export.js](../netmap/static/export.js) renders images and PDF locally from SVG. [map_backup.rs](../src/map_backup.rs) transfers one map with its history and statistics.

## Following a measurement

[monitor.rs](../src/monitor.rs) confirms that the node still owns an address before attributing an in-flight result. [store.rs](../src/store.rs) records the probe, [ICMP aggregates](../src/statistics.rs) and [history intervals](../src/history.rs) together. [Manual diagnostics](../src/diagnostics.rs) use a saved address and leave measurements untouched.

An empty allowlist blocks targets before DNS lookup. It is the default for new personal maps. A null policy removes the network list. New personal maps still need an explicit allowance for loopback, link-local, unspecified and multicast addresses. A database lock excludes a second collector and offline restore. SQLite stores the schema version in `user_version`.

[Netwatch](../src/netwatch.rs) queues mail for the initial map. In account mode only administrators configure it. [Watch navigation](../netmap/static/navigation.js) links to incident reports. See [Watch integration](guide.ru.md#интеграция-со-сводкой-watch) for access to the index and reports.

## Changing the interface

[index.html](../netmap/static/index.html) loads plain scripts in order. Keep the saved coordinates in the classic editor separate from the computed [diagram layout](../netmap/static/diagram.js).
Use the [current view descriptions](guide.ru.md#виды-карты) for layout changes. Consult the superseded [design](superpowers/specs/2026-11-26-network-diagram-design.md) and [plan](superpowers/plans/2026-11-26-network-diagram.md) only for historical context.

[i18n.js](../netmap/static/i18n.js) uses Russian source strings as keys in [en.js](../netmap/static/en.js). Keep numbered placeholders intact and translate only interface text.
For gallery updates, [regenerate both languages](screenshots/README.md) with [the capture script](../tools/capture_screenshots.py) and Python Playwright. The [fixture server](../src/fixtures.rs) generates the topology and ICMP samples through the Rust SQLite store. It is included only with `--features fixtures`. [The live browser check](../tests/live.browser.cjs) uses Node.js Playwright to run the same login, export and diagnostic flow against the Rust fixture.
