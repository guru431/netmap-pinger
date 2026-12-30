# Netmap Pinger internals

Netmap Pinger became a standalone project on 2026-11-25, when it split from the `netmap/` module of Monitoring.
The original Monitoring repository holds earlier commits and installation records.
For the running services and their connections, see the [deployment diagram](../README.md#architecture).

## Following a map request

The [Rust server](rust.ru.md) in [src](../src/main.rs) uses the same browser assets, HTTP paths and SQLite tables as FastAPI. The [HTTP](../tests/test_rust_server.py), [account](../tests/test_rust_auth.py) and [transfer](../tests/test_rust_transfer.py) tests exchange synthetic data between the implementations.

In Rust, [api.rs](../src/api.rs) checks the request origin, host and generation. [auth.rs](../src/auth.rs) verifies credentials outside the SQLite writer lock. [access.rs](../src/access.rs) selects an authorized map before reading a write body and checks it again under the lock. A default map selected for an upload stays fixed for that request. [admin.rs](../src/admin.rs) and [accounts.rs](../src/accounts.rs) implement account administration, grants, audit, quotas and probe policies.

[topology.rs](../src/api/topology.rs) decodes large uploads outside the SQLite writer lock. It rechecks access, the deployment marker and the map revision before applying changes. [model.rs](../src/model.rs) validates the graph and keeps existing measurement keys for IPv4-mapped IPv6 addresses. [names.rs](../src/model/names.rs) converts DNS labels for compatibility with the Python IDNA codec. The editor displays decoded names only if encoding them again reproduces the saved keys.

[runtime.rs](../src/runtime.rs) holds the writer, the active maps and up to eight recently viewed paused maps. [monitor.rs](../src/monitor.rs) runs a separate collector for each active map. A policy or ownership change invalidates the collector. Across topology edits, [members.rs](../src/monitor/members.rs) keeps only uninterrupted node and address bindings from the current round. Removing and re-adding a target requires a fresh measurement. Maps share a DNS cache and apply their own policies to the resolved IP. Only map 1 writes [Netwatch](../src/netwatch.rs) events. Reports pin a read transaction before releasing the writer. [migrations.rs](../src/migrations.rs) upgrades legacy tables. Test changes with [rehearse](../src/rehearse.rs) on a disposable copy.

[files.rs](../src/api/files.rs) handles conditional browser requests for embedded assets. It streams the Watch index after checking access to the initial map. History exports pin a SQLite read transaction on disk or copy an in-memory database with the Backup API before streaming. Both release the writer before waiting for a client. [dns.rs](../src/monitor/dns.rs) bounds outstanding system resolver calls, including ones whose callers timed out. The Rust mail worker keeps the outcomes of a batch until its SQLite transaction succeeds.

On Linux [release.rs](../src/release.rs) installs the running executable after matching its [build inputs](../build.rs) against Git. [install.rs](../src/release/install.rs) controls the deployment marker and rollback. [backup.rs](../src/release/backup.rs) handles snapshots and optional encrypted archives. While the marker exists the systemd listener permits measurements and reads. User changes, mail delivery and retention wait until verification finishes. See the [release procedure](rust.ru.md#обновление-службы-на-rust).

The following steps describe the corresponding Python handlers and shared browser contracts.

1. The browser's [API helper](../netmap/static/app.js) calls `mapEndpoint()` in [access.js](../netmap/static/access.js).
   Add new map routes to `mapAPIs` so requests carry the selected `map_id`. Without it the server can select the user's first accessible map.
2. [app.py](../netmap/app.py) checks mutations in `browser_boundary` (`X-Netmap-Request: 1`, `Origin` and `Sec-Fetch-Site`).
   Use `map_scope` for reads and `editable_map` for writes, polling and diagnostics. Keep authorization before large body parsing in `MapBodyRoute`.
   [access.py](../netmap/access.py) handles sessions and administration. [Accounts.map_access](../netmap/accounts.py) applies the strongest direct or group grant on shared maps. Even administrators cannot open another owner's personal map.
   For HTTP 404 the browser closes the map only when the response includes `X-Netmap-Error: map-unavailable`. A missing resource within a map leaves the editor open.
3. [model.py](../netmap/model.py) validates the graph. [MapStore.save](../netmap/store.py) matches the map ID and revision in the update itself.
   A stale revision or mismatched `X-Netmap-Generation` on preview or save returns HTTP 409 with `X-Netmap-Error: revision-conflict`.
   Reload the map and review the edit. A restart can change the generation even when the revision matches.
   Maintenance and policy forms send the generation from their own read. Polling can pass the previous
   `state_version`, revision and generation to reuse unchanged nodes until their freshness changes.
   After authorization, state requests can reuse monitors for up to eight recently viewed paused maps. `sync_monitors()` clears this cache when map ownership or activity changes.

For a new database, use [import_friendly.py](../netmap/import_friendly.py) with a [prepared Friendly Pinger bundle](guide.ru.md#импорт-friendly-pinger).
For [export](guide.ru.md#экспорт-карты), `GET /api/export?format=friendly` uses saved coordinates. In Diagram view,
`POST /api/export/diagram` accepts placement from the browser and checks it against the current map revision.
Both use [export_friendly.py](../netmap/export_friendly.py) and read access. [export.js](../netmap/static/export.js)
renders images and PDF locally from the full SVG.
For an existing map, [preview a Netmap JSON import](guide.ru.md#импорт-json) against its current revision.
To transfer history and statistics too, use [map_backup.py](../netmap/map_backup.py) and follow the [restore procedure](guide.ru.md#перенос-карты).

## Following a measurement

[monitor.py](../netmap/monitor.py) checks that the node still owns the address before attributing an in-flight result.
[MapStore.result](../netmap/store.py) records the probe, [ICMP aggregates](../netmap/statistics.py) and [history intervals](../netmap/history.py) together.
Manual [diagnostics](../netmap/diagnostics.py) operate on a saved address and leave those measurements unchanged.
An empty allowlist blocks all targets before DNS lookup. It is the default for new personal maps.
A null policy removes the network list. New personal maps still need an explicit allowance for loopback,
link-local, unspecified and multicast addresses. The collector batches up to 50 probes per transaction.
A database lock excludes a second collector and offline restore. The schema version is in SQLite `user_version`.

[Netwatch](../netmap/netwatch.py) queues mail for the initial map only. In account mode only administrators configure it.
The [SMTP child](../netmap/smtp_send.py) accepts a bounded batch on stdin and acknowledges individual messages on stdout.
[Watch navigation](../netmap/static/navigation.js) links to incident reports. See [Watch integration](guide.ru.md#интеграция-со-сводкой-watch) for index access in each authentication mode.

## Changing the interface

[index.html](../netmap/static/index.html) loads plain scripts in order. Keep the saved coordinates in the classic editor separate from the computed [diagram layout](../netmap/static/diagram.js).
Use the [current view descriptions](guide.ru.md#виды-карты) for layout changes. Consult the superseded [design](superpowers/specs/2026-11-26-network-diagram-design.md) and [plan](superpowers/plans/2026-11-26-network-diagram.md) only for historical context.

[i18n.js](../netmap/static/i18n.js) uses Russian source strings as keys in [en.js](../netmap/static/en.js). Keep numbered placeholders intact and translate only interface text.
For gallery updates, [regenerate both languages](screenshots/README.md) with [the capture script](../tools/capture_screenshots.py) and Python Playwright. The [fixture server](../src/fixtures.rs) generates the topology and ICMP samples through the Rust SQLite store. It is included only with `--features fixtures`. [The live browser check](../tests/live.browser.cjs) uses Node.js Playwright to run the same login, export and diagnostic flow with either server.
