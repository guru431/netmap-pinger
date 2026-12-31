# Netmap Pinger internals

Netmap Pinger became a standalone project on 2026-11-25, when it split from the `netmap/` module of Monitoring.
The original Monitoring repository holds earlier commits and installation records.
For the running services and their connections, see the [deployment diagram](../README.md#architecture).

## Following a map request

The [Rust server](rust.ru.md) is in [src](../src/main.rs). The [migration tests](../src/migrations/tests.rs) create synthetic databases with earlier SQLite schemas. [Cargo integration tests](../tests/server_process.rs) exercise SMTP acknowledgements and, on Linux, systemd activation, authorization and the deployment guard against a real server process.

In Rust, [api.rs](../src/api.rs) checks the request origin, host and generation. [auth.rs](../src/auth.rs) verifies credentials outside the SQLite writer lock. [access.rs](../src/access.rs) selects an authorized map before reading a write body and checks it again under the lock. A default map selected for an upload stays fixed for that request. [admin.rs](../src/admin.rs) and [accounts.rs](../src/accounts.rs) implement account administration, grants, audit, quotas and probe policies.

[topology.rs](../src/api/topology.rs) decodes large uploads outside the SQLite writer lock. It rechecks access, the deployment marker and the map revision before applying changes. [model.rs](../src/model.rs) validates the graph and keeps existing measurement keys for IPv4-mapped IPv6 addresses. [names.rs](../src/web/src/names.rs) converts DNS labels for compatibility with the Python IDNA codec. The editor displays decoded names only if encoding them again reproduces the saved keys.

[runtime.rs](../src/runtime.rs) holds the writer, the active maps and up to eight recently viewed paused maps. [monitor.rs](../src/monitor.rs) runs a separate collector for each active map. A policy or ownership change invalidates the collector. Across topology edits, [members.rs](../src/monitor/members.rs) keeps only uninterrupted node and address bindings from the current round. Removing and re-adding a target requires a fresh measurement. Maps share a DNS cache and apply their own policies to the resolved IP. Only map 1 writes [Netwatch](../src/netwatch.rs) events. Reports pin a read transaction before releasing the writer. [migrations.rs](../src/migrations.rs) upgrades legacy tables. Test changes with [rehearse](../src/rehearse.rs) on a disposable copy.

[files.rs](../src/api/files.rs) handles conditional browser requests for embedded assets. It streams the Watch index after checking access to the initial map. History exports pin a SQLite read transaction on disk or copy an in-memory database with the Backup API before streaming. Both release the writer before waiting for a client. [dns.rs](../src/monitor/dns.rs) bounds outstanding system resolver calls, including ones whose callers timed out. The Rust mail worker keeps the outcomes of a batch until its SQLite transaction succeeds.

On Linux [release.rs](../src/release.rs) installs the running executable after matching its [build inputs](../build.rs) against Git. [install.rs](../src/release/install.rs) controls the deployment marker and rollback. [backup.rs](../src/release/backup.rs) handles snapshots and optional encrypted archives. While the marker exists the systemd listener permits measurements and reads. User changes, mail delivery and retention wait until verification finishes. See the [release procedure](rust.ru.md#обновление-службы-на-rust).

The browser's [API helper](../netmap/static/app.js) calls `mapEndpoint()` in [access.js](../netmap/static/access.js). Add new map routes to `mapAPIs` so requests carry the selected `map_id`. The browser closes a map after HTTP 404 only if the response carries `X-Netmap-Error: map-unavailable`. A stale revision or generation returns HTTP 409 with `X-Netmap-Error: revision-conflict`.

[import.rs](../src/import.rs) reads a [Friendly Pinger bundle](guide.ru.md#импорт-friendly-pinger) and [friendly.rs](../src/friendly.rs) exports saved or diagram coordinates. [export.js](../netmap/static/export.js) renders images locally from SVG. [export.rs](../src/web/src/export.rs) calculates image dimensions and bend order and writes the PDF around the browser's original JPEG. [map_backup.rs](../src/map_backup.rs) transfers one map with its history and statistics.

## Following a measurement

[monitor.rs](../src/monitor.rs) confirms that the node still owns an address before attributing an in-flight result. [store.rs](../src/store.rs) records the probe, [ICMP aggregates](../src/statistics.rs) and [history intervals](../src/history.rs) together. [Manual diagnostics](../src/diagnostics.rs) use a saved address and leave measurements untouched.

The collector and manual ping share the [ICMP implementation](../src/icmp.rs). Manual ping streams ten results and a summary over NDJSON. Native echo uses Linux ping sockets or Windows IP Helper, with a system ping fallback. A blocking call holds its reservation until it returns, including when a client disconnects.

An empty allowlist blocks targets before DNS lookup. It is the default for new personal maps. A null policy removes the network list. New personal maps still need an explicit allowance for loopback, link-local, unspecified and multicast addresses. A database lock excludes a second collector and offline restore. SQLite stores the schema version in `user_version`.

[Netwatch](../src/netwatch.rs) queues mail for the initial map. In account mode only administrators configure it. [Watch navigation](../netmap/static/navigation.js) links to incident reports. See [Watch integration](guide.ru.md#интеграция-со-сводкой-watch) for access to the index and reports.

## Changing the interface

The [Cargo workspace](../Cargo.toml) builds the server and [netmap-core](../src/web/src/lib.rs) with a single lockfile. Install `wasm32-unknown-unknown` using rustup before building. [build.rs](../build.rs) compiles the browser module into Cargo's output directory, then [files.rs](../src/api/files.rs) embeds it and serves it as `static/netmap.wasm`. The release manifest covers the Rust sources and build configuration. No generated WebAssembly goes into Git.

[index.html](../netmap/static/index.html) loads plain scripts in order. [core.js](../netmap/static/core.js) instantiates the module before the first state request. [wasm.rs](../src/web/src/wasm.rs) owns a byte buffer for synchronous calls. The browser measures text and supplies locale-specific sorting. [diagram.rs](../src/web/src/diagram.rs) computes the layout and routes, and [diagram.js](../netmap/static/diagram.js) renders them. Keep those positions separate from the [classic geometry](../src/web/src/geometry.rs).

The [editor](../src/web/src/editor.rs) shares address normalization, status aggregation and diagnostic limits with the server. [nodes.rs](../src/web/src/nodes.rs) builds a search index and calculates site summaries. The [access preview](../src/web/src/access.rs) shares the server's target quota rule. Local previews never grant permission to probe or save a target. [watch.rs](../src/web/src/watch.rs) parses and matches the report index in the page. [reports.rs](../src/web/src/reports.rs) supplies history and chart geometry to the DOM and Canvas views.
Use the [current view descriptions](guide.ru.md#виды-карты) for layout changes. Consult the superseded [design](superpowers/specs/2026-11-26-network-diagram-design.md) and [plan](superpowers/plans/2026-11-26-network-diagram.md) only for historical context.

[i18n.js](../netmap/static/i18n.js) uses Russian source strings as keys in [en.js](../netmap/static/en.js). Keep numbered placeholders intact and translate only interface text.
For gallery updates, [regenerate both languages](screenshots/README.md) with [the capture script](../tools/capture-screenshots.cjs) and Playwright for Node.js. The [fixture server](../src/fixtures.rs) generates the topology and ICMP samples through the Rust SQLite store. It is included only with `--features fixtures`. [The live browser check](../tests/live.browser.cjs) runs login, export and diagnostics against the Rust fixture. [Layout checks](../tests/layout.browser.cjs) load assets, CSP and [synthetic graphs](../src/fixtures/diagrams.rs) from the same binary. Only the login fixture serves `/fixtures/diagrams.json`.
