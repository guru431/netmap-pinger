# Netmap Pinger

Netmap Pinger ships a [Rust server](docs/rust.ru.md) with an embedded browser UI.
Read the [quick start](README.md#getting-started) for OS prerequisites and the [module guide](docs/architecture.md) before changing the API, collector or UI.

## Run and verify

Work from the repository root and use Cargo with the lockfile. Install the browser target once per toolchain with `rustup target add wasm32-unknown-unknown`. Rebuild the binary after changing [embedded assets](netmap/static/) or [the shared Rust core](src/web/).

| Task | Command |
| --- | --- |
| Start on loopback | `cargo run --locked -- --port 55474` (use `--port 0` if busy) |
| Test one module | `cargo test --locked migrations::` (substitute the relevant module or test name) |
| Fast suite | `cargo test --locked` |
| Rust integration | `cargo test --locked -- --include-ignored` (includes real loopback SMTP and, on Linux, systemd socket activation) |
| Browser checks of the standard build | `cargo build --locked`, then `node tests/rust.browser.cjs` |
| Browser suite | `cargo build --locked --features fixtures`, `node tests/layout.browser.cjs` (Node.js Playwright with Firefox, Chromium and WebKit) |
| Rust browser fixtures | `cargo test --locked --features fixtures`, `cargo build --locked --features fixtures`, `node tests/live.browser.cjs` |
| Formatting and linting | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo clippy --locked -p netmap-core --target wasm32-unknown-unknown -- -D warnings` |

Use synthetic maps and addresses for tests and [screenshots](docs/screenshots/README.md).
The fast suite and `git diff --check` should pass before handoff. Report failures and skipped checks.
Run browser tests for UI or browser API changes and the integration and browser suites before release. See [CLI smoke tests and diagram limits](docs/guide.ru.md#проверки).

## Data and access

- Run one server per local database (default `var/netmap-rust.sqlite`). [Rust runtime](src/runtime.rs) starts the collector and optional mail worker.
- Keep probe, history and statistics updates in one [SQLite transaction](src/store.rs). Use the SQLite Backup API for live backups.
- [Friendly Pinger import](docs/guide.ru.md#импорт-friendly-pinger) needs a new file path. Verify [single-map backups](docs/guide.ru.md#перенос-карты) and stop the destination service before restore.
- Authorize every map endpoint. Admins open the initial map by default. Other users need grants on shared maps. Personal maps are owner-only.
- Preserve browser mutation checks, optimistic topology revisions and generation checks. Enforce [probe policies](docs/guide.ru.md#аккаунты-и-карты) on the resolved IP for polling and diagnostics.
- Bind direct runs to loopback. For shared access use HTTPS at the proxy, a private backend socket and explicit `NETMAP_HOSTS`.
  Require app sessions (`NETMAP_ACCOUNTS=1`) or, in legacy single-map mode only, Apache Basic Auth for both the page and API.

## Publication and operations

- Keep real topology, exports, databases, SMTP settings, credentials, password files, runtime data and production configuration out of Git.
- Leave the administrator password with the owner. Use a separate view-only account for automated production map and Watch checks.
- Ask first unless already authorized to push, publish, change visibility, deploy, interrupt service, delete data or send messages. Push and deployment require separate authorization.
- Read [hosting](docs/guide.ru.md#размещение) before editing [generic systemd and Apache examples](netmap/deploy/). For updates follow [pinned release, verification and rollback](docs/guide.ru.md#выкладка-фиксированного-коммита).
