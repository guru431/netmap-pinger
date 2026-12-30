# Netmap Pinger

Netmap Pinger has a [Rust server](docs/rust.ru.md) and a FastAPI implementation sharing the browser UI, SQLite map format and account model.
Read the [quick start](README.md#getting-started) for OS prerequisites and the [module guide](docs/architecture.md) before changing the API, collector or UI.

## Run and verify

Work from the repository root. Use an active Python 3.11+ virtual environment for Python and interoperability checks.
Rebuild the Rust binary after changing [embedded assets](netmap/static/).

| Task | Command |
| --- | --- |
| Install runtime dependencies | `python -m pip install -r netmap/requirements.txt` |
| Install runtime and test dependencies | `python -m pip install -r requirements-dev.txt` |
| Start on loopback | `python -m netmap.app --port 55474` (use `--port 0` if busy) |
| Test one module | `python -m pytest -q tests/test_netmap_access.py` (substitute the relevant file) |
| Fast suite | `python -m pytest -q --durations=5` (60 s budget, [pytest.ini](pytest.ini)) |
| Full Python suite including integration | `python -m pytest -q -m "not manual" --timeout=300` |
| Browser suite | `node tests/layout.browser.cjs` (Node.js Playwright with Firefox, Chromium and WebKit) |
| Rust browser fixtures | `cargo test --locked --features fixtures`, `cargo build --locked --features fixtures`, `node tests/live.browser.cjs` |
| Rust build and fast checks | `cargo build --locked`, `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` |
| Rust integration | `cargo test --locked -- --include-ignored`, `python -m pytest -q -m integration --timeout=300 tests/test_rust_server.py tests/test_rust_auth.py tests/test_rust_transfer.py`, `node tests/rust.browser.cjs` |

Use synthetic maps and addresses for tests and [screenshots](docs/screenshots/README.md).
The fast suite and `git diff --check` should pass before handoff. Report failures and skipped checks.
Run browser tests for UI or browser API changes and both full suites before release. See [CLI smoke tests and diagram limits](docs/guide.ru.md#проверки).

## Data and access

- Run one Uvicorn worker per local database (default `var/netmap.sqlite`). [app.py](netmap/app.py) starts the collector and optional mail worker in each worker's lifespan.
- Keep probe, history and statistics updates in one [SQLite transaction](netmap/store.py). Use the SQLite Backup API for live backups.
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
