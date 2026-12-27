"""LAN/VPN web application. Run one worker: the ICMP scheduler lives in its lifespan."""
from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack, asynccontextmanager, suppress
from email.utils import make_msgid
from functools import lru_cache, partial
from ipaddress import ip_address
import json
import logging
import math
import os
from pathlib import Path
from secrets import token_urlsafe
import shutil
import subprocess
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import iterate_in_threadpool, run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .access import (MAX_ID, LEVELS, LoginAttempts, PasswordWorkers, permits_address, probe_network,
                     require_admin, require_user, router, verify_generation)
from .accounts import Accounts, QuotaExceeded, password_bytes
from .diagnostics import Diagnostics
from .export_friendly import DiagramLayout, export_friendly
from .history import History
from .model import (MAX_BODY_BYTES, AddressText, Channel, Graph, IperfSettings, Node, Settings, StrictModel, TCPPorts,
                    address, replacement_preview, stored_graph)
from .monitor import DNSCache, Monitor, SocketDNS, probe_env, resolve_host
from .netwatch import MAIL_SHUTDOWN_TIMEOUT, DeliveryError, send_bounded, smtp_config
from .password import PasswordFile
from .store import Conflict, Store, writer_lock
from .timezones import local_time, zone_name

ROOT = Path(__file__).resolve().parent
DEFAULT_DB = ROOT.parent / "var" / "netmap.sqlite"
LARGE_BODY_PATHS = {"/api/map", "/api/map/preview", "/api/export/diagram"}
RELEASE_GUARD_SUFFIX = ".deploying"
LOG = logging.getLogger(__name__)
MapId = Annotated[int | None, Query(ge=1, le=MAX_ID)]


def validate_period(since: float, until: float, *, status_code: int):
    if not math.isfinite(since) or not math.isfinite(until) or since >= until:
        raise HTTPException(status_code, "Начало периода должно быть раньше конца")


class DiagnosticTarget(BaseModel, extra="forbid"):
    node_id: str = Field(min_length=1, max_length=100)
    target: str = Field(min_length=1, max_length=253)


class ProbeRequest(DiagnosticTarget):
    command: Literal["ping", "trace"]


class IperfRequest(DiagnosticTarget):
    command: Literal["iperf", "iperf-reverse"]
    options: IperfSettings = Field(default_factory=IperfSettings)


class TCPRequest(DiagnosticTarget):
    command: Literal["tcp"]
    ports: TCPPorts | None = None


DiagnosticRequest = Annotated[ProbeRequest | IperfRequest | TCPRequest, Body(discriminator="command")]


class TargetRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)


class MaintenanceWindow(StrictModel):
    node_id: str | None = Field(default=None, max_length=100)
    site: str | None = Field(default=None, max_length=100)
    since: float = Field(ge=-62135596800, le=253402214400)
    until: float = Field(ge=-62135596800, le=253402214400)
    reason: str = Field(min_length=1, max_length=500)
    suppress_mail: bool = False


class MaintenanceMail(BaseModel):
    suppress_mail: bool
    version: int | None = Field(default=None, ge=0, le=MAX_ID)


class BodyLimit:
    """Bound bytes before JSON parsing, including requests without Content-Length."""

    def __init__(self, app, limit=MAX_BODY_BYTES):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in {"GET", "HEAD", "OPTIONS"}:
            return await self.app(scope, receive, send)
        path = scope["path"]
        large = path in LARGE_BODY_PATHS or path.removeprefix(scope.get("root_path", "")) in LARGE_BODY_PATHS
        limit = self.limit if large else min(self.limit, 8192 if "/probe-policy" in path or path.endswith("personal-probe-policy") else 4096)
        if path.endswith("/api/map/addresses"):
            limit = min(self.limit, 512 * 1024)
        consumed = 0

        async def limited_receive():
            nonlocal consumed
            message = await receive()
            if message["type"] == "http.request":
                consumed += len(message.get("body", b""))
                if consumed > limit:
                    raise HTTPException(413, "Размер запроса превышает допустимый объём")
            return message

        await self.app(scope, limited_receive, send)


def resolve_map(request: Request, map_id: int | None, *, allow_empty=False):
    app = request.app.state
    if not app.accounts_mode:
        if map_id not in (None, 1):
            raise HTTPException(404, "Карта не найдена", headers={"X-Netmap-Error": "map-unavailable"})
        return app.monitor, None, {"id": 1, "access": 2, "personal": False}
    user = require_user(request)
    entry = next(app.accounts.map_access(user, map_id), None)
    if entry is None and not (allow_empty and map_id is None):
        raise HTTPException(404, "Карта не найдена", headers={"X-Netmap-Error": "map-unavailable"})
    monitor = (app.monitors.get(entry["id"]) or app.snapshot_monitor(entry["id"])) if entry else None
    return monitor, user, entry


async def map_scope(request: Request, map_id: MapId = None):
    return resolve_map(request, map_id)


async def editable_map(scope=Depends(map_scope)):
    monitor, user, entry = scope
    if entry["access"] != 2:
        raise HTTPException(403, "Карта доступна только для просмотра")
    return monitor, user, entry


class MapBodyRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def authorized(request):
            if self.path in LARGE_BODY_PATHS or self.path in {"/api/diagnostics", "/api/map/target-check", "/api/map/addresses"}:
                raw_id = request.query_params.get("map_id")
                try:
                    map_id = int(raw_id) if raw_id is not None else None
                    if map_id is not None and not 1 <= map_id <= MAX_ID:
                        raise ValueError
                except ValueError:
                    raise HTTPException(422, "Некорректный ID карты") from None
                scope = resolve_map(request, map_id)
                if self.path != "/api/export/diagram":
                    await editable_map(scope)
            try:
                return await handler(request)
            except RequestValidationError as exc:
                if self.path == "/api/map/addresses":
                    return JSONResponse({"detail": "Проверьте значения полей"}, status_code=422)
                for error in exc.errors():
                    if error["type"] == "duplicate_address_metadata":
                        return JSONResponse({"detail": {"message": "Эти строки адресов обозначают одну цель: {0}",
                                                        "params": [error["ctx"]["rows"]]}}, status_code=422)
                # The editor needs the offending field, never an echo of the complete request.
                error = exc.errors()[0]
                location = [value[:100] if isinstance(value, str) else value for value in error["loc"]]
                return JSONResponse({"detail": [{"loc": location, "type": error["type"],
                                                  "msg": error["msg"][:512]}]}, status_code=422)

        return authorized


def can_configure_netwatch(user, entry):
    return user is None or (user["admin"] and entry["id"] == 1)


def map_payload(graph, user, entry):
    payload = graph.model_dump() if isinstance(graph, Graph) else graph
    if not can_configure_netwatch(user, entry):
        payload["settings"]["netwatch_recipient"] = ""
    return payload


def preserve_netwatch(graph, current, user, entry):
    if can_configure_netwatch(user, entry):
        return
    if entry["id"] == 1:
        settings = current.settings
        flags = {node.id: node.netwatch for node in current.nodes}
    else:
        settings, flags = Settings(), {}
    graph.settings.netwatch_recipient = settings.netwatch_recipient
    graph.settings.netwatch_minutes = settings.netwatch_minutes
    for node in graph.nodes:
        node.netwatch = flags.get(node.id, entry["id"] == 1 and Node.model_fields["netwatch"].default)


def export_map(graph):
    return graph.model_dump_json().encode("utf-8")


def revision_conflict(message):
    return HTTPException(409, message, headers={"X-Netmap-Error": "revision-conflict"})


def validate_replacement(graph, monitor, user, entry, accounts, body_limit, import_revision, *, preview=False):
    if import_revision is not None:
        graph.revision = import_revision
    current = monitor.store.graph()
    if graph.revision != current.revision:
        raise revision_conflict("Карта изменена в другом окне. Обновите страницу и повторите правку.")
    preserve_netwatch(graph, current, user, entry)
    if len(export_map(graph.model_copy(update={"revision": graph.revision + 1}))) > body_limit:
        # Existing larger maps can still be reduced without an all-or-nothing rewrite.
        if len(export_map(graph)) >= len(export_map(current)):
            raise HTTPException(413, "После нормализации карта превышает допустимый размер")
    previous = {target for node in current.nodes if node.enabled for target in node.addresses}
    for node in graph.nodes:
        if node.enabled:
            for target in node.addresses:
                # Owners can prepare a new personal topology while awaiting the first allowance.
                if (target not in previous and numeric_target(target) and not monitor.permits(target)
                        and not (entry["personal"] and monitor.blocked())):
                    raise HTTPException(422, {"message": "Адрес {0} запрещён политикой опроса", "params": [target]})
    if entry["personal"] and not preview:
        try:
            accounts.check_quota(user["id"], graph=graph, map_id=entry["id"])
        except QuotaExceeded as exc:
            raise HTTPException(409, exc.detail) from None
    return current


def numeric_target(target):
    try:
        return ip_address(target)
    except ValueError:
        return None


async def resolve_target(monitor, target, state, *, fresh=False):
    if numeric_target(target):
        return target
    try:
        timeout = min(monitor.settings.timeout, 5)
        resolver = state.interactive_resolver if isinstance(monitor.resolver, SocketDNS) else monitor.resolver
        async with asyncio.timeout(timeout * 2), state.interactive_dns:
            if monitor.blocked():
                return None
            if not fresh:
                return await monitor.cache.lookup(resolver, target, timeout)
            return await resolver(target, timeout)
    except TimeoutError:
        return None


def create_app(db_path=DEFAULT_DB, *, monitoring=True, probe=None, body_limit=MAX_BODY_BYTES,
               diagnostics=None) -> FastAPI:
    release_guard = Path(str(db_path) + RELEASE_GUARD_SUFFIX)
    password_path = os.environ.get("NETMAP_PASSWORD_FILE")
    password_file = PasswordFile(Path(password_path)) if password_path else None
    accounts_required = os.environ.get("NETMAP_ACCOUNTS") == "1"
    history_days = int(os.getenv("NETMAP_HISTORY_RETENTION_DAYS", 0))
    audit_days = int(os.getenv("NETMAP_AUDIT_RETENTION_DAYS", 0))
    if min(history_days, audit_days) < 0:
        raise ValueError("Retention days cannot be negative")
    watch_path = os.environ.get("NETMAP_WATCH_INDEX")
    watch_index = Path(watch_path) if watch_path else None

    @asynccontextmanager
    async def lifespan(app):
        with writer_lock(db_path):
            async with running(app):
                yield

    @asynccontextmanager
    async def running(app):
        smtp = smtp_config()
        mailer = partial(send_bounded, **smtp) if monitoring and smtp else None
        store = Store(db_path)
        tasks = set()
        resolvers = []
        mail_task = None
        try:
            accounts = Accounts(store.conn)
            app.state.store, app.state.accounts = store, accounts
            app.state.generation = token_urlsafe(16)
            app.state.accounts_mode = accounts_required or accounts.enabled()
            app.state.login_attempts = LoginAttempts()
            app.state.password_attempts = LoginAttempts(source_limit=30, account_limit=5)
            app.state.login_workers = PasswordWorkers(2, 12)
            app.state.password_workers = PasswordWorkers(1, 3)
            app.state.diagnostics = diagnostics or Diagnostics()
            app.state.mailer = mailer
            app.state.test_mail_busy = False
            local_time(0)  # Validate the configured IANA zone at startup.
            app.state.history_slots = asyncio.Semaphore(3)
            app.state.interactive_dns = asyncio.Semaphore(3)
            getent = os.name != "nt" and shutil.which("getent", path=probe_env()["PATH"])

            def make_resolver(limit):
                if getent:
                    return resolve_host
                resolver = SocketDNS(limit)
                resolvers.append(resolver)
                return resolver

            app.state.interactive_resolver = make_resolver(3)
            app.state.checking = set()
            app.state.monitors = {}
            app.state.policies = {}
            app.state.paused_maps = {}

            def load_policy(map_id):
                row = store.conn.execute("SELECT networks FROM map_probe_policy WHERE map_id=?", (map_id,)).fetchone()
                app.state.policies.pop(map_id, None)
                if row is not None:
                    app.state.policies[map_id] = tuple(dict.fromkeys(map(probe_network, json.loads(row["networks"]))))

            for row in store.conn.execute("SELECT map_id FROM map_probe_policy"):
                load_policy(row["map_id"])
            app.state.load_policy = load_policy
            monitor_tasks = {}
            limits = {}
            owner_limits = {}
            cache = DNSCache()
            for original, probes, dns in (("initial", 48, 3), ("shared", 8, 1), ("personal", 8, 1)):
                limits[original] = {"probe_limit": asyncio.Semaphore(probes),
                                    "dns_limit": asyncio.Semaphore(dns), "resolver": make_resolver(dns)}

            def start_task(awaitable):
                task = asyncio.create_task(awaitable)
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                return task

            def make_monitor(map_id):
                load_policy(map_id)
                personal = store.conn.execute("""SELECT owner_id, guard_local FROM map_owners
                    JOIN personal_usage USING(map_id) WHERE map_id=?""", (map_id,)).fetchone()
                owner = personal["owner_id"] if personal else None
                if owner is not None and owner not in owner_limits:
                    owner_limits[owner] = (asyncio.Semaphore(4), asyncio.Semaphore(1))
                pool = "initial" if map_id == 1 else "personal" if personal else "shared"

                def permits(target):
                    networks = app.state.policies.get(map_id)
                    if personal and personal["guard_local"] and networks is None:
                        ip = ip_address(target)
                        ip = getattr(ip, "ipv4_mapped", None) or ip
                        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                            return False
                    return permits_address(target, networks)

                monitor = Monitor(store.for_map(map_id), netwatch_mail=map_id == 1 and mailer is not None,
                                  check_ping=probe is None and map_id == 1, permits=permits,
                                  blocked=lambda: app.state.policies.get(map_id) == (), cache=cache,
                                  owner=owner, owner_limits=owner_limits.get(owner),
                                  workers=48 if map_id == 1 else 4, **limits[pool], **({"probe": probe} if probe else {}))
                return monitor

            # Keep conditional reads cheap without retaining every archived graph or starting a collector.
            app.state.snapshot_monitor = lru_cache(maxsize=8)(make_monitor)

            def sync_monitors():
                app.state.snapshot_monitor.cache_clear()
                eligible = accounts.monitor_maps()
                paused = {map_id: reason for map_id, reason in eligible.items() if reason}
                active = eligible.keys() - paused.keys()
                owners = dict(store.conn.execute("SELECT map_id,owner_id FROM map_owners"))
                for removed in owner_limits.keys() - set(owners.values()):
                    del owner_limits[removed]
                for map_id in app.state.monitors.keys() - active - {1}:
                    del app.state.monitors[map_id]
                    task = monitor_tasks.pop(map_id, None)
                    if task is not None:
                        task.cancel()
                for map_id in active:
                    existing = app.state.monitors.get(map_id)
                    if existing and existing.owner == owners.get(map_id):
                        continue
                    task = monitor_tasks.pop(map_id, None)
                    if task is not None:
                        task.cancel()
                    monitor = app.state.monitors[map_id] = make_monitor(map_id)
                    if monitoring:
                        monitor_tasks[map_id] = start_task(monitor.run())
                app.state.paused_maps = paused

            app.state.sync_monitors = sync_monitors
            app.state.monitor = app.state.monitors[1] = make_monitor(1)
            if monitoring:
                monitor_tasks[1] = start_task(app.state.monitor.run())
            if app.state.accounts_mode:
                with store.conn:
                    store.conn.execute("BEGIN IMMEDIATE")
                    accounts.sync_pauses(None)
                sync_monitors()

            async def prune():
                while True:
                    if not release_guard.exists():
                        now = app.state.monitor.now()
                        if history_days:
                            for map_id, in store.conn.execute("SELECT id FROM topology").fetchall():
                                with store.conn:
                                    store.for_map(map_id).history.prune(now - history_days * 86400)
                                await asyncio.sleep(0)
                        if audit_days:
                            accounts.prune(now - audit_days * 86400)
                    await asyncio.sleep(3600)

            if monitoring and (history_days or audit_days):
                start_task(prune())
            if mailer is not None:
                def mail_finished(task):
                    if not task.cancelled() and task.exception() is not None:
                        store.netwatch.delivery["status"] = "stopped"
                        LOG.error("Netwatch delivery task stopped", exc_info=task.exception())

                mail_task = start_task(store.netwatch.deliver(
                    mailer, lambda: "" if release_guard.exists() else app.state.monitor.settings.netwatch_recipient, batch=True,
                ))
                mail_task.add_done_callback(mail_finished)
            yield
        finally:
            store.netwatch.stop()
            for task in tasks - {mail_task}:
                task.cancel()
            try:
                if mail_task is not None:
                    with suppress(asyncio.CancelledError, Exception):
                        await asyncio.wait_for(mail_task, MAIL_SHUTDOWN_TIMEOUT)
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                for resolver in resolvers:
                    resolver.close()
                store.close()

    app = FastAPI(title="Netmap Pinger", lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.router.route_class = MapBodyRoute
    hosts = os.environ.get("NETMAP_HOSTS", "127.0.0.1,localhost,[::1]").split(",")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[h.strip() for h in hosts])
    app.add_middleware(BodyLimit, limit=body_limit)
    app.include_router(router)

    @app.middleware("http")
    async def browser_boundary(request: Request, call_next):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            try:
                origin_url = urlsplit(origin) if origin else None
            except ValueError:
                return JSONResponse({"detail": "Некорректный Origin"}, status_code=403)
            if (request.headers.get("x-netmap-request") != "1"
                    or request.headers.get("sec-fetch-site") == "cross-site"
                    or (origin_url and (origin_url.netloc != request.headers.get("host")
                                        or origin_url.scheme != request.url.scheme))):
                return JSONResponse({"detail": "Изменения разрешены только из этой веб-карты"}, status_code=403)
            if release_guard.exists():
                return JSONResponse({"detail": "Идёт проверка новой версии. Повторите позже."}, status_code=503)
        static = request.url.path.removeprefix(request.scope.get("root_path", "")).startswith("/static/")
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-cache" if static else "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        return response

    @app.get("/")
    async def index():
        return FileResponse(ROOT / "static" / "index.html")

    @app.get("/api/state")
    async def state(request: Request, map_id: MapId = None, revision: int | None = Query(None, ge=0),
                    generation: str | None = Query(None, max_length=100),
                    state_version: str | None = Query(None, max_length=64),
                    selected_node: str | None = Query(None, max_length=100)):
        monitor, user, entry = resolve_map(request, map_id, allow_empty=True)
        current_generation = request.app.state.generation
        known_revision = revision if generation == current_generation else None
        snapshot = (monitor.snapshot(known_revision=known_revision, selected_node=selected_node, state_version=state_version,
                                     access=(entry["access"], user["id"] if user else None),
                                     paused=entry is not None and entry["id"] in request.app.state.paused_maps)
                    if monitor else {"graph": None})
        snapshot["generation"] = current_generation
        snapshot["timezone"] = zone_name()
        if snapshot.get("graph"):
            display = {}
            for node in snapshot["graph"]["nodes"]:
                for target in node["addresses"]:
                    if "xn--" in target:
                        with suppress(UnicodeError):
                            display[target] = target.encode("ascii").decode("idna")
            snapshot["idna"] = display
        snapshot["netwatch_ready"] = bool(monitor and monitor.netwatch_mail and monitor.settings.netwatch_recipient)
        if user is None:
            snapshot["password_change"] = password_file is not None and request.url.scheme == "https"
            return snapshot
        snapshot["account"] = {"username": user["username"], "admin": bool(user["admin"])}
        snapshot["map_id"] = entry["id"] if entry else None
        snapshot["access"] = LEVELS[entry["access"]] if entry else None
        snapshot["personal"] = bool(entry and entry["personal"])
        snapshot["monitoring_paused"] = request.app.state.paused_maps.get(entry["id"]) if entry else None
        snapshot["netwatch_settings"] = bool(entry and can_configure_netwatch(user, entry))
        snapshot["probe_blocked"] = bool(monitor and monitor.blocked())
        snapshot["probe_restricted"] = bool(entry and request.app.state.policies.get(entry["id"]) is not None)
        snapshot["watch_navigation"] = bool(entry and entry["id"] == 1 and watch_index)
        if entry and "graph" in snapshot:
            map_payload(snapshot["graph"], user, entry)
        return snapshot

    @app.post("/api/password")
    async def change_password(request: Request):
        if password_file is None or request.app.state.accounts_mode:
            raise HTTPException(404, "Смена пароля недоступна")
        if (request.url.scheme != "https"
                or request.headers.get("origin") != f"https://{request.headers.get('host')}"):
            raise HTTPException(403, "Смена пароля доступна только из настроек Netmap по HTTPS")
        if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Откройте форму смены пароля в настройках Netmap")

        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 4096:
                raise HTTPException(413, "Запрос смены пароля слишком большой")
            body.extend(chunk)
        try:
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError
            current = password_bytes(data.get("current"))
            replacement = password_bytes(data.get("replacement"))
        except (ValueError, RecursionError):
            raise HTTPException(400, "Пароль должен занимать до 72 байт и не содержать переносов строк") from None
        if len(data["replacement"]) < 12 or replacement == current:
            raise HTTPException(400, "Введите другой пароль длиной не менее 12 символов")
        try:
            changed = await asyncio.to_thread(password_file.change, current, replacement)
        except (OSError, subprocess.SubprocessError):
            if password_file.htpasswd is None:
                LOG.error("htpasswd was not found on the service PATH")
                raise HTTPException(503, "Для смены пароля на сервере требуется htpasswd") from None
            LOG.error("Could not update the Netmap password file")
            raise HTTPException(503, "Не удалось сохранить пароль. Повторите попытку позже") from None
        if not changed:
            raise HTTPException(400, "Текущий пароль неверен")
        return {"changed": True}

    @app.get("/api/health")
    async def health(request: Request):
        monitor = request.app.state.monitor
        info = monitor.health()
        mail_status = request.app.state.store.netwatch.delivery["status"]
        if request.app.state.accounts_mode:
            info = {key: info[key] for key in ("alive", "ready", "status", "last_completed", "last_progress")}
        else:
            info["mail_status"] = mail_status
        return JSONResponse(info, status_code=200 if info["ready"] else 503)

    if os.getenv("NETMAP_METRICS") == "1":
        @app.get("/api/metrics")
        async def metrics(request: Request):
            peer = request.client
            if peer and peer.host and not (numeric_target(peer.host) and ip_address(peer.host).is_loopback):
                raise HTTPException(403, "Метрики доступны только локально")
            state = request.app.state
            collector = state.monitor.health()
            mail = state.store.netwatch.health(state.monitor.now())
            gauges = {k: collector[k] for k in ("targets", "completed", "ping_error", "exceeds_interval")}
            gauges.update(clock_error=state.monitor.clock_error, round_seconds=collector["duration"],
                          outbox_queued=mail["queued"], outbox_oldest_seconds=mail["oldest_age"])
            gauges.update({k + "_bytes": v for k, v in state.store.sizes().items()})
            lines = []
            for key, value in gauges.items():
                lines.extend([f"# TYPE netmap_{key} gauge", f"netmap_{key} {float(value or 0)}"])
            lines.append("# TYPE netmap_nodes gauge")
            for key, count in state.monitor.snapshot()["counts"].items():
                lines.append(f'netmap_nodes{{status="{key}"}} {count}')
            return Response("\n".join([*lines, "# EOF", ""]),
                            media_type="application/openmetrics-text; version=1.0.0; charset=utf-8")

    async def history_slot(request: Request):
        slots = request.app.state.history_slots
        if slots.locked():
            raise HTTPException(429, "Слишком много запросов истории. Повторите позже.")
        async with slots:
            with ExitStack() as resources:
                request.state.history_resources = resources
                yield

    @app.get("/api/history", dependencies=[Depends(history_slot)])
    async def history(request: Request, since: float | None = None, until: float | None = None,
                      node_id: str | None = Query(None, max_length=100),
                      node_ids: list[str] | None = Query(None, max_length=200),
                      target: str | None = Query(None, max_length=253),
                      level: str = Query("address", pattern="^(node|address)$"),
                      problems: bool = False, cursor: str | None = Query(None, max_length=200),
                      status: Literal["down", "error", "gap"] | None = None, download: bool = False,
                      limit: int = Query(200, ge=1, le=500), scope=Depends(map_scope)):
        monitor, _, _ = scope
        now = monitor.now()
        end = until if until is not None else now
        start = since if since is not None else end - 86400
        validate_period(start, end, status_code=400)
        query = dict(since=start, until=end, now=now, stale_after=monitor.stale_after(),
                     node_id=node_id, node_ids=node_ids, target=target, level=level, problems=problems,
                     cursor=None if download else cursor, limit=500 if download else limit, status=status)
        try:
            database = request.app.state.store.path
            if download and request.headers.get("sec-fetch-site") == "cross-site":
                raise HTTPException(403, "Загрузите историю из веб-карты")
            method = "download" if download else "query"
            if database == ":memory:":
                result = getattr(monitor.store.history, method)(**query)
            else:
                result = await run_in_threadpool(History.read_database, database, monitor.store.map_id, method,
                                                 resources=request.state.history_resources,
                                                 open_end=until is None, **query)
            if download:
                async def chunks():
                    try:
                        if database == ":memory:":
                            for chunk in result:
                                yield chunk
                        else:
                            async for chunk in iterate_in_threadpool(result):
                                yield chunk
                    finally:
                        result.close()
                return StreamingResponse(chunks(), media_type="application/json",
                                         headers={"Content-Disposition": 'attachment; filename="netmap-history.json"'})
            return result
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/history/sites", dependencies=[Depends(history_slot)])
    async def history_sites(request: Request, since: float, until: float, scope=Depends(map_scope)):
        validate_period(since, until, status_code=400)
        monitor, _, _ = scope
        database = request.app.state.store.path
        query = dict(since=since, until=until, now=monitor.now(), stale_after=monitor.stale_after(),
                     level="node", problems=True, limit=500)
        try:
            if database == ":memory:":
                return monitor.store.history.coincident({n.id: n.site for n in monitor.store.graph().nodes}, **query)
            return await run_in_threadpool(History.read_database, database, monitor.store.map_id, "coincident", **query)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/maintenance")
    async def maintenance(request: Request, since: float, until: float, upcoming: bool = False, scope=Depends(map_scope)):
        validate_period(since, until, status_code=422)
        monitor, _, entry = scope
        nodes = {node.id: node.name for node in monitor.store.graph().nodes}
        rows = monitor.store.conn.execute("""SELECT id,node_id,site,since,until,reason,suppress_mail,version
            FROM maintenance_windows WHERE map_id=? AND ((since<? AND until>?) OR (? AND since>=?))
            ORDER BY since,id LIMIT 1000""", (entry["id"], until, since, upcoming, monitor.now()))
        return {"generation": request.app.state.generation, "server_time": monitor.now(),
                "items": [dict(row) | {"node_name": nodes.get(row["node_id"])} for row in rows]}

    @app.post("/api/maintenance", status_code=201)
    async def create_maintenance(request: Request, body: MaintenanceWindow, scope=Depends(editable_map)):
        monitor, user, entry = scope
        verify_generation(request)
        if monitor.store.conn.execute("SELECT COUNT(*) FROM maintenance_windows WHERE map_id=?",
                                      (entry["id"],)).fetchone()[0] >= 1000:
            raise HTTPException(409, "Достигнут лимит окон работ на карте")
        graph = monitor.store.graph()
        node_ids = {node.id for node in graph.nodes}
        sites = {node.site for node in graph.nodes if node.site}
        if (bool(body.node_id) == bool(body.site) or body.node_id and body.node_id not in node_ids
                or body.site and body.site not in sites):
            raise HTTPException(422, "Выберите узел или площадку")
        if not math.isfinite(body.since) or not math.isfinite(body.until) or body.since >= body.until:
            raise HTTPException(422, "Начало периода должно быть раньше конца")
        if not body.reason.strip():
            raise HTTPException(422, "Укажите причину плановых работ")
        if body.suppress_mail and not can_configure_netwatch(user, entry):
            raise HTTPException(403, "Влияние на рассылку задаёт администратор исходной карты")
        with monitor.store.conn:
            ident = monitor.store.conn.execute("""INSERT INTO maintenance_windows
                (map_id,node_id,site,since,until,reason,suppress_mail) VALUES (?,?,?,?,?,?,?)""",
                                               (entry["id"], body.node_id or None, body.site or None,
                                                body.since, body.until, body.reason.strip(),
                                                int(body.suppress_mail))).lastrowid
        return {"id": ident}

    @app.put("/api/maintenance/{window_id}/mail")
    async def maintenance_mail(request: Request, window_id: int, body: MaintenanceMail, scope=Depends(editable_map)):
        monitor, user, entry = scope
        if not can_configure_netwatch(user, entry):
            raise HTTPException(403, "Влияние на рассылку задаёт администратор исходной карты")
        verify_generation(request)
        if not 1 <= window_id <= MAX_ID:
            raise HTTPException(404, "Окно работ не найдено")
        with monitor.store.conn:
            monitor.store.conn.execute("BEGIN IMMEDIATE")
            window = monitor.store.conn.execute("SELECT version FROM maintenance_windows WHERE map_id=? AND id=?",
                                                (entry["id"], window_id)).fetchone()
            if window is None:
                raise HTTPException(404, "Окно работ не найдено")
            if body.version is not None and window["version"] != body.version:
                raise HTTPException(409, "Окно работ изменилось. Обновите список.")
            monitor.store.conn.execute("""UPDATE maintenance_windows SET suppress_mail=?,version=version+1
                WHERE map_id=? AND id=?""", (int(body.suppress_mail), entry["id"], window_id))
        return {"suppress_mail": body.suppress_mail}

    @app.delete("/api/maintenance/{window_id}", status_code=204)
    async def remove_maintenance(request: Request, window_id: int, version: int | None = Query(None, ge=0, le=MAX_ID),
                                 scope=Depends(editable_map)):
        monitor, user, entry = scope
        verify_generation(request)
        if not 1 <= window_id <= MAX_ID:
            raise HTTPException(404, "Окно работ не найдено")
        with monitor.store.conn:
            monitor.store.conn.execute("BEGIN IMMEDIATE")
            row = monitor.store.conn.execute("SELECT suppress_mail,version FROM maintenance_windows WHERE map_id=? AND id=?",
                                             (entry["id"], window_id)).fetchone()
            if row is None:
                raise HTTPException(404, "Окно работ не найдено")
            if version is not None and row["version"] != version:
                raise HTTPException(409, "Окно работ изменилось. Обновите список.")
            if row["suppress_mail"] and not can_configure_netwatch(user, entry):
                raise HTTPException(403, "Влияние на рассылку задаёт администратор исходной карты")
            monitor.store.conn.execute("DELETE FROM maintenance_windows WHERE map_id=? AND id=?", (entry["id"], window_id))
        return Response(status_code=204)

    async def read_statistics(request, monitor, query):
        database = request.app.state.store.path
        now = monitor.now()

        def read(store):
            latest = store.latest_observation()
            return query(store, now=math.nextafter(latest, math.inf) if latest is not None and latest >= now else now)

        if database == ":memory:":
            return read(monitor.store)
        return await run_in_threadpool(Store.read_map, database, monitor.store.map_id, read)

    @app.get("/api/statistics")
    async def statistics(request: Request, period: Literal["3h", "1d", "1w", "1m", "1y"] = "3h",
                         node_id: str | None = Query(None, max_length=100),
                         target: str | None = Query(None, max_length=253),
                         site: str | None = Query(None, max_length=100),
                         channel: Channel | None = None, page: int = Query(1, ge=1, le=1000000),
                         scope=Depends(map_scope)):
        monitor, _, _ = scope

        def query(store, *, now):
            return store.statistics.query(store.graph(), period=period, now=now, node_id=node_id,
                                          target=target, site=site, channel=channel, page=page)

        return await read_statistics(request, monitor, query)

    @app.get("/api/statistics/compare")
    async def statistics_compare(request: Request, series: Annotated[list[str], Query(min_length=2, max_length=4)],
                                 period: Literal["3h", "1d", "1w", "1m", "1y"] = "3h",
                                 scope=Depends(map_scope)):
        monitor, _, _ = scope
        if len(set(series)) != len(series):
            raise HTTPException(422, "Выберите разные адреса для сравнения")

        def query(store, *, now):
            graph = store.graph()
            items = []
            for binding in series:
                node_id, sep, target = binding.partition(":")
                if not sep or not target or len(node_id) > 100 or len(target) > 253:
                    raise HTTPException(422, "Укажите узел и адрес")
                page = store.statistics.query(graph, period=period, now=now, node_id=node_id, target=target)
                if not page["items"]:
                    raise HTTPException(404, "Адрес не найден у выбранного узла")
                items.append(page["items"][0])
            return {key: page[key] for key in ("since", "until", "step")} | {"items": items}

        return await read_statistics(request, monitor, query)

    @app.get("/api/history/objects", dependencies=[Depends(history_slot)])
    async def history_objects(request: Request, q: str = Query(min_length=2, max_length=253),
                              cursor: str | None = Query(None, max_length=200), scope=Depends(map_scope)):
        monitor, _, _ = scope
        database = request.app.state.store.path
        text = q.strip()
        try:
            if len(text) < 2:
                result = {"items": [], "next_cursor": None}
            elif database == ":memory:":
                result = monitor.store.history.search(text, cursor)
            else:
                result = await run_in_threadpool(History.read_database, database, monitor.store.map_id,
                                                 "search", text=text, cursor=cursor)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return result | {"server_time": monitor.now()}

    @app.post("/api/map/preview")
    async def preview(graph: Graph, request: Request,
                      import_revision: int | None = Query(None, ge=0), scope=Depends(editable_map)):
        monitor, user, entry = scope
        verify_generation(request)
        current = validate_replacement(graph, monitor, user, entry, request.app.state.accounts,
                                       body_limit, import_revision, preview=True)
        usage = (request.app.state.accounts.quota(user["id"], graph=graph, map_id=entry["id"])
                 if entry["personal"] else None)
        return replacement_preview(current, graph) | {"unchanged": current == graph,
                                                       "quota": usage,
                                                       "effects": monitor.store.replacement_effects(current, graph)}

    @app.put("/api/map")
    async def save(graph: Graph, request: Request,
                   import_revision: int | None = Query(None, ge=0), scope=Depends(editable_map)):
        monitor, user, entry = scope
        accounts = request.app.state.accounts
        verify_generation(request)
        current = validate_replacement(graph, monitor, user, entry, accounts, body_limit, import_revision)
        if import_revision is not None and graph == current:
            return map_payload(current, user, entry)
        audit = None
        if user is not None:
            def audit():
                accounts.audit(user, "import" if import_revision is not None else "edit_map",
                               map_id=entry["id"], revisions=(graph.revision, graph.revision + 1))
        try:
            saved = monitor.store.save(graph, gap_after=monitor.stale_after(),
                                       observed_at=monitor.now(), audit=audit,
                                       pause=request.app.state.paused_maps.get(entry["id"]), snapshot=import_revision is not None)
        except QuotaExceeded as exc:
            raise HTTPException(409, exc.detail) from None
        except Conflict as exc:
            raise revision_conflict(str(exc)) from exc
        monitor.settings = saved.settings
        monitor.wake.set()
        if request.app.state.paused_maps.get(entry["id"]) == "quota":
            request.app.state.sync_monitors()
        return map_payload(saved, user, entry)

    @app.get("/api/map/versions")
    async def topology_versions(scope=Depends(editable_map)):
        monitor, _, _ = scope
        rows = monitor.store.conn.execute("""SELECT id, revision, created_at,
            CASE WHEN json_valid(body) THEN json_extract(body, '$.name') END AS name
            FROM topology_backups WHERE map_id=? ORDER BY id DESC""", (monitor.store.map_id,))
        return {"versions": [dict(row) for row in rows]}

    @app.get("/api/map/versions/{version_id}")
    async def topology_version(version_id: int, scope=Depends(editable_map)):
        monitor, user, entry = scope
        if not 1 <= version_id <= MAX_ID:
            raise HTTPException(404, "Версия карты не найдена")
        row = monitor.store.conn.execute("SELECT body FROM topology_backups WHERE id=? AND map_id=?",
                                         (version_id, entry["id"])).fetchone()
        if row is None:
            raise HTTPException(404, "Версия карты не найдена")
        try:
            prior = stored_graph(row["body"])
        except ValueError:
            raise HTTPException(422, "Не удалось прочитать сохранённую версию карты") from None
        current = monitor.store.graph()
        prior.revision = current.revision
        prior.settings = current.settings
        current_flags = {node.id: node.netwatch for node in current.nodes}
        for node in prior.nodes:
            node.netwatch = current_flags.get(node.id, node.netwatch)
        preserve_netwatch(prior, current, user, entry)
        return map_payload(prior, user, entry)

    @app.post("/api/poll")
    async def poll(request: Request, scope=Depends(editable_map)):
        monitor, _, entry = scope
        ensure_polling(request, entry)
        number = monitor.info["round_number"] + 1
        monitor.requested_rounds.add(number)
        monitor.wake.set()
        return {"scheduled": True, "round_number": number}

    @app.post("/api/map/addresses")
    def validate_addresses(values: Annotated[list[AddressText], Body(max_length=5000)], scope=Depends(editable_map)):
        rows = []
        for value in values:
            try:
                rows.append({"target": address(value)})
            except ValueError as exc:
                rows.append({"error": str(exc)})
        return {"rows": rows}

    @app.post("/api/map/target-check")
    async def target_check(body: TargetRequest, request: Request, scope=Depends(editable_map)):
        monitor, _, entry = scope
        try:
            target = address(body.target)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        ensure_polling(request, entry)
        if monitor.blocked():
            return {"status": "denied"}
        state = request.app.state
        if state.policies.get(entry["id"]) is None and not entry["personal"]:
            return {"status": "unrestricted"}
        owner = scope[1]["id"] if scope[1] else 0
        if owner in state.checking or len(state.checking) >= 3:
            raise HTTPException(429, "Проверка адреса уже выполняется")
        state.checking.add(owner)
        try:
            resolved = await resolve_target(monitor, target, state)
        finally:
            state.checking.remove(owner)
        ensure_polling(request, entry)
        monitor, _, _ = await editable_map(resolve_map(request, entry["id"]))
        if monitor.blocked():
            return {"status": "denied"}
        return {"status": "unresolved" if resolved is None else
                "allowed" if monitor.permits(resolved) else "denied"}

    def ensure_polling(request, entry):
        if request.app.state.paused_maps.get(entry["id"]):
            raise HTTPException(409, "Опрос карты приостановлен")

    @app.post("/api/diagnostics")
    async def diagnostic(body: DiagnosticRequest, request: Request, scope=Depends(editable_map)):
        monitor, _, entry = scope
        ensure_polling(request, entry)
        node = next((n for n in monitor.store.graph().nodes if n.id == body.node_id), None)
        if node is None or body.target not in node.addresses:
            raise HTTPException(404, "Адрес не найден у выбранного узла")
        runner = request.app.state.diagnostics
        if monitor.blocked():
            raise HTTPException(403, "Направление запрещено политикой опроса")
        key = (scope[1]["id"] if scope[1] else 0, entry["id"] == 1)
        if not runner.acquire(*key):
            raise HTTPException(429, "Лимит диагностики. Повторите позже.")
        try:
            target = await resolve_target(monitor, body.target, request.app.state, fresh=True)
            monitor, _, entry = await editable_map(resolve_map(request, entry["id"]))
            ensure_polling(request, entry)
            graph = monitor.store.graph()
            node = next((n for n in graph.nodes if n.id == body.node_id), None)
            if node is None or body.target not in node.addresses:
                raise HTTPException(404, "Адрес не найден у выбранного узла")
            if monitor.blocked() or (target and not monitor.permits(target)):
                raise HTTPException(403, "Направление запрещено политикой опроса")
            if target is None:
                raise HTTPException(422, "Не удалось разрешить DNS-имя")
            if isinstance(body, IperfRequest):
                values = graph.settings.iperf.model_dump() | body.options.model_dump(exclude_unset=True)
                try:
                    options = IperfSettings.model_validate(values)
                except ValidationError as exc:
                    raise HTTPException(422, exc.errors()[0]["msg"].removeprefix("Value error, ")) from None
                return runner.response(body.command, target, key, iperf=options, iperf_port=node.iperf_port)
            if isinstance(body, TCPRequest):
                ports = node.tcp_ports if body.ports is None else body.ports
                if not ports:
                    raise HTTPException(422, "Укажите хотя бы один TCP-порт")
                return runner.response(body.command, target, key, ports=ports)
            return runner.response(body.command, target, key)
        except BaseException:
            runner.release(key)
            raise

    def export_file(scope, *, friendly=False, layout=None):
        monitor, user, entry = scope
        graph = monitor.store.graph()
        date = local_time(monitor.now()).date()
        filename = f"netmap-{entry['id']}-r{graph.revision}-{date}"
        if friendly:
            if layout and (layout.revision != graph.revision or layout.positions.keys() != {n.id for n in graph.nodes}):
                raise revision_conflict("Карта изменилась. Проверьте текущую топологию.")
            if not graph.nodes and (layout or not graph.edges):
                raise HTTPException(422, "Добавьте узел или линию для экспорта в Friendly Pinger.")
            return Response(export_friendly(graph, layout), media_type="application/octet-stream",
                            headers={"Content-Disposition": f'attachment; filename="{filename}.map"'})
        if not can_configure_netwatch(user, entry):
            graph.settings.netwatch_recipient = ""
        return Response(export_map(graph), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}.json"'})

    @app.get("/api/export")
    async def export(format: Literal["json", "friendly"] = "json", scope=Depends(map_scope)):
        return export_file(scope, friendly=format == "friendly")

    @app.post("/api/export/diagram")
    async def export_diagram(layout: DiagramLayout, request: Request, scope=Depends(map_scope)):
        verify_generation(request)
        return export_file(scope, friendly=True, layout=layout)

    @app.get("/api/operations")
    async def operations(request: Request):
        state = request.app.state
        if state.accounts_mode:
            user = require_user(request)
            entries = list(state.accounts.map_access(user, names=True))
            maps = [{"id": row["id"], "name": row["name"], "personal": bool(row["personal"]),
                     "collector": (state.monitors[row["id"]].health() if row["id"] in state.monitors else
                                   {"status": "stopped", "paused_reason": state.paused_maps[row["id"]]})}
                    for row in entries]
            mail = state.store.netwatch.health(state.monitor.now()) if user["admin"] else None
        else:
            maps = [{"id": 1, "name": state.monitor.store.graph().name, "collector": state.monitor.health()}]
            mail = state.store.netwatch.health(state.monitor.now())
        if mail is not None:
            now = state.monitor.now()
            head = state.store.conn.execute("SELECT message_id FROM netwatch_outbox ORDER BY id LIMIT 1").fetchone()
            mail["head"] = head[0] if head else None
            mail["events"] = state.store.netwatch.delivery_events(now)
            mail["events_total"] = state.store.netwatch.delivery_event_count(now)
        return {"maps": maps, "mail": mail, "storage": state.store.sizes() if mail is not None else None}

    @app.post("/api/netwatch/skip")
    async def skip_mail(request: Request, message_id: str = Body(embed=True, max_length=255)):
        state = request.app.state
        if state.accounts_mode:
            require_admin(request)
        worker = state.store.netwatch
        current = state.store.conn.execute("SELECT message_id FROM netwatch_outbox ORDER BY id LIMIT 1").fetchone()
        if not current or current[0] != message_id or message_id in worker.inflight:
            raise HTTPException(409, "Очередь уже изменилась или отправка выполняется")
        worker.fail(message_id, "skipped")
        worker.queued.set()
        return {"skipped": True}

    @app.post("/api/netwatch/test")
    async def test_mail(request: Request, revision: int | None = Query(None, ge=0)):
        state = request.app.state
        if state.accounts_mode:
            require_admin(request)
        if revision is not None:
            verify_generation(request)
            if revision != state.monitor.store.revision():
                raise revision_conflict("Карта изменилась. Проверьте текущего получателя.")
        recipient = state.monitor.settings.netwatch_recipient
        if state.mailer is None or not recipient:
            raise HTTPException(409, "Настройте SMTP" if state.mailer is None else "Сохраните адрес получателя")
        if state.test_mail_busy:
            raise HTTPException(429, "Пробное письмо уже отправляется")
        state.test_mail_busy = True

        async def send():
            try:
                await asyncio.to_thread(state.mailer, make_msgid(domain="netmap.invalid"),
                                        "Netwatch · Пробное письмо", "Проверка настроек Netwatch.",
                                        recipient=recipient)
            finally:
                state.test_mail_busy = False

        try:
            await asyncio.shield(asyncio.create_task(send()))
        except OSError as exc:
            LOG.warning("Netwatch test delivery failed (%s)", str(exc) if isinstance(exc, DeliveryError) else type(exc).__name__)
            raise HTTPException(503, "Не удалось отправить пробное письмо. Проверьте журнал сервиса") from None
        LOG.info("Netwatch test delivery accepted by SMTP")
        return {"sent": True, "recipient": recipient} if revision is not None else {"sent": True}

    @app.get("/api/watch")
    async def watch(scope=Depends(map_scope)):
        _, user, entry = scope
        if user is None or entry["id"] != 1 or watch_index is None or not watch_index.is_file():
            raise HTTPException(404, "Индекс watch недоступен")
        return FileResponse(watch_index, media_type="application/json")

    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, help="SQLite path (NETMAP_DB or var/netmap.sqlite)", default=Path(os.environ.get("NETMAP_DB", DEFAULT_DB)))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766, help="TCP port (default 8766)")
    parser.add_argument("--root-path", default="")
    parser.add_argument("--fd", type=int, help="Pre-bound Unix socket from systemd")
    args = parser.parse_args()
    if (args.fd is None and args.host != "localhost"
            and not (numeric_target(args.host) and numeric_target(args.host).is_loopback)
            and os.environ.get("NETMAP_ACCOUNTS") != "1"):
        parser.error("External TCP binding requires NETMAP_ACCOUNTS=1")
    import uvicorn
    # The production socket is accessible to Apache, which sets X-Forwarded-Proto.
    trusted_proxy = "*" if args.fd is not None else "127.0.0.1,::1"
    uvicorn.run(create_app(args.db), host=args.host, port=args.port, fd=args.fd,
                root_path=args.root_path, timeout_graceful_shutdown=10, proxy_headers=True, forwarded_allow_ips=trusted_proxy)


if __name__ == "__main__":
    main()
