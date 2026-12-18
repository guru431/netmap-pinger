"""Browser authentication and administrator endpoints."""
from __future__ import annotations

import asyncio
from collections import Counter
from functools import partial
from ipaddress import ip_address, ip_network
import sqlite3
import time
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, SecretStr, StringConstraints

from .accounts import FAKE_HASH, LOGIN_PATTERN, SESSION_AGE, QuotaExceeded, hash_password, password_bytes, verify_password
from .model import StrictModel
from .store import Conflict

COOKIE = "__Host-netmap_session"
MAX_ID = 2**63 - 1
Username = Annotated[str, StringConstraints(pattern=LOGIN_PATTERN)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Identifier = Annotated[int, Path(ge=1, le=MAX_ID)]
LEVELS = {1: "view", 2: "edit"}


class AccountRequest(BaseModel):
    username: Username
    password: SecretStr


class PasswordRequest(BaseModel):
    current: SecretStr
    replacement: SecretStr


class NamedRequest(StrictModel):
    name: Name


class MapRequest(NamedRequest):
    personal: bool = True


class MembershipRequest(BaseModel):
    member: bool


class GrantRequest(BaseModel):
    kind: Literal["user", "group"]
    principal_id: int = Field(ge=1, le=MAX_ID)
    access: Literal["view", "edit"] | None


class AccountState(BaseModel):
    disabled: bool
    transfer_to: int | None = Field(default=None, ge=1, le=MAX_ID)


class ArchiveRequest(BaseModel):
    archived: bool


class ProbePolicy(BaseModel):
    networks: list[Annotated[str, StringConstraints(max_length=60)]] | None = Field(max_length=100)
    revision: int = Field(ge=0, le=MAX_ID)


def probe_network(value):
    if "%" in value:
        raise ValueError("Укажите адреса или сети в формате CIDR")
    network = ip_network(value.strip(), strict=True)
    mapped = getattr(network.network_address, "ipv4_mapped", None)
    if mapped is not None and network.prefixlen >= 96:
        return ip_network((mapped, network.prefixlen - 96))
    return network


def parse_policy(networks):
    try:
        return None if networks is None else tuple(dict.fromkeys(map(probe_network, networks)))
    except ValueError:
        raise HTTPException(422, "Укажите адреса или сети в формате CIDR") from None


def verify_generation(request):
    generation = request.headers.get("x-netmap-generation")
    if generation is not None and generation != request.app.state.generation:
        raise HTTPException(409, "Карта изменилась. Проверьте текущую топологию.",
                            headers={"X-Netmap-Error": "revision-conflict"})


def policy_payload(request, networks, revision):
    return {"generation": request.app.state.generation, "revision": revision, "networks": [str(network) for network in networks] if networks is not None else None}


def permits_address(target, networks):
    if "%" in target:
        return False
    ip = ip_address(target)
    return networks is None or any((getattr(ip, "ipv4_mapped", None) or ip) in network for network in networks)


def save_policy_revision(request, accounts, map_id, networks, revision):
    try:
        values = [str(network) for network in networks] if networks is not None else None
        return accounts.save_probe_policy(require_user(request), map_id, values, revision)
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from exc


class PrivateValidationRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def validated(request):
            try:
                if self.path.startswith("/api/admin/"):
                    require_admin(request)
                    if request.method != "GET" and "probe-policy" in self.path:
                        verify_generation(request)
                elif self.path == "/api/login":
                    get_accounts(request)
                    require_transport(request)
                    request.app.state.login_attempts.check(client_address(request))
                elif request.method != "GET" and self.path != "/api/logout":
                    require_user(request)
                return await handler(request)
            except HTTPException as exc:
                if self.path in {"/api/login", "/api/account/password"} and exc.status_code in (400, 401, 429):
                    action = "rate_limit" if exc.status_code == 429 else "login" if self.path == "/api/login" else "password"
                    auth_event(request, getattr(request.state, "actor", "-"), action, "denied")
                raise
            except RequestValidationError:
                return JSONResponse({"detail": "Проверьте значения полей"}, status_code=422)

        return validated


router = APIRouter(prefix="/api", route_class=PrivateValidationRoute)


class LoginAttempts:
    """Track failed and in-flight checks independently."""

    def __init__(self, *, source_limit=60, account_limit=50):
        self.window = 0
        self.counts = Counter()
        self.pending = Counter()
        self.successes = Counter()
        self.reported = set()
        self.source_limit, self.account_limit = source_limit, account_limit

    def _refresh(self):
        now = time.monotonic()
        if now >= self.window:
            self.window = now + 60
            self.counts.clear()
            self.successes.clear()
            self.reported.clear()

    def check(self, source, username=None):
        self._refresh()
        limits = [(("source", source), self.source_limit)]
        if username is not None:
            limits.extend([(("user", username), self.account_limit), (("pair", source, username), 5)])
        if self.successes[username] >= 30 or any(self.counts[key] + self.pending[key] >= limit for key, limit in limits):
            raise HTTPException(429, "Слишком много попыток. Повторите через минуту.")

    def reserve(self, source, username):
        self.check(source, username)
        keys = (("source", source), ("user", username), ("pair", source, username))
        self.pending.update(keys)

        def finish(result):
            self._refresh()
            if result:
                self.successes[username] += 1
            for key in keys:
                self.pending[key] -= 1
                if not self.pending[key]:
                    del self.pending[key]
                if not result:
                    if key not in self.counts and len(self.counts) >= 4096:
                        self.counts.pop(next(iter(self.counts)))
                    self.counts[key] += 1

        return finish


class PasswordWorkers:
    def __init__(self, workers, queue):
        self.slots = asyncio.Semaphore(workers)
        self.limit, self.pending = workers + queue, 0

    async def run(self, function, *args, reserve=None):
        if self.pending >= self.limit:
            raise HTTPException(429, "Слишком много одновременных запросов. Повторите позже.")
        finish = reserve() if reserve is not None else None
        self.pending += 1

        async def work():
            result = None
            try:
                async with self.slots:
                    result = await asyncio.to_thread(function, *args)
                    return result
            finally:
                self.pending -= 1
                if finish is not None:
                    finish(result)

        # A disconnected client must not release a slot while the thread still hashes.
        task = asyncio.create_task(work())
        task.add_done_callback(lambda future: future.exception() if not future.cancelled() else None)
        return await asyncio.shield(task)


def client_address(request):
    host = request.client.host if request.client else "local"
    try:
        ip = ip_address(host)
    except ValueError:
        return host
    if getattr(ip, "ipv4_mapped", None):
        return str(ip.ipv4_mapped)
    return str(ip_network((ip, 64), strict=False)) if ip.version == 6 else host


def password_replacement(current, replacement, stored):
    return hash_password(replacement) if verify_password(current, stored) else None


def get_accounts(request):
    if not request.app.state.accounts_mode:
        raise HTTPException(404, "Учётные записи не включены")
    return request.app.state.accounts


def require_transport(request):
    if request.url.scheme == "https":
        return
    try:
        local = request.client and ip_address(request.client.host).is_loopback
    except ValueError:
        local = False
    if not local or request.url.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise HTTPException(403, "Вход доступен по HTTPS или с локального компьютера")


def require_user(request):
    accounts = get_accounts(request)
    require_transport(request)
    user = accounts.session_user(request.cookies.get(cookie_name(request)), time.time())
    if user is None:
        raise HTTPException(401, "Войдите в Netmap Pinger")
    return user


def require_admin(request):
    if not require_user(request)["admin"]:
        raise HTTPException(403, "Требуются права администратора")
    return request.app.state.accounts


def cookie_path(request):
    return (request.scope.get("root_path", "").rstrip("/") or "") + "/"


def cookie_name(request):
    if request.url.scheme != "https":
        return "netmap_session"
    return COOKIE if cookie_path(request) == "/" else "__Secure-netmap_session"


def clear_session(request, response):
    response.delete_cookie(cookie_name(request), path=cookie_path(request), httponly=True,
                           secure=request.url.scheme == "https", samesite="lax")
    return response


def valid_password(value, *, new=False):
    try:
        return password_bytes(value.get_secret_value(), new=new)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


def auth_event(request, username, action, outcome="applied"):
    state = request.app.state
    source = client_address(request)
    key = source, action, username if action != "rate_limit" else ""
    if outcome == "denied":
        if key in state.login_attempts.reported or len(state.login_attempts.reported) >= 4096:
            return
        state.login_attempts.reported.add(key)
    with state.accounts.conn:
        state.accounts.audit({"username": username}, action, outcome=outcome, source=source)


@router.post("/login")
async def login(body: AccountRequest, request: Request):
    accounts = get_accounts(request)
    require_transport(request)
    request.state.actor = body.username.lower()
    password = valid_password(body.password)
    client, username = client_address(request), body.username.lower()
    attempts = request.app.state.login_attempts
    user = accounts.user(body.username)
    if user is not None and user["disabled"]:
        user = None
    verified = await request.app.state.login_workers.run(
        verify_password, password, user["password_hash"] if user else FAKE_HASH,
        reserve=partial(attempts.reserve, client, username))
    token = accounts.start_session(user, time.time()) if user and verified else None
    if token is None:
        raise HTTPException(401, "Неверный логин или пароль")
    accounts.end_session(request.cookies.get(cookie_name(request)))
    auth_event(request, username, "login")
    response = JSONResponse({"signed_in": True})
    response.set_cookie(cookie_name(request), token, max_age=SESSION_AGE, httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", path=cookie_path(request))
    return response


@router.post("/logout")
async def logout(request: Request):
    accounts = get_accounts(request)
    require_transport(request)
    user = accounts.session_user(request.cookies.get(cookie_name(request)), time.time())
    if user:
        auth_event(request, user["username"], "logout")
    accounts.end_session(request.cookies.get(cookie_name(request)))
    return clear_session(request, JSONResponse({"signed_out": True}))


@router.post("/account/password")
async def change_password(body: PasswordRequest, request: Request):
    user = require_user(request)
    request.state.actor = user["username"]
    current = valid_password(body.current)
    replacement = valid_password(body.replacement, new=True)
    if replacement == current:
        raise HTTPException(400, "Введите другой пароль длиной не менее 12 символов")
    client = client_address(request)
    attempts = request.app.state.password_attempts
    digest = await request.app.state.password_workers.run(
        password_replacement, current, replacement, user["password_hash"],
        reserve=partial(attempts.reserve, client, user["username"]))
    if digest is None:
        raise HTTPException(400, "Текущий пароль неверен")
    if not request.app.state.accounts.change_password(user, digest):
        raise HTTPException(409, "Пароль уже изменён. Войдите снова.")
    auth_event(request, user["username"], "password")
    return clear_session(request, JSONResponse({"changed": True}))


@router.post("/account/revoke")
async def revoke_others(request: Request):
    user = require_user(request)
    request.app.state.accounts.revoke(user, user["id"], request.cookies[cookie_name(request)])
    return {"revoked": True}


@router.post("/admin/users/{user_id}/revoke")
async def revoke_sessions(request: Request, user_id: Identifier):
    require_admin(request).revoke(require_user(request), user_id)
    return {"revoked": True}


@router.get("/maps")
async def list_maps(request: Request):
    user = require_user(request)
    accounts = request.app.state.accounts
    quota = accounts.quota(user["id"])
    quota["archived_targets"] = dict(accounts.conn.execute("""SELECT p.map_id,p.targets FROM personal_usage p
        JOIN map_owners USING(map_id) JOIN map_archives USING(map_id) WHERE owner_id=?""", (user["id"],)))
    return {"quota": quota, "maps": [dict(row) | {"access": LEVELS[row["access"]], "personal": bool(row["personal"]),
                                  "archived": bool(row["archived"])}
                     for row in request.app.state.accounts.map_access(user, names=True)]}


@router.post("/maps", status_code=201)
async def create_map(body: MapRequest, request: Request):
    user = require_user(request)
    if not body.personal and not user["admin"]:
        raise HTTPException(403, "Требуются права администратора")
    try:
        map_id = request.app.state.accounts.create_map(body.name, user["id"] if body.personal else None, user)
    except QuotaExceeded as exc:
        raise HTTPException(409, exc.detail) from None
    request.app.state.load_policy(map_id)
    request.app.state.sync_monitors()
    return {"id": map_id}


@router.put("/maps/{map_id}/archive")
async def archive_map(map_id: Identifier, body: ArchiveRequest, request: Request):
    user = require_user(request)
    try:
        monitor = request.app.state.monitors.get(map_id)
        request.app.state.accounts.set_archived(user, map_id, body.archived,
                                                observed_at=monitor.now() if monitor else None,
                                                gap_after=monitor.stale_after() if monitor else 45)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from None
    except QuotaExceeded as exc:
        raise HTTPException(409, exc.detail) from None
    request.app.state.sync_monitors()
    return {"archived": body.archived}


@router.get("/admin/directory")
async def directory(request: Request):
    return require_admin(request).directory()


@router.post("/admin/users", status_code=201)
async def create_user(body: AccountRequest, request: Request):
    require_admin(request)
    password = valid_password(body.password, new=True)
    digest = await request.app.state.password_workers.run(hash_password, password)
    # A password change could have revoked the initiating session during hashing.
    accounts = require_admin(request)
    try:
        return {"id": accounts.create_user(body.username, digest, actor=require_user(request))}
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Такой логин уже существует") from None


@router.post("/admin/groups", status_code=201)
async def create_group(body: NamedRequest, request: Request):
    accounts = require_admin(request)
    try:
        return {"id": accounts.create_group(body.name, actor=require_user(request))}
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Такая группа уже существует") from None


@router.put("/admin/users/{user_id}/state")
async def account_state(user_id: Identifier, body: AccountState, request: Request):
    accounts = require_admin(request)
    try:
        def observation(map_id):
            monitor = request.app.state.monitors.get(map_id)
            return (monitor.now(), monitor.stale_after()) if monitor else (request.app.state.monitor.now(), 45)

        accounts.set_disabled(require_user(request), user_id, body.disabled, body.transfer_to,
                              observation=observation)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from None
    except QuotaExceeded as exc:
        raise HTTPException(409, exc.detail) from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    request.app.state.sync_monitors()
    return {"disabled": body.disabled}


@router.get("/admin/audit")
async def audit(request: Request, before: int | None = Query(None, ge=1, le=MAX_ID),
                action: str | None = None, actor: str | None = None,
                map_id: int | None = Query(None, ge=1, le=MAX_ID), security: bool = False):
    return {"entries": require_admin(request).audit_entries(before, action, actor, map_id, security)}


@router.put("/admin/groups/{group_id}/members/{user_id}")
async def membership(group_id: Identifier, user_id: Identifier, body: MembershipRequest, request: Request):
    accounts = require_admin(request)
    try:
        accounts.membership(group_id, user_id, body.member, actor=require_user(request))
    except sqlite3.IntegrityError:
        raise HTTPException(404, "Пользователь или группа не найдены") from None
    return {"member": body.member}


@router.get("/admin/maps/{map_id}/access")
async def list_grants(map_id: Identifier, request: Request):
    accounts = require_admin(request)
    if not accounts.shared(map_id):
        raise HTTPException(404, "Карта не найдена")
    return {"grants": [row | {"access": LEVELS[row["access"]]} for row in accounts.grants(map_id)]}


@router.put("/admin/maps/{map_id}/access")
async def grant(map_id: Identifier, body: GrantRequest, request: Request):
    accounts = require_admin(request)
    if not accounts.shared(map_id):
        raise HTTPException(404, "Карта не найдена")
    try:
        accounts.grant(map_id, body.kind, body.principal_id, {"view": 1, "edit": 2, None: None}[body.access],
                       actor=require_user(request))
    except sqlite3.IntegrityError:
        raise HTTPException(404, "Пользователь или группа не найдены") from None
    payload = {"access": body.access}
    if body.kind == "user" and body.access is None:
        user = accounts.conn.execute("SELECT id, admin, disabled FROM users WHERE id=?", (body.principal_id,)).fetchone()
        effective = next(accounts.map_access(user, map_id), None) if user and not user["disabled"] else None
        payload["effective_access"] = LEVELS[effective["access"]] if effective else None
        payload["groups"] = accounts.inherited_grants(map_id, body.principal_id) if effective else []
    return payload


@router.get("/admin/personal-probe-policy")
async def default_policy(request: Request):
    accounts = require_admin(request)
    return policy_payload(request, accounts.default_probe_policy(), accounts.probe_policy_revision(None))


@router.put("/admin/personal-probe-policy")
async def save_default_policy(body: ProbePolicy, request: Request):
    accounts = require_admin(request)
    networks = parse_policy(body.networks)
    revision = save_policy_revision(request, accounts, None, networks, body.revision)
    return policy_payload(request, networks, revision)


@router.get("/admin/maps/{map_id}/probe-policy")
async def policy(map_id: Identifier, request: Request):
    accounts = require_admin(request)
    if accounts.conn.execute("SELECT id FROM topology WHERE id=?", (map_id,)).fetchone() is None:
        raise HTTPException(404, "Карта не найдена")
    return policy_payload(request, request.app.state.policies.get(map_id), accounts.probe_policy_revision(map_id))


@router.put("/admin/maps/{map_id}/probe-policy")
async def save_policy(map_id: Identifier, body: ProbePolicy, request: Request):
    accounts = require_admin(request)
    if accounts.conn.execute("SELECT id FROM topology WHERE id=?", (map_id,)).fetchone() is None:
        raise HTTPException(404, "Карта не найдена")
    networks = parse_policy(body.networks)
    revision = save_policy_revision(request, accounts, map_id, networks, body.revision)
    request.app.state.policies[map_id] = networks
    monitor = request.app.state.monitors.get(map_id)
    if monitor is not None:
        monitor.wake.set()
    return policy_payload(request, networks, revision)


@router.post("/admin/maps/{map_id}/probe-policy/preview")
async def preview_policy(map_id: Identifier, body: ProbePolicy, request: Request):
    accounts = require_admin(request)
    if not accounts.shared(map_id):
        raise HTTPException(404, "Предпросмотр доступен только для общих карт")
    if body.revision != accounts.probe_policy_revision(map_id):
        raise HTTPException(409, "Политика опроса изменилась. Проверьте актуальные сети.")
    networks = parse_policy(body.networks)
    state = request.app.state
    current = state.policies.get(map_id)
    result = {"enabled": 0, "disabled": 0, "allowed": 0, "denied": 0, "dns": 0, "revision": body.revision}
    graph = state.store.for_map(map_id).graph()
    targets = {target for node in graph.nodes if node.enabled for target in node.addresses}
    for target in targets:
        try:
            allowed = permits_address(target, networks)
        except ValueError:
            result["dns"] += 1
            continue
        result["allowed" if allowed else "denied"] += 1
        if allowed != permits_address(target, current):
            result["enabled" if allowed else "disabled"] += 1
    return result


@router.get("/admin/probe-maps")
async def probe_maps(request: Request, after: int = Query(0, ge=0, le=MAX_ID)):
    accounts = require_admin(request)
    return {"maps": [dict(row) for row in accounts.conn.execute("""SELECT t.id, u.username AS owner,
            CASE WHEN o.owner_id IS NULL THEN json_extract(t.body, '$.name') END AS name
        FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id LEFT JOIN users u ON u.id=o.owner_id
        WHERE t.id>? ORDER BY t.id LIMIT 200""", (after,))]}
