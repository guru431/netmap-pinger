"""Browser authentication and administrator endpoints."""
from __future__ import annotations

import asyncio
from ipaddress import ip_address, ip_network
import json
import sqlite3
import time
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, SecretStr, StringConstraints

from .accounts import FAKE_HASH, LOGIN_PATTERN, SESSION_AGE, QuotaExceeded, hash_password, password_bytes, verify_password

COOKIE = "netmap_session"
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


class NamedRequest(BaseModel):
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


class ProbePolicy(BaseModel):
    networks: list[Annotated[str, StringConstraints(max_length=60)]] | None = Field(max_length=100)


class PrivateValidationRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def validated(request):
            try:
                if self.path.startswith("/api/admin/"):
                    require_admin(request)
                elif self.path == "/api/login":
                    get_accounts(request)
                    require_transport(request)
                    request.app.state.login_attempts.check(client_address(request))
                elif request.method != "GET" and self.path != "/api/logout":
                    require_user(request)
                return await handler(request)
            except RequestValidationError:
                return JSONResponse({"detail": "Проверьте значения полей"}, status_code=422)

        return validated


router = APIRouter(prefix="/api", route_class=PrivateValidationRoute)


class LoginAttempts:
    """Track failed checks in a bounded window."""

    def __init__(self, *, source_limit=60, account_limit=10):
        self.window = 0
        self.counts = {}
        self.source_limit, self.account_limit = source_limit, account_limit

    def _refresh(self):
        now = time.monotonic()
        if now >= self.window:
            self.window = now + 60
            self.counts.clear()

    def check(self, source, username=None):
        self._refresh()
        if (self.counts.get(("source", source), 0) >= self.source_limit
                or (username is not None and self.counts.get(("user", username), 0) >= self.account_limit)
                or (username is not None and self.counts.get(("pair", source, username), 0) >= 5)):
            raise HTTPException(429, "Слишком много попыток. Повторите через минуту.")

    def failed(self, source, username):
        self._refresh()
        for key in (("source", source), ("user", username), ("pair", source, username)):
            if key not in self.counts and len(self.counts) >= 4096:
                self.counts.pop(next(iter(self.counts)))
            self.counts[key] = self.counts.get(key, 0) + 1


class PasswordWorkers:
    def __init__(self, workers, queue):
        self.slots = asyncio.Semaphore(workers)
        self.limit, self.pending = workers + queue, 0

    async def run(self, function, *args):
        if self.pending >= self.limit:
            raise HTTPException(429, "Слишком много одновременных запросов. Повторите позже.")
        self.pending += 1

        async def work():
            try:
                async with self.slots:
                    return await asyncio.to_thread(function, *args)
            finally:
                self.pending -= 1

        # A disconnected client must not release a slot while the thread still hashes.
        task = asyncio.create_task(work())
        task.add_done_callback(lambda future: future.exception() if not future.cancelled() else None)
        return await asyncio.shield(task)


def client_address(request):
    return request.client.host if request.client else "local"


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
    user = accounts.session_user(request.cookies.get(COOKIE), time.time())
    if user is None:
        raise HTTPException(401, "Войдите в Netmap Pinger")
    return user


def require_admin(request):
    if not require_user(request)["admin"]:
        raise HTTPException(403, "Требуются права администратора")
    return request.app.state.accounts


def cookie_path(request):
    return (request.scope.get("root_path", "").rstrip("/") or "") + "/"


def clear_session(request, response):
    response.delete_cookie(COOKIE, path=cookie_path(request), httponly=True,
                           secure=request.url.scheme == "https", samesite="lax")
    return response


def valid_password(value, *, new=False):
    try:
        return password_bytes(value.get_secret_value(), new=new)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None


@router.post("/login")
async def login(body: AccountRequest, request: Request):
    accounts = get_accounts(request)
    require_transport(request)
    password = valid_password(body.password)
    client, username = client_address(request), body.username.lower()
    attempts = request.app.state.login_attempts
    attempts.check(client, username)
    user = accounts.user(body.username)
    verified = await request.app.state.login_workers.run(
        verify_password, password, user["password_hash"] if user else FAKE_HASH)
    token = accounts.start_session(user, time.time()) if user and verified else None
    if token is None:
        attempts.failed(client, username)
        raise HTTPException(401, "Неверный логин или пароль")
    accounts.end_session(request.cookies.get(COOKIE))
    response = JSONResponse({"signed_in": True})
    response.set_cookie(COOKIE, token, max_age=SESSION_AGE, httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", path=cookie_path(request))
    return response


@router.post("/logout")
async def logout(request: Request):
    accounts = get_accounts(request)
    require_transport(request)
    accounts.end_session(request.cookies.get(COOKIE))
    return clear_session(request, JSONResponse({"signed_out": True}))


@router.post("/account/password")
async def change_password(body: PasswordRequest, request: Request):
    user = require_user(request)
    current = valid_password(body.current)
    replacement = valid_password(body.replacement, new=True)
    if replacement == current:
        raise HTTPException(400, "Введите другой пароль длиной не менее 12 символов")
    client = client_address(request)
    attempts = request.app.state.password_attempts
    attempts.check(client, user["username"])
    digest = await request.app.state.password_workers.run(
        password_replacement, current, replacement, user["password_hash"])
    if digest is None:
        attempts.failed(client, user["username"])
        raise HTTPException(400, "Текущий пароль неверен")
    if not request.app.state.accounts.change_password(user, digest):
        raise HTTPException(409, "Пароль уже изменён. Войдите снова.")
    return clear_session(request, JSONResponse({"changed": True}))


@router.get("/maps")
async def list_maps(request: Request):
    user = require_user(request)
    return {"maps": [dict(row) | {"access": LEVELS[row["access"]], "personal": bool(row["personal"])}
                     for row in request.app.state.accounts.map_access(user, names=True)]}


@router.post("/maps", status_code=201)
async def create_map(body: MapRequest, request: Request):
    user = require_user(request)
    if not body.personal and not user["admin"]:
        raise HTTPException(403, "Требуются права администратора")
    try:
        map_id = request.app.state.accounts.create_map(body.name, user["id"] if body.personal else None, user)
    except QuotaExceeded as exc:
        raise HTTPException(409, str(exc)) from None
    request.app.state.start_monitor(map_id)
    return {"id": map_id}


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
        accounts.set_disabled(require_user(request), user_id, body.disabled, body.transfer_to)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    request.app.state.sync_monitors()
    return {"disabled": body.disabled}


@router.get("/admin/audit")
async def audit(request: Request, before: int | None = Query(None, ge=1, le=MAX_ID)):
    return {"entries": require_admin(request).audit_entries(before)}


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
    return {"access": body.access}


@router.get("/admin/maps/{map_id}/probe-policy")
async def policy(map_id: Identifier, request: Request):
    accounts = require_admin(request)
    if accounts.conn.execute("SELECT id FROM topology WHERE id=?", (map_id,)).fetchone() is None:
        raise HTTPException(404, "Карта не найдена")
    networks = request.app.state.policies.get(map_id)
    return {"networks": [str(network) for network in networks] if networks is not None else None}


@router.put("/admin/maps/{map_id}/probe-policy")
async def save_policy(map_id: Identifier, body: ProbePolicy, request: Request):
    accounts = require_admin(request)
    if accounts.conn.execute("SELECT id FROM topology WHERE id=?", (map_id,)).fetchone() is None:
        raise HTTPException(404, "Карта не найдена")
    try:
        networks = None if body.networks is None else tuple(dict.fromkeys(
            ip_network(value.strip(), strict=True) for value in body.networks))
    except ValueError:
        raise HTTPException(422, "Укажите адреса или сети в формате CIDR") from None
    with accounts.conn:
        if networks is None:
            accounts.conn.execute("DELETE FROM map_probe_policy WHERE map_id=?", (map_id,))
        else:
            accounts.conn.execute("""INSERT INTO map_probe_policy VALUES (?,?)
                ON CONFLICT(map_id) DO UPDATE SET networks=excluded.networks""",
                                  (map_id, json.dumps([str(network) for network in networks])))
        accounts.audit(require_user(request), "probe_policy", map_id=map_id)
    request.app.state.policies[map_id] = networks
    monitor = request.app.state.monitors.get(map_id)
    if monitor is not None:
        monitor.wake.set()
    return {"networks": [str(network) for network in networks] if networks is not None else None}


@router.get("/admin/probe-maps")
async def probe_maps(request: Request):
    accounts = require_admin(request)
    return {"maps": [dict(row) for row in accounts.conn.execute("""SELECT t.id, u.username AS owner,
            CASE WHEN o.owner_id IS NULL THEN json_extract(t.body, '$.name') END AS name
        FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id LEFT JOIN users u ON u.id=o.owner_id
        ORDER BY t.id""")]}
