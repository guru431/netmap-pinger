"""Verify Rust-created credentials with the existing Python account store."""
from contextlib import closing
from http.cookies import SimpleCookie
import os
import subprocess

import pytest
from fastapi.testclient import TestClient

from netmap.accounts import Accounts, HASH_ROUNDS, SESSION_AGE, token_digest, verify_password
from netmap.app import create_app
from netmap.store import Store
from test_rust_server import ENV, binary, managed_database, serve

pytestmark = pytest.mark.integration


def test_native_private_validation_and_admin_forms_match_fastapi(binary, tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith("NETMAP_"):
            monkeypatch.delenv(key)
    reference, native = tmp_path / "python.sqlite", tmp_path / "rust.sqlite"
    admins = [managed_database(path)[0] for path in (reference, native)]
    credentials = {"username": "admin", "password": "fixture-only-secret"}
    cases = [
        ("POST", "login", credentials, "text/plain", 422),
        ("POST", "account/password", {}, "application/json", 401),
        ("POST", "account/password", {}, "application/json", 401),
        ("POST", "maps", {"name": "Hidden"}, "text/plain", 422),
        ("POST", "maps", {"name": "Shared", "personal": "OFF"}, "application/test+json", 201),
        ("PUT", "admin/maps/2.0/access", {"kind": "user", "principal_id": "2", "access": "edit"},
         "application/json", 200),
        ("PUT", "admin/maps/2/probe-policy", {"revision": "0", "networks": ["192.0.2.0/024", "::ffff:192.0.2.0/120"]},
         "application/json", 200),
        ("GET", "admin/maps/2/probe-policy", None, "application/json", 200),
        ("GET", "admin/maps/2.0_0/access", None, "application/json", 422),
        ("GET", "admin/probe-maps?after=1.0", None, "application/json", 200),
        ("GET", "admin/audit?before=1_000", None, "application/json", 200),
    ]
    app = create_app(reference, monitoring=False)
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1)) as client, \
            serve(binary, native) as call:
        for method, path, body, mime, status in cases:
            python, rust = ({}, {}) if path in {"login", "account/password"} else admins
            result = client.request(method, "/api/" + path, json=body,
                                    headers={"Content-Type": mime, "X-Netmap-Request": "1", **python})
            assert result.status_code == status, (path, result.status_code)
            expected = result.json()
            actual = call("api/" + path, body, method, status, **{"Content-Type": mime, **rust})
            for data in (expected, actual):
                data.pop("generation", None)
                for event in data.get("entries", []):
                    event.pop("occurred_at")
            assert actual == expected, path
        denied = [event for event in actual["entries"] if event["outcome"] == "denied"]
        assert [(event["action"], event["source"]) for event in denied] == [("password", "127.0.0.1")]


def test_native_bootstrap_respects_configured_database_and_explicit_override(binary, tmp_path):
    database = tmp_path / "configured.sqlite"
    override = tmp_path / "override.sqlite"
    passwd = tmp_path / "fixture.htpasswd"
    passwd.write_text("admin:$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86\n", encoding="ascii")
    for flags, target in [([], database), (["--db", override], override)]:
        subprocess.run([binary, *flags, "--create-admin", "--from-htpasswd", passwd],
                       env=dict(ENV, NETMAP_DB=str(database)), cwd=tmp_path, check=True, timeout=10)
        assert target.is_file()
        with closing(Store(target, clock=lambda: 1200)) as store:
            assert Accounts(store.conn).user("admin")["admin"] == 1
    assert not (tmp_path / "var").exists()


def test_native_credentials_can_be_used_after_reverting_to_python(binary, tmp_path):
    db = tmp_path / "members.sqlite"
    _, member, _ = managed_database(db)
    password = "синтетический-пароль"
    with serve(binary, db) as call:
        body = {"username": "ADMIN", "password": "fixture-only-secret"}
        invalid = call("api/login", dict(body, password=[password]), status=422)
        assert password not in repr(invalid)
        # A plain HTTP client cannot turn its own forwarded headers into trusted proxy metadata.
        assert call("api/login", body, **{"X-Forwarded-Proto": "https", "X-Forwarded-Prefix": "/other",
                                          "X-Forwarded-For": "192.0.2.77"}) == {"signed_in": True}
        cookie = SimpleCookie(call.headers["Set-Cookie"])["netmap_session"]
        assert cookie["httponly"] and not cookie["secure"] and cookie["path"] == "/"
        assert cookie["samesite"].lower() == "lax" and int(cookie["max-age"]) == SESSION_AGE
        token = cookie.value
        admin = {"Cookie": "netmap_session=" + token}
        call("api/admin/users", {"username": "Reader", "password": password}, status=201, **admin)
        call("api/account/password", {"current": body["password"], "replacement": password}, **member)
        call("api/state", status=401, **member)
        assert call("api/state", **admin)["account"]["admin"]
        assert call("api/admin/audit?action=login", **admin)["entries"][0]["source"] == "127.0.0.1"

    with closing(Store(db, clock=lambda: 1200)) as store:
        accounts = Accounts(store.conn)
        for username in ("reader", "member"):
            digest = accounts.user(username)["password_hash"]
            assert digest.startswith(f"{HASH_ROUNDS}$")
            assert verify_password(password.encode(), digest)
        created, expires = store.conn.execute(
            "SELECT created_at,expires_at FROM sessions WHERE token_hash=?", (token_digest(token),)
        ).fetchone()
        assert expires - created == SESSION_AGE
        assert accounts.session_user(token, created)["username"] == "admin"
        assert accounts.session_user(token, expires) is None
