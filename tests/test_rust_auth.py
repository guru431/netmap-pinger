"""Verify Rust-created credentials with the existing Python account store."""
from contextlib import closing
from http.cookies import SimpleCookie
import subprocess

import pytest

from netmap.accounts import Accounts, HASH_ROUNDS, SESSION_AGE, token_digest, verify_password
from netmap.store import Store
from test_rust_server import ENV, binary, managed_database, serve

pytestmark = pytest.mark.integration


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
