"""Authentication, authorization and persistence across Netmap maps."""
import asyncio
from contextlib import closing
import shutil
import threading
import sqlite3
from types import SimpleNamespace

import bcrypt
from fastapi.testclient import TestClient
import pytest

try:
    import httpx2 as httpx
except ModuleNotFoundError as exc:
    if exc.name != "httpx2":
        raise
    import httpx  # Older Starlette test environments.

from netmap import access, accounts
from netmap.app import create_app, main
from netmap.model import Graph, Node
from netmap.store import Store

NOW = 100_000
PASSWORD = "synthetic-start-password"
TEST_HASH_ROUNDS = 1000
REQUEST = {"X-Netmap-Request": "1", "Origin": "https://testserver"}
TARGET = "192.0.2.7"


@pytest.fixture(scope="module")
def managed_template(tmp_path_factory):
    path = tmp_path_factory.mktemp("managed") / "netmap.sqlite"
    with closing(Store(path, clock=lambda: NOW)) as store:
        directory = accounts.Accounts(store.conn)
        password = PASSWORD.encode()
        assert directory.create_initial_admin("admin", accounts.hash_password(password, rounds=TEST_HASH_ROUNDS))
        assert not directory.create_initial_admin("other-admin", accounts.hash_password(password, rounds=TEST_HASH_ROUNDS))
        store.save(Graph(name="Original map", nodes=[Node(id="same-id", name="Original node", x=0, y=0,
                                                           addresses=[TARGET])]))
    return path


@pytest.fixture
def managed_db(managed_template, tmp_path, monkeypatch):
    monkeypatch.setattr(accounts, "HASH_ROUNDS", TEST_HASH_ROUNDS)
    monkeypatch.setattr(access, "time", SimpleNamespace(time=lambda: NOW, monotonic=lambda: NOW))
    # Copy only after the template's last connection has closed and checkpointed the WAL.
    return shutil.copyfile(managed_template, tmp_path / "netmap.sqlite")


def sign_in(client, username, password=PASSWORD):
    response = client.post("/api/login", headers=REQUEST, json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    cookie = response.cookies[access.COOKIE]
    client.cookies.clear()
    assert "HttpOnly" in response.headers["set-cookie"] and "Secure" in response.headers["set-cookie"]
    return REQUEST | {"Cookie": f"{access.COOKIE}={cookie}"}


def create_user(client, admin, username):
    response = client.post("/api/admin/users", headers=admin, json={"username": username, "password": PASSWORD})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def test_original_map_opens_for_admin_and_grants_apply_per_map(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        for endpoint in ("state", "export", "export?format=friendly", "history", "statistics", "maps", "admin/directory"):
            assert client.get(f"/api/{endpoint}").status_code == 401
        assert client.put("/api/map", headers=REQUEST, json={}).status_code == 401
        admin = sign_in(client, "admin")
        original = client.get("/api/state", headers=admin).json()
        assert original["map_id"] == 1 and original["graph"]["name"] == "Original map"
        assert original["graph"]["revision"] == 1 and original["access"] == "edit"
        member_id = create_user(client, admin, "member")
        member = sign_in(client, "MEMBER")
        assert client.get("/api/state", headers=member).json()["graph"] is None
        assert client.get("/api/state?map_id=1", headers=member).status_code == 404
        listing = client.get("/api/maps", headers=member).json()
        assert listing["maps"] == [] and listing["quota"]["targets"] == 0
        assert client.get("/api/admin/directory", headers=member).status_code == 403
        assert client.post("/api/maps", headers=member, json={"name": "Shared", "personal": False}).status_code == 403
        shared = client.post("/api/maps", headers=admin, json={"name": "Shared", "personal": False}).json()["id"]
        assert client.get("/api/state", headers=admin).json()["map_id"] == 1

        group = client.post("/api/admin/groups", headers=admin, json={"name": "Operators"}).json()["id"]
        membership_path = f"/api/admin/groups/{group}/members/{member_id}"
        assert client.put(membership_path, headers=admin, json={"member": True}).status_code == 200
        group_grant = {"kind": "group", "principal_id": group, "access": "edit"}
        user_grant = {"kind": "user", "principal_id": member_id, "access": "view"}
        grants_path = "/api/admin/maps/1/access"
        assert client.put(grants_path, headers=admin, json=user_grant).status_code == 200
        assert client.put(grants_path, headers=admin, json=group_grant).status_code == 200
        assert client.get("/api/state", headers=member).json()["access"] == "edit"
        assert client.get(f"/api/export?map_id={shared}", headers=member).status_code == 404
        assert client.put("/api/map", headers=member, json=original["graph"]).status_code == 200
        assert client.put("/api/map", headers=member, json=original["graph"]).status_code == 409
        assert client.put(membership_path, headers=admin, json={"member": False}).status_code == 200
        assert client.get("/api/state", headers=member).json()["access"] == "view"
        for method, endpoint, body in (
            ("PUT", "map", original["graph"]), ("POST", "map/preview", original["graph"]), ("POST", "poll", {}),
            ("POST", "diagnostics", {"node_id": "same-id", "target": TARGET, "command": "ping"}),
            ("POST", "diagnostics", {"node_id": "same-id", "target": TARGET, "command": "iperf-reverse"}),
            ("POST", "diagnostics", {"node_id": "same-id", "target": TARGET, "command": "tcp", "ports": [443]}),
        ):
            assert client.request(method, f"/api/{endpoint}", headers=member, json=body).status_code == 403
        assert client.get("/api/export", headers=member).status_code == 200
        assert b"  Item0=Original node\r\n" in client.get("/api/export?format=friendly", headers=member).content
        layout = {"revision": 2, "positions": {"same-id": [200, 200]}, "bends": {}, "captions": {}}
        assert client.post("/api/export/diagram?map_id=1", headers=member, json=layout).status_code == 200
        assert client.post(f"/api/export/diagram?map_id={shared}", headers=member, content=b"{").status_code == 404
        assert client.put(grants_path, headers=admin, json=user_grant | {"access": None}).status_code == 200
        assert client.get("/api/history", headers=member).status_code == 404


def test_personal_map_and_measurements_are_private_even_from_admin(managed_db, monkeypatch):
    watch = managed_db.parent / "navigation.json"
    watch.write_text('{"version":2}', encoding="utf-8")
    monkeypatch.setenv("NETMAP_WATCH_INDEX", str(watch))
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        create_user(client, admin, "owner")
        owner = sign_in(client, "owner")
        personal = client.post("/api/maps", headers=owner, json={"name": "Private"}).json()["id"]
        path = f"?map_id={personal}"
        state = client.get("/api/state", headers=owner).json()
        assert state["personal"] and state["map_id"] == personal
        node = Node(id="same-id", name="Private node", x=0, y=0, addresses=[TARGET])
        body = Graph(name="Private", nodes=[node]).model_dump()
        assert client.put(f"/api/map{path}", headers=owner, json=body).status_code == 200
        assert client.get(f"/api/watch{path}", headers=owner).status_code == 404
        assert client.get("/api/watch", headers=admin).json() == {"version": 2}
        assert client.get(f"/api/admin/maps/{personal}/access", headers=admin).status_code == 404

    with closing(Store(managed_db)) as store:
        private = store.for_map(personal)
        for scoped, status, rtt in ((store, "up", 4.0), (private, "down", None)):
            scoped.result(TARGET, status, NOW - 2, rtt, nodes=scoped.graph().nodes)
        assert not store.conn.execute("PRAGMA foreign_key_check").fetchall()

    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        for monitor in client.app.state.monitors.values():
            monitor.clock = lambda: NOW
        assert client.get(f"/api/export{path}", headers=admin).status_code == 404
        assert client.get(f"/api/export{path}&format=friendly", headers=admin).status_code == 404
        private_map = client.get(f"/api/export{path}&format=friendly", headers=owner)
        assert b"  Item0=Private node\r\n" in private_map.content and b"Original node" not in private_map.content
        assert client.get("/api/maps", headers=admin).json()["maps"] == [
            {"id": 1, "personal": False, "archived": False, "name": "Original map", "access": "edit"},
        ]
        for headers, suffix, status, name, received in (
            (admin, "?map_id=1", "up", "Original node", 1), (owner, path, "down", "Private node", 0),
        ):
            assert client.get(f"/api/state{suffix}", headers=headers).json()["nodes"]["same-id"]["status"] == status
            history = client.get(f"/api/history{suffix}", headers=headers).json()["items"]
            assert [(row["status"], row["node_name"]) for row in history] == [(status, name)]
            stats = client.get(f"/api/statistics{suffix}", headers=headers).json()["items"]
            assert [(row["summary"]["received"], row["name"]) for row in stats] == [(received, name)]
        assert client.get("/api/statistics?map_id=1", headers=owner).status_code == 404


def test_login_session_boundary_and_password_changes(managed_db, monkeypatch):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        body = {"username": "admin", "password": PASSWORD}
        assert client.post("/api/login", json=body).status_code == 403
        assert client.post("/api/login", headers=REQUEST | {"Origin": "https://another.example"}, json=body).status_code == 403
        assert client.post("http://testserver/api/login", headers={"X-Netmap-Request": "1"}, json=body).status_code == 403
        response = client.post("/api/login", headers=REQUEST, json=body | {"password": [PASSWORD]})
        assert response.status_code == 422 and PASSWORD not in response.text
        assert client.post("/api/login", headers=REQUEST, json=body | {"password": "wrong"}).status_code == 401
        first = sign_in(client, "admin")
        second = sign_in(client, "admin")
        assert client.post("/api/logout", headers=second).status_code == 200
        assert client.get("/api/state", headers=second).status_code == 401
        second = sign_in(client, "admin")
        change = {"current": PASSWORD, "replacement": "synthetic-new-password"}
        assert client.post("/api/account/password", headers=first, json=change).status_code == 200
        assert client.get("/api/state", headers=first).status_code == 401
        assert client.get("/api/state", headers=second).status_code == 401
        current = sign_in(client, "admin", change["replacement"])
        monkeypatch.setattr(access.time, "time", lambda: NOW + accounts.SESSION_AGE)
        assert client.get("/api/state", headers=current).status_code == 401


def test_damaged_password_record_rejects_login(managed_db):
    with closing(Store(managed_db)) as store, store.conn:
        store.conn.execute("UPDATE users SET password_hash='damaged' WHERE username='admin'")
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        body = {"username": "admin", "password": PASSWORD}
        assert client.post("/api/login", headers=REQUEST, json=body).status_code == 401
    for bad in ("0$" + "00" * 48, "99999999999$" + "00" * 48, "1$not-hex",
                "1$" + "00" * 16 + "я" * 64, b"damaged"):
        assert not accounts.verify_password(b"test", bad)


def test_account_mode_denies_access_before_admin_provisioning(tmp_path, monkeypatch):
    monkeypatch.setenv("NETMAP_ACCOUNTS", "1")
    with TestClient(create_app(tmp_path / "fresh.sqlite", monitoring=False)) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/state").status_code == 403  # The direct host is not loopback.
        assert client.get("https://testserver/api/export").status_code == 401


def test_bootstrap_preserves_apache_bcrypt_password(tmp_path, monkeypatch):
    db = tmp_path / "netmap.sqlite"
    source = tmp_path / "old.htpasswd"
    digest = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode("ascii").replace("$2b$", "$2y$", 1)
    source.write_text(f"admin:{digest}\n", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["netmap.accounts", "--db", str(db), "--from-htpasswd", str(source)])
    accounts.main()
    with TestClient(create_app(db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        assert client.get("/api/state", headers=admin).json()["map_id"] == 1


def test_legacy_measurements_migrate_to_map_one(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript("""
            CREATE TABLE topology (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER, body TEXT);
            CREATE TABLE probes (target TEXT PRIMARY KEY, status TEXT, checked_at REAL, rtt_ms REAL, detail TEXT);
            CREATE TABLE history (id INTEGER PRIMARY KEY, node_id TEXT, node_name TEXT, target TEXT,
                status TEXT, started_at REAL, last_at REAL, ended_at REAL, initial INTEGER, detail TEXT);
            CREATE UNIQUE INDEX history_open ON history(node_id,target) WHERE ended_at IS NULL;
            CREATE TABLE history_detail (history_id INTEGER, observed_at REAL, detail TEXT,
                PRIMARY KEY (history_id, observed_at));
            CREATE TABLE probe_statistics (target TEXT, resolution INTEGER, bucket INTEGER, sent INTEGER,
                received INTEGER, errors INTEGER, minimum REAL, maximum REAL, total REAL, squares REAL,
                histogram TEXT, first_at REAL, last_at REAL, PRIMARY KEY(target,resolution,bucket));
            INSERT INTO probes VALUES ('192.0.2.7','up',1201,4,'old probe');
            INSERT INTO history VALUES (2,'same-id','Original node','192.0.2.7','up',1200,1201,NULL,1,'old history');
            INSERT INTO history_detail VALUES (2,1200,'old detail');
            INSERT INTO probe_statistics VALUES ('192.0.2.7',300,1200,1,1,0,4,4,4,16,'{"26":1}',1201,1201);
        """)
        conn.execute("INSERT INTO topology VALUES (1,7,?)", (Graph(name="Legacy").model_dump_json(),))
    with closing(Store(path)) as store:
        assert (store.graph().name, store.revision()) == ("Legacy", 7)
        assert store.results()[TARGET]["rtt_ms"] == 4
        history = store.history.query(since=1199, until=1202, now=1202, stale_after=45)["items"]
        assert history[0]["detail"] == "old detail"
        assert store.statistics.series(TARGET, 1200, 1202, 300)["summary"]["received"] == 1
        directory = accounts.Accounts(store.conn)
        new = store.for_map(directory.create_map("Shared", None))
        new.history.record("same-id", "New node", TARGET, "down", 1201, 45)
        assert new.results() == {} and new.statistics.series(TARGET, 1200, 1202, 300)["summary"]["received"] == 0


def test_account_disable_transfers_maps_revokes_sessions_and_audits_import(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        owner_id = create_user(client, admin, "owner")
        target_id = create_user(client, admin, "recipient")
        owner = sign_in(client, "owner")
        recipient = sign_in(client, "recipient")
        personal = client.post("/api/maps", headers=owner, json={"name": "Private notes"}).json()["id"]
        private_api = f"/api/map?map_id={personal}"
        graph = Graph(name="Private notes", nodes=[Node(id="host", name="Private node", x=1, y=2,
                                                       addresses=[TARGET])]).model_dump()
        assert client.put(private_api + "&import_revision=0", headers=owner, json=graph).status_code == 200
        url = f"/api/admin/users/{owner_id}/state"
        assert client.put(url, headers=owner, json={"disabled": True}).status_code == 403
        assert client.put(url, headers=admin, json={"disabled": True, "transfer_to": target_id}).status_code == 200
        assert client.get(f"/api/state?map_id={personal}", headers=owner).status_code == 401
        assert client.get(f"/api/state?map_id={personal}", headers=recipient).json()["graph"]["revision"] == 1
        assert client.get(f"/api/state?map_id={personal}", headers=admin).status_code == 404
        assert client.post("/api/login", headers=REQUEST, json={"username": "owner", "password": PASSWORD}).status_code == 401
        assert client.get("/api/admin/audit", headers=recipient).status_code == 403
        journal = client.get("/api/admin/audit", headers=admin)
        assert "Private notes" not in journal.text and TARGET not in journal.text and PASSWORD not in journal.text
        imported = next(x for x in journal.json()["entries"] if x["action"] == "import")
        assert (imported["actor"], imported["map_id"], imported["from_revision"], imported["to_revision"]) == (
            "owner", personal, 0, 1)


def test_personal_quotas_and_account_map_permissions_before_json(managed_db, monkeypatch):
    monkeypatch.setattr(accounts, "PERSONAL_MAPS", 1)
    monkeypatch.setattr(accounts, "PERSONAL_TARGETS", 1)
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        def must_not_read():
            pytest.fail("unauthorized topology request read the body")
            yield b"{}"
        assert client.put("/api/map", headers=REQUEST | {"Content-Type": "application/json"},
                          content=must_not_read()).status_code == 401
        assert client.post("/api/login", headers=REQUEST | {"Content-Type": "application/json"},
                           content=b" " * 4097).status_code == 413
        admin = sign_in(client, "admin")
        user = create_user(client, admin, "editor")
        editor = sign_in(client, "editor")
        assert client.put("/api/admin/maps/1/access", headers=admin, json={
            "kind": "user", "principal_id": user, "access": "edit"}).status_code == 200
        graph = client.get("/api/state", headers=editor).json()["graph"]
        graph["nodes"].append(Node(id="new", name="New", x=0, y=0, addresses=[TARGET], netwatch=False).model_dump())
        assert client.put("/api/map", headers=editor, json=graph).json()["nodes"][1]["netwatch"] is True
        personal = client.post("/api/maps", headers=editor, json={"name": "Personal"}).json()["id"]
        assert client.post("/api/maps", headers=editor, json={"name": "Overflow"}).status_code == 409
        private = Graph(nodes=[Node(id="host", name="Targets", x=0, y=0,
                                    addresses=[TARGET, "192.0.2.6"])]).model_dump()
        preview = client.post(f"/api/map/preview?map_id={personal}", headers=editor, json=private).json()
        assert preview["quota"]["blocked"] and preview["quota"]["after"] == 2
        assert preview["quota"]["targets"] == 0 and preview["quota"]["maps"] == 1
        assert client.put(f"/api/map?map_id={personal}", headers=editor, json=private).status_code == 409
        assert client.put(f"/api/admin/users/{user}/state", headers=admin, json={"disabled": True}).status_code == 200
        assert personal not in client.app.state.monitors
        assert client.put(f"/api/admin/users/{user}/state", headers=admin, json={"disabled": False}).status_code == 200
        assert personal in client.app.state.monitors


def test_probe_policy_checks_resolved_target_and_mail_test_uses_no_queue(managed_db, monkeypatch):
    sent = []
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        user = create_user(client, admin, "viewer")
        viewer = sign_in(client, "viewer")
        client.put("/api/admin/maps/1/access", headers=admin,
                   json={"kind": "user", "principal_id": user, "access": "view"})
        settings = client.get("/api/state", headers=admin).json()["graph"]
        settings["nodes"][0]["addresses"].append("service.example")
        settings["settings"]["netwatch_recipient"] = "test@example.test"
        assert client.put("/api/map", headers=admin, json=settings).status_code == 200
        policy = "/api/admin/maps/1/probe-policy"
        assert client.put(policy, headers=viewer, json={"networks": []}).status_code == 403
        assert client.put(policy, headers=admin, json={"networks": ["192.0.2.0/24"], "revision": 0}).status_code == 200
        async def resolve(*args):
            return "198.51.100.15"
        monitor = client.app.state.monitor
        monkeypatch.setattr(monitor, "resolver", resolve)
        assert client.post("/api/map/target-check", headers=admin,
                           json={"target": "service.example"}).json()["status"] == "denied"
        runner = client.app.state.diagnostics
        for command in ("ping", "iperf", "iperf-reverse", "tcp"):
            runner.last.clear()
            body = {"node_id": "same-id", "target": "service.example", "command": command}
            assert client.post("/api/diagnostics", headers=admin, json=body).status_code == 403
            assert runner.active == 0 and not runner.owners
        assert client.get("/api/operations", headers=viewer).json()["mail"] is None
        assert client.post("/api/netwatch/test", headers=viewer).status_code == 403
        monkeypatch.setattr(client.app.state, "mailer", lambda *args, **kwargs: sent.append((args, kwargs)))
        assert client.post("/api/netwatch/test", headers=admin).json() == {"sent": True}
        assert sent[0][1] == {"recipient": "test@example.test"}
        assert client.get("/api/operations", headers=admin).json()["mail"]["queued"] == 0


def test_successful_logins_behind_same_proxy_do_not_consume_failure_budget(managed_db, monkeypatch):
    monkeypatch.setattr(access, "FAKE_HASH", accounts.hash_password(b"unused fixture"))
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        for _ in range(12):
            sign_in(client, "admin")
        for _ in range(5):
            assert client.post("/api/login", headers=REQUEST,
                               json={"username": "wrong", "password": "no"}).status_code == 401
        assert client.post("/api/login", headers=REQUEST,
                           json={"username": "wrong", "password": "no"}).status_code == 429
        sign_in(client, "admin")


def test_direct_external_binding_requires_explicit_accounts(monkeypatch, tmp_path):
    args = ["netmap.app", "--db", str(tmp_path / "map.db"), "--host", "0.0.0.0"]
    monkeypatch.setattr("sys.argv", args)
    monkeypatch.delenv("NETMAP_ACCOUNTS", raising=False)
    calls = []
    monkeypatch.setattr("netmap.app.create_app", lambda db: create_app(db, monitoring=False))
    monkeypatch.setattr("uvicorn.run", lambda app, **options: calls.append((app, options)))
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2 and not calls
    monkeypatch.setenv("NETMAP_ACCOUNTS", "1")
    main()
    with TestClient(calls[0][0], base_url="https://testserver") as client:
        assert calls[0][1]["host"] == "0.0.0.0"
        assert client.get("/api/state").status_code == 401


@pytest.mark.parametrize("endpoint", ["login", "account/password"])
def test_failed_password_budget_reserves_overlapping_checks(managed_db, monkeypatch, endpoint):
    app = create_app(managed_db, monitoring=False)
    done = threading.Event()

    def delayed_failure(*_args):
        assert done.wait(timeout=2)
        return None

    async def scenario():
        async with app.router.lifespan_context(app):
            state = app.state
            state.password_workers = access.PasswordWorkers(1, 10)
            admin = state.accounts.user("admin")
            cookie = state.accounts.start_session(admin, NOW)
            headers = REQUEST | {"Cookie": f"{access.COOKIE}={cookie}"}
            body = ({"username": "admin", "password": "no"} if endpoint == "login" else
                    {"current": "no", "replacement": "synthetic-replacement"})
            limit = state.login_attempts if endpoint == "login" else state.password_attempts
            workers = state.login_workers if endpoint == "login" else state.password_workers
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="https://testserver") as client:
                tasks = [asyncio.create_task(client.post(f"/api/{endpoint}", headers=headers, json=body))
                         for _ in range(5)]
                try:
                    async with asyncio.timeout(1):
                        while workers.pending < 5:
                            await asyncio.sleep(0)
                    assert limit.pending[("pair", "127.0.0.1", "admin")] == 5
                    response = await client.post(f"/api/{endpoint}", headers=headers, json=body)
                    assert response.status_code == 429
                    assert "через минуту" in response.json()["detail"]
                finally:
                    done.set()
                    responses = await asyncio.gather(*tasks)
                assert [r.status_code for r in responses] == [401 if endpoint == "login" else 400] * 5

    monkeypatch.setattr(access, "verify_password", delayed_failure)
    monkeypatch.setattr(access, "password_replacement", delayed_failure)
    asyncio.run(scenario())


def test_empty_policy_blocks_dns_and_archived_maps_are_lazy(managed_db, monkeypatch):
    async def forbidden(*args):
        pytest.fail("A blocked map attempted DNS or ICMP")

    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        assert client.get("/api/admin/probe-maps").status_code == 401
        admin = sign_in(client, "admin")
        create_user(client, admin, "operator")
        owner = sign_in(client, "operator")
        assert client.post("/api/maps", headers=owner, json={"name": "invalid\nname"}).status_code == 422
        ident = client.post("/api/maps", headers=owner, json={"name": "Hidden topology"}).json()["id"]
        assert client.get("/api/admin/probe-maps", headers=owner).status_code == 403
        listing = client.get("/api/admin/probe-maps?after=1", headers=admin).json()["maps"]
        assert listing == [{"id": ident, "name": None, "owner": "operator"}]
        suffix = f"?map_id={ident}"
        monitor = client.app.state.monitors[ident]
        monkeypatch.setattr(monitor, "resolver", forbidden)
        monkeypatch.setattr(monitor, "probe", forbidden)
        node = Node(id="n", name="N", x=1, y=1, addresses=["blocked.example"])
        graph = Graph(nodes=[node]).model_dump()
        assert client.put("/api/map" + suffix, headers=owner, json=graph).status_code == 200
        assert client.get("/api/state" + suffix, headers=owner).json()["probe_blocked"]
        client.portal.call(monitor.round)
        body = {"target": "blocked.example"}
        check = "/api/map/target-check" + suffix
        assert client.post(check, headers=owner, json=body).json() == {"status": "denied"}
        assert client.post("/api/diagnostics" + suffix, headers=owner,
                           json=dict(body, node_id="n", command="ping")).status_code == 403
        assert client.app.state.diagnostics.active == 0
        assert client.put(f"/api/maps/{ident}/archive", headers=owner, json={"archived": True}).status_code == 200
        assert client.post(check, headers=owner, json=body).status_code == 409
        paused = client.get("/api/state" + suffix, headers=owner).json()
        assert paused["nodes"]["n"]["status"] == "paused"
        params = {key: paused[key] for key in ("revision", "state_version", "generation")}
        params["map_id"] = ident
        unchanged = client.get("/api/state", params=params, headers=owner).json()
        assert unchanged["state_version"] == paused["state_version"] and "nodes" not in unchanged
        denied = client.get("/api/state", params=params, headers=admin)
        assert denied.status_code == 404 and denied.headers["X-Netmap-Error"] == "map-unavailable"
        assert client.get("/api/operations", headers=owner).json()["maps"][0]["collector"]["paused_reason"] == "archived"
        assert ident not in client.app.state.monitors
        assert client.put(f"/api/maps/{ident}/archive", headers=owner, json={"archived": False}).status_code == 200
        resumed = client.get("/api/state", params=params, headers=owner).json()
        assert resumed["monitoring_paused"] is None and resumed["nodes"]["n"]["status"] != "paused"
        assert client.put(f"/api/maps/{ident}/archive", headers=owner, json={"archived": True}).status_code == 200
        assert client.get("/api/state", params=params, headers=owner).json()["nodes"]["n"]["status"] == "paused"


def test_generation_and_permissions_protect_work_and_policies(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        viewer_id = create_user(client, admin, "viewer")
        viewer = sign_in(client, "viewer")
        assert client.put("/api/admin/maps/1/access", headers=admin,
                          json={"kind": "user", "principal_id": viewer_id, "access": "view"}).is_success
        windows = "/api/maintenance"
        data = {"node_id": "same-id", "since": 100, "until": 200, "reason": "Synthetic"}
        assert client.post(windows, headers=viewer, json=data).status_code == 403
        assert client.post(windows, headers=admin, json=dict(data, until=1e20)).status_code == 422
        ident = client.post(windows, headers=admin, json=data).json()["id"]
        url = f"{windows}/{ident}"
        listed = client.get(windows + "?since=1&until=300", headers=admin).json()
        assert listed["generation"] and listed["items"][0]["version"] == 0
        body = {"version": 0, "suppress_mail": True}
        stale = admin | {"X-Netmap-Generation": "stale"}
        assert client.put(url + "/mail", headers=stale, json=body).status_code == 409
        assert client.put(url + "/mail", headers=viewer, json=body).status_code == 403
        assert client.delete(url, headers=viewer).status_code == 403
        assert client.put(url + "/mail", headers=admin, json=body).status_code == 200
        assert client.put(url + "/mail", headers=admin, json=body).status_code == 409
        assert client.delete(url + "?version=1", headers=stale).status_code == 409
        assert client.delete(url + "?version=0", headers=admin).status_code == 409
        assert client.delete(url + "?version=1", headers=admin).status_code == 204
        assert client.delete(url, headers=admin).status_code == 404
        assert client.put(url + "/mail", headers=admin, json=body).status_code == 404
        policy = "/api/admin/maps/1/probe-policy"
        for path in (policy, "/api/admin/personal-probe-policy"):
            assert client.get(path, headers=admin).json()["generation"] == listed["generation"]
            assert client.put(path, headers=stale, json={"networks": [], "revision": 0}).status_code == 409
        assert client.post(policy + "/preview", headers=stale, json={"networks": [], "revision": 0}).status_code == 409


def test_guard_health_and_cross_site_boundaries(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        assert set(client.get("/api/health").json()) == {"alive", "ready", "status", "last_completed", "last_progress"}
        other = admin | {"Sec-Fetch-Site": "cross-site"}
        assert client.post("/api/poll", headers=other).status_code == 403
        assert client.get("/api/history?download=true", headers=other).status_code == 403
        managed_db.with_name(managed_db.name + ".deploying").touch()
        assert client.post("/api/poll", headers=admin).status_code == 503
        assert client.post("/api/netwatch/test", headers=admin).status_code == 503
        assert client.get("/api/state", headers=admin).status_code == 200


def test_release_guard_suspends_mail_without_losing_saved_recipient(managed_db, monkeypatch):
    from netmap.netwatch import Netwatch

    guard = managed_db.with_name(managed_db.name + ".deploying")
    guard.touch()
    monkeypatch.setenv("NETMAP_SMTP_HOST", "relay.example")
    monkeypatch.setenv("NETMAP_SMTP_SENDER", "from@example.org")
    monkeypatch.setenv("NETMAP_SMTP_PASSWORD", "test-only")
    with closing(Store(managed_db)) as store:
        graph = store.graph()
        graph.settings.netwatch_recipient = "test@example.org"
        store.save(graph)
    callbacks = []

    async def mail(self, send, get_recipient, *, batch):
        callbacks.append(get_recipient)
        await self.stopping.wait()

    async def probe(target, timeout):
        return "up", 1, ""

    monkeypatch.setattr(Netwatch, "deliver", mail)
    with TestClient(create_app(managed_db, probe=probe)) as client:
        client.get("/api/health")
        get_recipient, = callbacks
        assert not get_recipient()
        guard.unlink()
        assert get_recipient() == "test@example.org"


def test_session_limits_revocation_and_audit_filters(managed_db):
    with closing(Store(managed_db)) as store:
        directory = accounts.Accounts(store.conn)
        user = directory.user("admin")
        tokens = [directory.start_session(user, NOW + i) for i in range(21)]
        assert directory.session_user(tokens[0], NOW + 21) is None
        assert directory.session_user(tokens[1], NOW + 21)
        directory.session_user(tokens[-1], NOW + 900)
        assert store.conn.execute("SELECT max(last_seen_at) FROM sessions").fetchone()[0] == NOW + 900
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        first, admin = sign_in(client, "admin"), sign_in(client, "admin")
        assert client.post("/api/account/revoke", headers=REQUEST).status_code == 401
        assert client.get("/api/state", headers=first).status_code == 200
        assert client.post("/api/account/revoke", headers=admin).status_code == 200
        assert client.get("/api/state", headers=first).status_code == 401
        uid = create_user(client, admin, "guest")
        guest = sign_in(client, "guest")
        assert client.post(f"/api/admin/users/{uid}/revoke", headers=admin).status_code == 200
        assert client.get("/api/state", headers=guest).status_code == 401
        logged = client.get("/api/admin/audit?action=login&actor=guest", headers=admin).json()["entries"]
        assert len(logged) == 1 and logged[0]["outcome"] == "applied"
        assert logged[0]["source"] and PASSWORD not in repr(logged)
        bad = {"username": "guest", "password": "no"}
        assert client.post("/api/login", headers=REQUEST, json=bad).status_code == 401
        assert client.get("/api/admin/audit?action=login&actor=guest", headers=admin).json()["entries"][0]["outcome"] == "denied"


def test_initial_probe_policy_is_saved_with_personal_map(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        create_user(client, admin, "owner")
        owner = sign_in(client, "owner")
        defaults = "/api/admin/personal-probe-policy"
        assert client.get(defaults, headers=owner).status_code == 403
        initial = client.get(defaults, headers=admin).json()
        saved = client.put(defaults, headers=admin, json={
            "revision": initial["revision"], "networks": ["::ffff:192.0.2.0/120", "192.0.2.0/24", "2001:db8::/32"]
        }).json()
        assert saved["networks"] == ["192.0.2.0/24", "2001:db8::/32"]
        personal = client.post("/api/maps", headers=owner, json={"name": "Private"}).json()["id"]
        monitor = client.app.state.monitors[personal]
        assert all(monitor.permits(target) for target in ["::ffff:192.0.2.1", "192.0.2.1", "2001:db8::1"])
        assert all(not monitor.permits(target) for target in ["::ffff:192.0.3.1", "2001:db9::1"])
        assert client.put(defaults, headers=admin, json={"networks": [], "revision": saved["revision"]}).status_code == 200
        assert client.put(defaults, headers=admin, json=saved).status_code == 409
        assert monitor.permits("192.0.2.1")
        second = client.post("/api/maps", headers=owner, json={"name": "Blocked"}).json()["id"]
        assert not client.app.state.monitors[second].permits("192.0.2.1")
        policy = f"/api/admin/maps/{personal}/probe-policy"
        assert client.put(policy, headers=admin, json={"networks": None, "revision": 0}).status_code == 200
        assert client.put(policy, headers=admin, json={"networks": [], "revision": 0}).status_code == 409
        assert monitor.permits("192.0.3.1")


def test_over_quota_owner_can_regain_access_transfer_and_reduce_load(managed_db, monkeypatch):
    monkeypatch.setattr(accounts, "PERSONAL_TARGETS", 1)
    with closing(Store(managed_db)) as store:
        directory = accounts.Accounts(store.conn)
        digest = accounts.hash_password(PASSWORD.encode())
        owner_id = directory.create_user("owner", digest)
        recipient_id = directory.create_user("recipient", digest)
        personal = directory.create_map("Legacy", owner_id)
        store.for_map(personal).save(Graph(name="Legacy", nodes=[
            Node(id="legacy", name="Legacy", x=0, y=0, addresses=[TARGET, "192.0.2.8"])]))
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        state = f"/api/admin/users/{owner_id}/state"
        suffix = f"?map_id={personal}"
        assert client.put(state, headers=admin, json={"disabled": True}).status_code == 200
        assert client.put(state, headers=admin, json={"disabled": False}).status_code == 200
        owner = sign_in(client, "owner")
        assert client.get("/api/state" + suffix, headers=owner).json()["monitoring_paused"] == "quota"
        assert client.post("/api/poll" + suffix, headers=owner).status_code == 409
        assert client.put(state, headers=admin, json={"disabled": True, "transfer_to": recipient_id}).status_code == 200
        assert client.get("/api/state" + suffix, headers=owner).status_code == 401
        recipient = sign_in(client, "recipient")
        data = client.get("/api/state" + suffix, headers=recipient).json()
        assert data["monitoring_paused"] == "quota"
        data["graph"]["nodes"][0]["addresses"].pop()
        assert client.put("/api/map" + suffix, headers=recipient, json=data["graph"]).status_code == 200
        assert client.get("/api/state" + suffix, headers=recipient).json()["monitoring_paused"] is None
        assert client.post("/api/poll" + suffix, headers=recipient).status_code == 200


def test_archived_map_frees_slot_and_stays_private_and_editable(managed_db, monkeypatch):
    monkeypatch.setattr(accounts, "PERSONAL_MAPS", 1)
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        create_user(client, admin, "owner")
        owner = sign_in(client, "owner")
        personal = client.post("/api/maps", headers=owner, json={"name": "Private"}).json()["id"]
        path = f"/api/maps/{personal}/archive"
        suffix = f"?map_id={personal}"
        assert client.put(path, headers=admin, json={"archived": True}).status_code == 404
        assert client.put(path, headers=owner, json={"archived": True}).status_code == 200
        assert client.get("/api/maps", headers=owner).json()["maps"][0]["archived"]
        assert client.get("/api/state" + suffix, headers=owner).json()["monitoring_paused"] == "archived"
        assert client.get("/api/history" + suffix, headers=owner).status_code == 200
        assert client.post("/api/poll" + suffix, headers=owner).status_code == 409
        second = client.post("/api/maps", headers=owner, json={"name": "New"}).json()["id"]
        assert client.put(path, headers=owner, json={"archived": False}).status_code == 409
        assert client.put(f"/api/maps/{second}/archive", headers=owner, json={"archived": True}).status_code == 200
        assert client.put(path, headers=owner, json={"archived": False}).status_code == 200
        assert client.get("/api/state" + suffix, headers=owner).json()["monitoring_paused"] is None


def test_netwatch_readiness_does_not_disclose_recipient(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        graph = client.get("/api/state", headers=admin).json()["graph"]
        graph["settings"]["netwatch_recipient"] = "test@example.test"
        assert client.put("/api/map", headers=admin, json=graph).status_code == 200
        client.app.state.monitor.netwatch_mail = True
        assert client.get("/api/state", headers=admin).json()["netwatch_ready"]
        for role in ("view", "edit"):
            ident = create_user(client, admin, role)
            assert client.put("/api/admin/maps/1/access", headers=admin, json={
                "kind": "user", "principal_id": ident, "access": role
            }).status_code == 200
            state = client.get("/api/state", headers=sign_in(client, role)).json()
            assert state["netwatch_ready"] and state["graph"]["settings"]["netwatch_recipient"] == ""


def test_audit_omits_repeated_removal_of_access_and_membership(managed_db):
    with closing(Store(managed_db)) as store:
        directory = accounts.Accounts(store.conn)
        admin = directory.user("admin")
        user = directory.create_user("viewer", "fixture")
        group = directory.create_group("Viewers")
        directory.grant(1, "user", user, 1, actor=admin)
        directory.membership(group, user, True, actor=admin)
        for _ in range(2):
            directory.grant(1, "user", user, None, actor=admin)
            directory.membership(group, user, False, actor=admin)
        assert [row["action"] for row in directory.audit_entries()] == [
            "group_member_removed", "grant_user_revoke", "group_member_added", "grant_user_view"]


def test_policy_preview_and_conditional_state_keep_map_permissions(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        other_admin_tab = sign_in(client, "admin")
        viewer_id = create_user(client, admin, "viewer")
        viewer = sign_in(client, "viewer")
        grant_path = "/api/admin/maps/1/access"
        grant = {"kind": "user", "principal_id": viewer_id, "access": "view"}
        assert client.put(grant_path, headers=admin, json=grant).status_code == 200
        policy = "/api/admin/maps/1/probe-policy"
        old = client.get(policy, headers=other_admin_tab).json()
        proposed = old | {"networks": []}
        assert client.post(policy + "/preview", headers=admin, json=proposed).json() == {
            "enabled": 0, "disabled": 1, "allowed": 0, "denied": 1, "dns": 0, "revision": old["revision"]}
        assert client.put(policy, headers=admin, json=proposed).status_code == 200
        assert client.put(policy, headers=other_admin_tab, json=old).status_code == 409
        assert client.post(policy + "/preview", headers=viewer, json=proposed).status_code == 403
        snapshot = client.get("/api/state?map_id=1", headers=viewer).json()
        params = dict(map_id=1, revision=snapshot["revision"], generation=snapshot["generation"])
        assert "graph" not in client.get("/api/state", params=params, headers=viewer).json()
        graph = snapshot["graph"]
        graph["name"] = "Updated map"
        draft = admin | {"X-Netmap-Generation": "another-instance"}
        assert client.put("/api/map?map_id=1", headers=draft, json=graph).status_code == 409
        assert client.put("/api/map?map_id=1", headers=admin, json=graph).status_code == 200
        assert client.get("/api/state", params=params, headers=viewer).json()["graph"]["name"] == "Updated map"
        assert client.put(grant_path, headers=admin, json=grant | {"access": None}).status_code == 200
        assert client.get("/api/state", params=params, headers=viewer).status_code == 404


def test_shared_policy_preview_reads_topology_without_monitor(managed_db):
    app = create_app(managed_db, monitoring=False)
    with TestClient(app, base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        map_id = client.post("/api/maps", headers=admin, json={"name": "Shared", "personal": False}).json()["id"]
        graph = client.get("/api/export?map_id=1", headers=admin).json()
        graph["revision"] = 0
        assert client.put(f"/api/map?map_id={map_id}", headers=admin, json=graph).status_code == 200
        endpoint = f"/api/admin/maps/{map_id}/probe-policy"
        revision = client.get(endpoint, headers=admin).json()["revision"]
        app.state.monitors.pop(map_id)
        response = client.post(endpoint + "/preview", headers=admin, json={"networks": [], "revision": revision})
        assert response.status_code == 200
        assert response.json() == {"enabled": 0, "disabled": 1, "allowed": 0, "denied": 1, "dns": 0, "revision": revision}


def test_body_limit_responds_to_streamed_password_request(tmp_path, monkeypatch):
    monkeypatch.setenv("NETMAP_PASSWORD_FILE", str(tmp_path / "netmap.htpasswd"))
    app = create_app(tmp_path / "map.sqlite", monitoring=False, body_limit=1024)

    async def chunks():
        yield b" " * 700
        yield b" " * 700

    async def scenario():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://testserver") as client:
                response = await client.post("/api/password", content=chunks(),
                                             headers=REQUEST | {"Content-Type": "application/json"})
                assert response.status_code == 413
                assert response.json()["detail"] == "Размер запроса превышает допустимый объём"

    asyncio.run(scenario())


def test_previous_topology_is_retained_and_previewed_without_old_settings(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        initial = client.get("/api/export?map_id=1", headers=admin).json()
        initial["nodes"][0]["netwatch"] = False
        initial = client.put("/api/map?map_id=1", headers=admin, json=initial).json()
        replacement = initial | {"nodes": []}
        replacement["settings"] = initial["settings"] | {"interval": 7.5}
        response = client.put("/api/map", params={"map_id": 1, "import_revision": initial["revision"]},
                              headers=admin, json=replacement)
        assert response.status_code == 200
        for _ in range(6):
            repeated = client.put("/api/map", params={"map_id": 1, "import_revision": response.json()["revision"]},
                                  headers=admin, json=replacement)
            assert repeated.json() == response.json()
        version, = client.get("/api/map/versions?map_id=1", headers=admin).json()["versions"]
        endpoint = f"/api/map/versions/{version['id']}"
        previous = client.get(endpoint, params={"map_id": 1}, headers=admin).json()
        assert previous["nodes"] == initial["nodes"]
        assert previous["revision"] == response.json()["revision"] and previous["settings"]["interval"] == 7.5
        other = client.post("/api/maps", headers=admin, json={"name": "Other", "personal": False}).json()["id"]
        assert client.get(endpoint, params={"map_id": other}, headers=admin).status_code == 404
        assert client.post("/api/map/preview", params={"map_id": 1, "import_revision": previous["revision"]},
                           headers=admin, json=previous).json()["nodes"]["added"][0]["id"] == "same-id"
        for damaged in ("[]", "{"):
            with closing(sqlite3.connect(managed_db)) as conn, conn:
                conn.execute("UPDATE topology_backups SET body=? WHERE id=?", (damaged, version["id"]))
            assert client.get("/api/map/versions?map_id=1", headers=admin).status_code == 200
            assert client.get(endpoint, params={"map_id": 1}, headers=admin).status_code == 422


def test_archive_and_resume_preserve_planned_pause_in_history(managed_db):
    with TestClient(create_app(managed_db, monitoring=False), base_url="https://testserver") as client:
        admin = sign_in(client, "admin")
        create_user(client, admin, "owner")
        owner = sign_in(client, "owner")
        map_id = client.post("/api/maps", headers=owner, json={"name": "Private archive"}).json()["id"]
    with closing(Store(managed_db, clock=lambda: 100)) as db:
        store = db.for_map(map_id)
        node = Node(id="unit", name="Unit", x=0, y=0, addresses=[TARGET])
        graph = store.graph()
        graph.nodes = [node]
        store.save(graph)
        store.node_results([node], {node.id: "down"}, 100, 45)
        directory = accounts.Accounts(db.conn)
        actor = directory.user("owner")
        directory.set_archived(actor, map_id, True, observed_at=110)
        directory.set_archived(actor, map_id, False, observed_at=500)
        rows = store.history.query(since=100, until=510, now=510, stale_after=45, level="node")["items"]
        assert [(row["status"],row["started_at"],row["ended_at"]) for row in rows] == [
            ("unknown", 500, None), ("paused", 110, 500), ("down", 100, 110)]
        assert rows[1]["detail"] == "Карта в архиве"
