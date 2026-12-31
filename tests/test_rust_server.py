"""Run against the compiled Rust binary, never the configured service or database."""
import base64
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
from threading import Thread
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

import pytest
from fastapi.testclient import TestClient

from netmap.accounts import Accounts, hash_password
from netmap.app import create_app
from netmap.export_friendly import DiagramLayout, export_friendly
from netmap.import_friendly import convert
from netmap.model import Graph, address, replacement_preview
from netmap.store import Store, writer_lock

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[1]
SUFFIX = ".exe" if os.name == "nt" else ""
BINARY = Path(os.environ.get("NETMAP_RUST_BIN", ROOT / "target" / "debug" / ("netmap-pinger" + SUFFIX)))
ENV = {key: value for key, value in os.environ.items() if not key.startswith("NETMAP_")}
SAMPLE = {
    "nodes": [
        {"id": "test", "name": "Узел", "x": -2, "y": 2, "kind": "Router", "site": "Lab",
         "addresses": ["192.0.2.1", "2001:0db8::1", "пример.рф"], "tcp_ports": [443, 443, 80]},
        {"id": "other", "name": "Printer", "x": 99, "y": 25, "kind": "printer", "site": "Lab"},
    ],
    "edges": [{"id": "e", "from_id": "test", "to_id": "other", "label": "Канал"}],
}


@pytest.fixture
def binary():
    if not BINARY.is_file() and "NETMAP_RUST_BIN" not in os.environ:
        pytest.skip("Build Rust first or set NETMAP_RUST_BIN")
    assert BINARY.is_file()
    return str(BINARY.resolve())


@contextmanager
def serve(binary, database, *, monitor=False, env=ENV):
    args = [binary, "--db", str(database), "--port", "0"]
    if not monitor:
        args.append("--no-monitor")
    with subprocess.Popen(args, cwd=database.parent, env=env, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8", errors="replace") as process:
        try:
            url = process.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:")
            client = build_opener(ProxyHandler({}))

            def call(path, body=None, method=None, status=200, **headers):
                data = None if body is None else json.dumps(body).encode()
                req = Request(url + path, data=data, method=method,
                              headers={"Content-Type": "application/json", "X-Netmap-Request": "1", **headers})
                try:
                    response = client.open(req, timeout=5)
                except HTTPError as exc:
                    response = exc
                with response:
                    raw = response.read()
                    call.headers = response.headers
                    assert response.status == status, (path, response.status, raw[:200])
                    return json.loads(raw) if response.headers.get_content_type() == "application/json" else raw

            yield call
        finally:
            process.terminate()
            process.wait(timeout=5)


def test_native_database_round_trip_and_guards(binary, tmp_path):
    db = tmp_path / "synthetic.sqlite"
    graph = Graph.model_validate(SAMPLE)
    with serve(binary, db) as request:
        assert b"app.js" in request("")
        assert request("static/pwa/icon-192.png").startswith(b"\x89PNG")
        state = request("api/state")
        assert Graph.model_validate(state["graph"]) == Graph()
        with pytest.raises(RuntimeError, match="занята"):
            with writer_lock(db):
                pytest.fail("The native server must hold the same OS lock as Python")
        request("api/map", SAMPLE, "PUT", 403, Origin="http://example.invalid")
        request("api/map", SAMPLE, "PUT", 409, **{"X-Netmap-Generation": "stale"})
        request("api/map?map_id=2", SAMPLE, "PUT", 404)
        request("api/map", dict(SAMPLE, invalid="x"), "PUT", 422)
        preview = request("api/map/preview", SAMPLE)
        # Python coordinates are tuples. Both HTTP implementations serialize them as arrays.
        expected_preview = json.loads(json.dumps(replacement_preview(Graph(), graph)))
        for key, value in expected_preview.items():
            assert preview[key] == value, key
        saved = request("api/map", SAMPLE, "PUT", **{"X-Netmap-Generation": state["generation"]})
        graph.revision = 1
        assert saved == graph.model_dump()
        assert request("api/export") == graph.model_dump()
        assert request("api/export?format=friendly") == export_friendly(graph)
        layout = DiagramLayout(revision=1, positions={"test": [25, 30], "other": [70, 30]},
                               bends={"e": [[40, 35]]}, captions={"Lab": [5, 6]})
        assert request("api/export/diagram", layout.model_dump()) == export_friendly(graph, layout)
        snapshot = tmp_path / "live.sqlite"
        subprocess.run([binary, "--db", db, "--backup", snapshot], check=True, env=ENV, timeout=5)
        with closing(Store(snapshot, clock=lambda: 1200)) as copy:
            assert copy.graph() == graph
        request("api/diagnostics", {"node_id": "test", "target": "192.0.2.55", "command": "ping"}, status=404)
        window = request("api/maintenance", {"site": "Lab", "reason": "Тест", "since": 1000, "until": 1200}, status=201)
        path = f"api/maintenance/{window['id']}"
        request(path + "/mail", {"version": 0, "suppress_mail": True}, "PUT")
        request(path + "?version=0", method="DELETE", status=409)
        assert request("api/maintenance?since=800&until=1300")["items"][0]["version"] == 1
    with closing(Store(db, clock=lambda: 1200)) as store:
        assert store.graph() == graph
        Accounts(store.conn)
        store.result("192.0.2.1", "up", 1200, 3.5)
        store.result("192.0.2.1", "down", 1210, None)
        expected = store.history.query(now=1300, stale_after=45, since=1100, until=1300,
                                       node_id="test", target="192.0.2.1")
    with serve(binary, db) as request:
        result = request("api/history?since=1100&until=1300&node_id=test&target=192.0.2.1")
        for key in ["summary", "work_spans", "timeline"]:
            assert result[key] == expected[key]
        assert request("api/history/objects?q=192.0")["items"][0]["node_name"] == "Узел"
        assert request("api/map", {"revision": 1, "name": "Second"}, "PUT")["revision"] == 2
    dest = tmp_path / "backup.sqlite"
    subprocess.run([binary, "--db", db, "--backup", dest], env=ENV, check=True, timeout=10)
    with closing(Store(dest, clock=lambda: 1300)) as copy:
        assert copy.graph().name == "Second"
        assert copy.conn.execute("SELECT COUNT(*) FROM probe_statistics").fetchone()[0] == 3


def test_native_editor_follows_python_json_and_idna_forms(binary, tmp_path):
    names = ["ſite.example", "ͅ.test", "пример。рф", "✈️.test", "STRAẞE.example", "xn--a.example",
             "xn--strae-301b.example", "xn--58d.test", "xn--7md.test",
             "Μάϊος.test", "Ꭰ.test", "Ⴀ.test", "גיל.example", "Сеть_1.test", "💻.test"]
    rejected = ["foo。", "name..test", "xn--я.test", "אabc.test", "bad\ue000.example"]
    # Rust pins the Unicode mapping independently of the Python interpreter.
    # Older Python IDNA produced different keys for these Unicode spellings.
    rust_addresses = {
        "STRAẞE.example": "strasse.example",
        "Ꭰ.test": "xn--kz9a.test",
        "Ⴀ.test": "xn--rkj.test",
    }
    legacy_keys = {"xn--strae-301b.example", "xn--58d.test", "xn--7md.test"}

    def row(value):
        try:
            return {"target": address(rust_addresses.get(value, value))}
        except ValueError as exc:
            return {"error": str(exc)}
    data = {"revision": "0.0", "settings": {"timeout": ".4", "concurrency": 3.0},
            "nodes": [{"id": "test", "x": "1_000", "y": "-3e1", "name": "Office", "addresses": names,
                       "enabled": "YES", "netwatch": 0, "allow_offline": "on"}],
            "edges": [{"id": "line", "points": [["-5", 2], [1, "7.0"]]}]}
    normalized_node = {**data["nodes"][0], "addresses": [rust_addresses.get(name, name) for name in names]}
    graph = Graph.model_validate({**data, "nodes": [normalized_node]})
    graph.revision = 1
    with serve(binary, tmp_path / "forms.sqlite") as call:
        assert call("api/map/addresses", names + rejected)["rows"] == [row(n) for n in names + rejected]
        call("api/map", data, "PUT", 422, **{"Content-Type": "text/plain"})
        call("api/map?map_id=1.0", data, "PUT", 422)
        assert call("api/map?import_revision=0.0", data, "PUT",
                    **{"Content-Type": "application/vnd.netmap+json"}) == graph.model_dump(mode="json")
        state = call("api/state?map_id=1.0")
        assert legacy_keys.isdisjoint(state["idna"])
        for key in graph.nodes[0].addresses:
            if not key.startswith("xn--") or key in legacy_keys:
                continue
            if key in rust_addresses.values():
                label, _, domain = key.partition(".")
                displayed = label[4:].encode("ascii").decode("punycode") + "." + domain
            else:
                try:
                    displayed = key.encode("ascii").decode("idna")
                except UnicodeError:
                    assert key not in state["idna"]
                    continue
            assert state["idna"][key] == displayed
        assert "graph" not in call("api/state?revision=1.0&generation=" + state["generation"])


def test_restricted_monitor_and_automatic_account_mode(binary, tmp_path):
    db = tmp_path / "policy.sqlite"
    with closing(Store(db, clock=lambda: 1200)) as store:
        store.save(Graph.model_validate(SAMPLE))
        Accounts(store.conn)
        with store.conn:
            store.conn.execute("INSERT INTO map_probe_policy VALUES(1,'[]')")
    with serve(binary, db, monitor=True) as request:
        assert request("api/map/target-check", {"target": "fixture.invalid"}) == {"status": "denied"}
        request("api/diagnostics", {"command": "ping", "node_id": "test", "target": "192.0.2.1"}, status=403)
        for _ in range(50):
            state = request("api/state")
            if state["monitor"]["completed_round"]:
                break
        assert state["monitor"]["completed_round"]
        assert state["nodes"]["test"]["status"] == "error"
        stats = request("api/statistics?node_id=test&target=192.0.2.1")["items"][0]["summary"]
        assert stats["errors"] >= 1 and stats["sent"] == 0
    with closing(Store(db, clock=lambda: 1300)) as store:
        assert store.results()["192.0.2.1"]["status"] == "error"
        Accounts(store.conn).create_initial_admin("fixture", "disabled-fixture")
    with serve(binary, db) as request:
        request("api/state", status=401)
        request("api/export", status=401)
        request("api/map", {}, "PUT", status=401)
        assert "targets" not in request("api/health", status=503)


def managed_database(db):
    with closing(Store(db, clock=lambda: 1200)) as store:
        accounts = Accounts(store.conn)
        digest = hash_password(b"fixture-only-secret", salt=bytes(16), rounds=1000)
        accounts.create_initial_admin("admin", digest)
        member_id = accounts.create_user("member", digest)
        # Python sessions must remain valid in Rust, without relying on the machine clock.
        admin, member = [
            {"Cookie": "netmap_session=" + accounts.start_session(accounts.user(name), 4102444800)}
            for name in ("admin", "member")
        ]
    return admin, member, member_id


def test_native_http_surface_against_fastapi(binary, tmp_path, monkeypatch):
    """Compare every declared method/path, including rejected writes to existing resources."""
    watch = tmp_path / "watch.json"
    watch.write_text("[]", encoding="utf-8")
    config = {"NETMAP_METRICS": "1", "NETMAP_WATCH_INDEX": str(watch)}
    for key in list(os.environ):
        if key.startswith("NETMAP_"):
            monkeypatch.delenv(key)
    for key, value in config.items():
        monkeypatch.setenv(key, value)

    def prepare(db):
        headers, _, _ = managed_database(db)
        with closing(Store(db, clock=lambda: 1200)) as store:
            accounts = Accounts(store.conn)
            actor = accounts.user("admin")
            private = accounts.create_map("Archived", actor["id"])
            accounts.set_archived(actor, private, True, observed_at=1200)
            store.save(Graph.model_validate(SAMPLE), snapshot=True)
            with store.conn:
                store.conn.execute("""INSERT INTO maintenance_windows
                    (map_id,site,since,until,reason,suppress_mail) VALUES (1,'Lab',100,110,'Test',0)""")
        return headers

    py, native = tmp_path / "python.sqlite", tmp_path / "rust.sqlite"
    reference, rust = prepare(py), prepare(native)
    app = create_app(py, monitoring=False)
    query = {"/api/history/sites": "?since=90&until=150", "/api/maintenance": "?since=90&until=150",
             "/api/history/objects": "?q=lab", "/api/poll": "?map_id=2",
             "/api/statistics/compare": "?series=test:192.0.2.1&series=test:2001:db8::1"}
    bodies = {"/api/map/addresses": ["192.0.2.1"], "/api/map/target-check": {"target": "host.invalid"},
              "/api/netwatch/skip": {"message_id": "missing"}}
    ids = dict(map_id=1, group_id=1, user_id=2, window_id=1, version_id=1)
    with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1)) as client, \
            serve(binary, native, env=ENV | config) as call:
        for template, methods in app.openapi()["paths"].items():
            path = template.format(**ids) + query.get(template, "")
            signed_in = template not in ("/", "/api/logout", "/api/login")
            for method in methods:
                data = bodies.get(template, {}) if method in ("post", "put") else None
                headers = {"X-Netmap-Request": "1", **(reference if signed_in else {})}
                response = client.request(method, path, headers=headers, json=data)
                if template == "/api/health":
                    assert response.status_code == 503  # No collector in either fixture.
                else:
                    assert response.status_code < 500, (method, path)
                assert response.status_code != 404 or template == "/api/password", (method, path)
                call(path.lstrip("/"), data, method.upper(), response.status_code, **(rust if signed_in else {}))


@pytest.mark.skipif(sys.platform != "linux", reason="systemd Unix listener")
def test_systemd_socket_https_origin_cookie_and_shutdown(binary, tmp_path):
    database = tmp_path / "synthetic.sqlite"
    managed_database(database)
    guard = database.with_name(database.name + ".deploying")
    guard.touch()
    endpoint = str(tmp_path / "site.sock")
    host = "netmap.example.invalid"
    env = dict(ENV, NETMAP_HOSTS=host, NETMAP_ACCOUNTS="1", NETMAP_METRICS="1")
    # Pass a Unix listener in exactly the slot that systemd hands to the service.
    bootstrap = """
import os, sys
os.dup2(int(sys.argv[1]), 3)
os.set_inheritable(3, True)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
os.execv(sys.argv[2], sys.argv[2:])
"""
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(endpoint)
        listener.listen()
        fd = listener.fileno()
        args = [sys.executable, "-c", bootstrap, str(fd), binary, "--db", database, "--fd", "3",
                "--root-path", "/netmap", "--no-monitor"]
        with subprocess.Popen(args, pass_fds=(fd,), env=env, cwd=tmp_path) as service:
            def request(path, status, headers, body=None):
                with closing(HTTPConnection(host)) as client:
                    client.sock = socket.socket(socket.AF_UNIX)
                    client.sock.settimeout(10)
                    client.sock.connect(endpoint)
                    client.request("POST" if body else "GET", path, body=body, headers=headers)
                    with client.getresponse() as result:
                        data = result.read()
                        assert result.status == status, (path, result.status, data[:200])
                        return result.headers, data
            try:
                request("/api/health", 503, {})
                request("/api/state", 403, {})
                proxy = {"X-Forwarded-Proto": "https", "X-Forwarded-For": "192.0.2.2",
                         "X-Forwarded-Prefix": "/forged", "X-Netmap-Request": "1", "Origin": "https://" + host,
                         "Content-Type": "application/json"}
                request("/api/metrics", 403, proxy)
                login = json.dumps({"username": "admin", "password": "fixture-only-secret"})
                request("/api/login", 503, proxy, login)
                guard.unlink()
                request("/api/login", 403, {**proxy, "Origin": "http://" + host}, login)
                headers, _ = request("/api/login", 200, proxy, login)
                cookie = SimpleCookie(headers["Set-Cookie"])["__Secure-netmap_session"]
                assert cookie["secure"] and cookie["httponly"] and cookie["path"] == "/netmap/"
                _, data = request("/api/state", 200, {**proxy, "Cookie": cookie.key + "=" + cookie.value})
                assert json.loads(data)["account"]["admin"]
            finally:
                service.terminate()
                service.wait(timeout=10)
            assert service.returncode == 0


def test_shared_and_personal_map_access_isolation(binary, tmp_path):
    db = tmp_path / "managed.sqlite"
    admin, member, uid = managed_database(db)
    index = tmp_path / "watch.json"
    index.write_text('{"reports": []}', encoding="utf-8")
    with serve(binary, db, env=dict(ENV, NETMAP_WATCH_INDEX=str(index))) as call:
        assert call("api/state", **member)["graph"] is None
        assert call("api/state", **admin)["watch_navigation"]
        call("api/watch", status=401)
        call("api/admin/directory", status=403, **member)
        call("api/map", dict(SAMPLE, settings={"netwatch_recipient": "fixture@example.invalid"}), "PUT", **admin)
        group = call("api/admin/groups", {"name": "Viewers"}, status=201, **admin)["id"]
        call(f"api/admin/groups/{group}/members/{uid}", {"member": True}, "PUT", **admin)
        grant = "api/admin/maps/1/access"
        call(grant, {"kind": "group", "principal_id": group, "access": "view"}, "PUT", **admin)
        state = call("api/state", **member)
        assert state["map_id"] == 1 and state["access"] == "view"
        assert call("api/watch", **member) == {"reports": []}
        assert call("api/export", **member)["settings"]["netwatch_recipient"] == ""
        assert call("api/operations", **member)["storage"] is None
        call("api/map", {}, "PUT", 403, **member)
        call("api/map/versions", status=403, **member)
        call("api/diagnostics", {}, status=403, **member)
        call("api/netwatch/test", {}, status=403, **member)
        call(grant, {"kind": "user", "principal_id": uid, "access": "edit"}, "PUT", **admin)
        graph = state["graph"]
        graph["settings"]["netwatch_recipient"] = "ignored@example.invalid"
        graph["nodes"][0]["netwatch"] = False
        saved = call("api/map", graph, "PUT", **member)
        assert saved["settings"]["netwatch_recipient"] == "" and saved["nodes"][0]["netwatch"]
        assert call("api/export", **admin)["settings"]["netwatch_recipient"] == "fixture@example.invalid"
        window = {"site": "Lab", "reason": "Synthetic", "since": 1000, "until": 1200, "suppress_mail": True}
        call("api/maintenance", window, status=403, **member)
        wid = call("api/maintenance", window, status=201, **admin)["id"]
        call(f"api/maintenance/{wid}", method="DELETE", status=403, **member)
        result = call(grant, {"kind": "user", "principal_id": uid, "access": None}, "PUT", **admin)
        assert result["effective_access"] == "view"

        mid = call("api/maps", {"name": "Private"}, status=201, **member)["id"]
        for path in ("state", "export", "statistics", "history", "map/versions", "watch", "maintenance"):
            call(f"api/{path}?map_id={mid}", status=404, **admin)
        call(f"api/watch?map_id={mid}", status=404, **member)
        assert call(f"api/state?map_id={mid}", **member)["probe_blocked"]
        preview = call(f"api/map/preview?map_id={mid}", SAMPLE, **member)
        assert preview["quota"]["map_targets"] == 3
        saved = call(f"api/map?map_id={mid}&import_revision=0", SAMPLE, "PUT", **member)
        assert not any(n["netwatch"] for n in saved["nodes"])
        assert call(f"api/map/versions?map_id={mid}", **member)["versions"][0]["name"] == "Private"
        assert call("api/maps", **member)["quota"]["targets"] == 3
        policy = f"api/admin/maps/{mid}/probe-policy"
        call(policy, {"revision": 0, "networks": None}, "PUT", 409, **admin, **{"X-Netmap-Generation": "old"})
        applied = call(policy, {"revision": 0, "networks": None}, "PUT", **admin)
        call(policy, {"revision": 0, "networks": []}, "PUT", 409, **admin)
        check = f"api/map/target-check?map_id={mid}"
        for target in ("::1", "::ffff:127.0.0.1", "169.254.1.1", "ff02::1", "0.0.0.0"):
            assert call(check, {"target": target}, **member)["status"] == "denied"
        assert call(check, {"target": "192.0.2.1"}, **member)["status"] == "allowed"
        call(policy, {"revision": applied["revision"], "networks": ["127.0.0.0/8"]}, "PUT", **admin)
        assert call(check, {"target": "::ffff:127.0.0.1"}, **member)["status"] == "allowed"
        assert call(check, {"target": "192.0.2.1"}, **member)["status"] == "denied"
        call(f"api/maps/{mid}/archive", {"archived": True}, "PUT", **member)
        assert call(f"api/state?map_id={mid}", **member)["monitoring_paused"] == "archived"
        assert call("api/maps", **member)["quota"]["targets"] == 0
        call(check, {"target": "127.0.0.1"}, status=409, **member)
        call(f"api/maps/{mid}/archive", {"archived": False}, "PUT", **member)
        audit = call(f"api/admin/audit?map_id={mid}&action=import", **admin)["entries"]
        assert len(audit) == 1 and audit[0]["actor"] == "member" and audit[0]["to_revision"] == 1
        call(f"api/admin/users/{uid}/state", {"disabled": True, "transfer_to": 1}, "PUT", **admin)
        call("api/state", status=401, **member)
        assert call(f"api/state?map_id={mid}", **admin)["personal"]
    with closing(Store(db, clock=lambda: 1500)) as store:
        accounts = Accounts(store.conn)
        assert store.for_map(mid).graph().revision == 1
        assert accounts.quota(1)["targets"] == 3
        assert accounts.user("member")["disabled"]


def test_independent_collectors_and_archiving(binary, tmp_path):
    db = tmp_path / "collectors.sqlite"
    admin, member, _ = managed_database(db)
    with serve(binary, db, monitor=True) as call:
        personal = call("api/maps", {"name": "Personal"}, status=201, **member)["id"]
        shared = call("api/maps", {"name": "Shared", "personal": False}, status=201, **admin)["id"]
        call(f"api/admin/maps/{shared}/probe-policy", {"revision": 0, "networks": []}, "PUT", **admin)
        for mid, headers in ((personal, member), (shared, admin)):
            # Both maps use the same node ID and DNS name. An empty policy blocks DNS and ICMP.
            host = {"id": "test", "name": f"Node {mid}", "addresses": ["host.invalid"], "x": 0, "y": 0}
            call(f"api/map?map_id={mid}", {"nodes": [host]}, "PUT", **headers)
            for _ in range(60):
                state = call(f"api/state?map_id={mid}", **headers)
                if state["nodes"]["test"]["status"] == "error":
                    break
            assert state["nodes"]["test"]["status"] == "error"
            assert call(f"api/statistics?map_id={mid}", **headers)["items"][0]["summary"]["errors"] > 0
            names = call(f"api/history/objects?map_id={mid}&q=host", **headers)["items"]
            assert {item["node_name"] for item in names} == {host["name"]}
            download = f"api/history?map_id={mid}&download=True"
            call(download, status=403, **headers, **{"Sec-Fetch-Site": "cross-site"})
            history = call(download, **headers)
            assert {item["node_name"] for item in history["items"]} == {host["name"]}
            assert "netmap-history.json" in call.headers["Content-Disposition"]
            call(download + "&since=5&until=4", status=400, **headers)
        assert call("api/statistics?map_id=1", **admin)["items"] == []
        call(f"api/maps/{personal}/archive", {"archived": True}, "PUT", **member)
        assert call(f"api/state?map_id={personal}", **member)["counts"]["paused"] == 1
        call(f"api/poll?map_id={personal}", {}, status=409, **member)
        assert call(f"api/poll?map_id={shared}", {}, **admin)["scheduled"]
        assert call("api/operations", **member)["maps"][0]["collector"]["paused_reason"] == "archived"


def test_native_policy_defaults_quota_and_rollback(binary, tmp_path):
    db = tmp_path / "policy-defaults.sqlite"
    admin, member, _ = managed_database(db)
    with serve(binary, db, env=dict(ENV, NETMAP_METRICS="1")) as call:
        assert b"# TYPE netmap_nodes gauge" in call("api/metrics")
        initial = call("api/admin/personal-probe-policy", **admin)
        assert initial["networks"] == []
        defaults = {"revision": initial["revision"], "networks": ["192.0.2.0/24", "192.0.2.0/24"]}
        policy = call("api/admin/personal-probe-policy", defaults, "PUT", **admin)
        assert policy["networks"] == ["192.0.2.0/24"]
        private = call("api/maps", {"name": "Hidden"}, status=201, **member)["id"]
        implicit = call("api/state", **member)
        assert implicit["map_id"] == private and implicit["probe_restricted"] and not implicit["probe_blocked"]
        listing = call("api/admin/probe-maps?after=1", **admin)["maps"]
        assert listing == [{"id": private, "owner": "member", "name": None}]
        call(f"api/admin/maps/{private}/probe-policy/preview", defaults, status=404, **admin)
        quota = call("api/maps", **member)["quota"]
        host = {"id": "test", "name": "Device", "x": 1, "y": 2, "addresses": ["198.51.100.1"]}
        refused = call("api/map", {"nodes": [host]}, "PUT", 422, **member)
        assert refused["detail"] == {"message": "Адрес {0} запрещён политикой опроса", "params": ["198.51.100.1"]}
        host["addresses"] = [f"test{i}.invalid" for i in range(quota["target_limit"] + 1)]
        preview = call("api/map/preview", {"nodes": [host]}, **member)
        assert preview["quota"]["blocked"]
        err = call("api/map?import_revision=0", {"nodes": [host]}, "PUT", 409, **member)
        assert err["detail"]["params"] == [quota["target_limit"]]
        assert call("api/map/versions", **member) == {"versions": []}
        assert call("api/export", **member)["revision"] == 0
        assert call("api/maps", **member)["quota"]["targets"] == 0
        assert not call(f"api/admin/audit?map_id={private}&action=import", **admin)["entries"]
        # A permitted numeric target and an unresolved name produce separate preview totals.
        host["addresses"] = ["192.0.2.1", "test.invalid"]
        call("api/map", {"nodes": [host]}, "PUT", **admin)
        result = call("api/admin/maps/1/probe-policy/preview", {"revision": 0, "networks": []}, **admin)
        assert result["dns"] == 1 and result["disabled"] == result["denied"] == 1
        assert call("api/admin/maps/1/probe-policy", **admin)["networks"] is None


def test_friendly_bundle_is_interoperable_and_never_overwrites(binary, tmp_path):
    source = export_friendly(Graph.model_validate(SAMPLE))
    bundle = {"map": base64.b64encode(source).decode(),
              "config": "[Device0]\n ID=8\n Name=Router\n MainImage=R\n[Config]\n PingPeriod=12",
              "image_sizes": {"R": [48, 21]}}
    expected = convert(bundle)
    path = tmp_path / "input.json"
    path.write_text(json.dumps(bundle), encoding="utf-8-sig")
    for flag, extension in [("--db", "sqlite"), ("--output-json", "json")]:
        dest = tmp_path / f"result.{extension}"
        cmd = [binary, "--import-friendly", path, flag, dest]
        subprocess.run(cmd, check=True, env=ENV, timeout=5)
        before = dest.read_bytes()
        assert subprocess.run(cmd, env=ENV, timeout=5).returncode != 0
        assert dest.read_bytes() == before
        if extension == "json":
            assert Graph.model_validate_json(before) == expected
        else:
            with closing(Store(dest, clock=lambda: 1200)) as store:
                assert store.graph() == expected.model_copy(update={"revision": 1})
    path.write_text("{}", encoding="utf-8")
    missing = tmp_path / "invalid.sqlite"
    assert subprocess.run([binary, "--import-friendly", path, "--db", missing], env=ENV, timeout=5).returncode != 0
    assert not missing.exists()


def test_loopback_tcp_diagnostics_and_external_writer(binary, tmp_path):
    db = tmp_path / "loopback.sqlite"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        with serve(binary, db) as request:
            request("api/map", {"nodes": [{"id": "test", "name": "Local", "addresses": ["127.0.0.1"],
                                           "x": 0, "y": 0, "tcp_ports": [port]}]}, "PUT")
            output = request("api/diagnostics", {"node_id": "test", "target": "127.0.0.1", "command": "tcp"})
            events = [json.loads(line) for line in output.splitlines()]
            assert [v["type"] for v in events] == ["start", "port", "done"]
            assert events[1] == {"type": "port", "port": port, "status": "open"}
            assert request("api/statistics")["items"][0]["summary"]["sent"] == 0
            with closing(sqlite3.connect(db)) as other, other:
                other.execute("UPDATE topology SET revision=revision+1")
            request("api/state", status=503)
            request("api/map", {"revision": 1}, "PUT", 503)


@pytest.mark.parametrize("standalone", [False, True])
def test_netwatch_local_smtp_fixture(binary, tmp_path, standalone):
    # This fixture implements only an in-memory sink. It cannot deliver or forward mail.
    from email import message_from_bytes, policy

    received = []

    def smtp(server):
        client, _ = server.accept()
        client.settimeout(10)
        accepted = 0
        with client, client.makefile("rb") as stream:
            client.sendall(b"220 fixture.invalid ESMTP\r\n")
            while line := stream.readline():
                command = line.split()[0].upper()
                if command == b"QUIT":
                    client.sendall(b"221 Bye\r\n")
                    return
                if command == b"DATA":
                    client.sendall(b"354 Ready\r\n")
                    message = bytearray()
                    while (chunk := stream.readline()) not in (b".\r\n", b""):
                        message.extend(chunk)
                    received.append(bytes(message))
                    accepted += 1
                    if standalone and accepted == 2:
                        client.sendall(b"554 private server response\r\n")
                        return
                client.sendall(b"250 OK\r\n")
                if accepted == 2:
                    return

    db = tmp_path / "mail.sqlite"
    with closing(Store(db, clock=lambda: 1200)) as store:
        store.save(Graph.model_validate({"settings": {"netwatch_recipient": "recipient@example.invalid"}}))
    with socket.socket() as server:
        server.settimeout(10)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        worker = Thread(target=smtp, args=(server,), daemon=True)
        worker.start()
        env = dict(ENV, NETMAP_SMTP_HOST="127.0.0.1", NETMAP_SMTP_PORT=str(server.getsockname()[1]),
                   NETMAP_SMTP_LOCAL="1", NETMAP_SMTP_SENDER="sender@example.invalid")
        if standalone:
            batch = {"local": True, "port": server.getsockname()[1], "host": "localhost",
                     "recipient": "recipient@example.invalid", "sender": "sender@example.invalid",
                     "password": "private", "messages": [[f"<{n}@netmap.invalid>", "test", "sample"] for n in range(3)]}
            result = subprocess.run([binary, "smtp-send"], input=json.dumps(batch).encode(), cwd=tmp_path,
                                    env=ENV, capture_output=True, timeout=10)
            assert result.returncode == 1
            assert result.stdout.splitlines() == [b'{"sent":true}']
            assert json.loads(result.stderr) == {"code": 554, "error": "SMTPError"}
        else:
            with serve(binary, db, monitor=True, env=env) as request:
                request("api/netwatch/test?revision=0", {}, status=409)
                assert request("api/netwatch/test?revision=1", {}) == {"sent": True, "recipient": "recipient@example.invalid"}
                # The second delivery reuses the same connection. No second accept() is available.
                assert request("api/netwatch/test", {}) == {"sent": True}
        worker.join(timeout=5)
        assert not worker.is_alive()
    assert b"recipient@example.invalid" in b"".join(received)
    assert b"".join(received).count(b"@netmap.invalid>") == 2
    for raw in received:
        message = message_from_bytes(raw, policy=policy.default)
        assert message["Date"] and message["MIME-Version"] == "1.0"
        assert message.get_content_charset() == "utf-8"
        assert message.get_content().strip() == ("sample" if standalone else "Проверка настроек Netwatch.")


def test_native_smtp_worker_rejects_bad_batches_without_disclosing_fields(binary, tmp_path):
    base = {"local": True, "port": 25, "sender": "private@example.invalid",
            "recipient": "recipient@example.invalid", "password": "fixture-only-secret"}
    for host, count in [("localhost", 0), ("localhost", 11), ("example.invalid", 1)]:
        batch = dict(base, host=host, messages=[["<id@netmap.invalid>", "test", "sensitive"]] * count)
        result = subprocess.run([binary, "smtp-send"], input=json.dumps(batch).encode(), cwd=tmp_path,
                                env=ENV, capture_output=True, timeout=10)
        assert result.returncode == 1 and not result.stdout
        assert json.loads(result.stderr) == {"error": "ValueError", "code": None}
