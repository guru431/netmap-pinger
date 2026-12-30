"""Run against the compiled Rust binary, never the configured service or database."""
import base64
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
from threading import Thread
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

import pytest

from netmap.accounts import Accounts
from netmap.export_friendly import DiagramLayout, export_friendly
from netmap.import_friendly import convert
from netmap.model import Graph, replacement_preview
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


def test_restricted_monitor_and_account_refusal(binary, tmp_path):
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
    result = subprocess.run([binary, "--db", db, "--port", "0"], env=ENV, capture_output=True, timeout=5)
    assert result.returncode != 0 and not result.stdout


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


def test_netwatch_local_smtp_fixture(binary, tmp_path):
    # This fixture implements only an in-memory sink. It cannot deliver or forward mail.
    received = []

    def smtp(server):
        client, _ = server.accept()
        client.settimeout(5)
        with client, client.makefile("rb") as stream:
            client.sendall(b"220 fixture.invalid ESMTP\r\n")
            while line := stream.readline():
                command = line.split()[0].upper()
                if command == b"QUIT":
                    client.sendall(b"221 Bye\r\n")
                    return
                if command == b"DATA":
                    client.sendall(b"354 Ready\r\n")
                    while (chunk := stream.readline()) not in (b".\r\n", b""):
                        received.append(chunk)
                client.sendall(b"250 OK\r\n")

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
        with serve(binary, db, monitor=True, env=env) as request:
            request("api/netwatch/test?revision=0", {}, status=409)
            assert request("api/netwatch/test?revision=1", {}) == {"sent": True, "recipient": "recipient@example.invalid"}
        worker.join(timeout=5)
    assert b"recipient@example.invalid" in b"".join(received)
    assert b"@netmap.invalid>" in b"".join(received)
