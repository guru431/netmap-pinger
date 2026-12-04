import asyncio
from contextlib import closing
import os
from pathlib import Path
import socket
import sqlite3
import threading

from fastapi.testclient import TestClient
import pytest

from netmap import comments, inventory, labels
from netmap.app import create_app
from netmap.enrichment_files import publish_pair
from netmap.diagnostics import Diagnostics
from netmap.model import Graph, Node, Settings
from netmap.monitor import Monitor, WindowsDNS
from netmap.store import Store


REQUEST = {"X-Netmap-Request": "1"}


def host(ident="one", target="192.0.2.1", **kwargs):
    return Node(id=ident, name=ident, addresses=[target], x=0, y=0, **kwargs)


@pytest.mark.parametrize("module,extra_flag", [(comments, None), (inventory, "--dns"), (labels, "--smokeping-targets")])
def test_enrichment_rejects_output_aliases(module, extra_flag, tmp_path, monkeypatch):
    original, map_file, extra, alias, report = (
        tmp_path / name for name in ("network.yaml", "map.json", "extra", "alias.yaml", "report.json"))
    original.write_text("sites: {}")
    map_file.write_text(Graph().model_dump_json())
    extra.write_text("{}")
    os.link(original, alias)
    argv = [module.__name__, "--network", str(original), "--map", str(map_file),
            "--output", str(alias), "--report", str(report)]
    if extra_flag:
        argv.extend([extra_flag, str(extra)])
    monkeypatch.setattr("sys.argv", argv)
    with pytest.raises(SystemExit) as exc:
        module.main()
    assert exc.value.code == 2
    assert original.read_text() == alias.read_text() == "sites: {}"
    assert not report.exists()
    argv[argv.index("--output") + 1] = str(report)
    with pytest.raises(SystemExit):
        module.main()
    assert not report.exists()


def test_inventory_distinguishes_sections_and_rejects_mismatched_hosting():
    graph = Graph(nodes=[host(), host("unmatched", "192.0.2.55")])
    network = {"routers": {"edge": {"ip": "192.0.2.1", "alt_ip": "192.0.2.80"}},
               "servers-linux": {"edge": {"ip": "192.0.2.2", "alt_ip": "192.0.2.80"}},
               "web-domains": {"managed.example": {"hosted_on": "routers/edge"}}}
    updated, report = inventory.enrich(graph, network, {"managed.example": ["192.0.2.55"]})
    assert updated.nodes[0].addresses == ["192.0.2.1"]
    assert updated.nodes[1].addresses == ["192.0.2.55"]
    assert report["skipped_shared"][0]["owners"] == ["routers/edge", "servers-linux/edge"]
    assert report["ambiguous_dns"][0]["inventory_owners"] == ["routers/edge"]


def test_enrichment_uses_explicit_site_and_labels_validate_the_output():
    graph = Graph(nodes=[host("r", "10.0.0.1", site="B"), host("x", "10.0.0.2")])
    network = {"sites": {"a": {"name": "First", "subnets": ["10.0.0.0/24"]},
                         "b": {"name": "Second", "subnets": ["10.0.0.0/24"]}}}
    commented, report = comments.annotate(graph, network)
    assert "Second" in commented.nodes[0].address_comments["10.0.0.1"]
    assert "First" not in commented.nodes[1].address_comments["10.0.0.2"]
    assert len(report["site_conflicts"]) == 2
    network["sites"]["b"] = {"name": "Second", "subnets": ["10.0.1.0/24"]}
    labeled, report = labels.annotate(graph, network, {})
    assert labeled.nodes[0].address_channels == {}
    assert report["site_conflicts"][0]["declared"] == "B"
    network["routers"] = {"r": {"ip": "10.0.0.1", "site": "A" * 101}}
    with pytest.raises(ValueError, match=r"nodes\.0\.site"):
        labels.annotate(Graph(nodes=[host("r", "10.0.0.1")]), network, {})


def test_normalized_export_round_trips_and_preview_shows_metadata_and_geometry(tmp_path):
    with TestClient(create_app(tmp_path / "map.db", monitoring=False, body_limit=1500)) as client:
        graph = {"nodes": [{"id": "p", "name": "Peer", "x": 0, "y": 0, "notes": "я" * 490}],
                 "edges": [{"id": "test", "from_id": "p", "points": [[0, 0], [1, 1]]}]}
        assert client.put("/api/map", json=graph, headers=REQUEST).status_code == 200
        export = client.get("/api/export")
        assert 1300 < len(export.content) <= 1500
        assert client.post("/api/map/preview?import_revision=1", content=export.content,
                           headers=REQUEST | {"Content-Type": "application/json"}).status_code == 200
        data = export.json()
        data["source"] = "Source"
        data["nodes"][0]["x"] = 4
        data["nodes"][0]["address_comments"] = {}
        preview = client.post("/api/map/preview", json=data, headers=REQUEST).json()
        assert preview["metadata"]["source"] == {"before": "", "after": "Source"}
        assert preview["nodes"]["changed"][0]["after"]["x"] == 4
        assert preview["edges"]["changed"][0]["after"]["geometry"] == [[4.0, 0.0], [1.0, 1.0]]
        result = client.put("/api/map?import_revision=1", content=export.content,
                            headers=REQUEST | {"Content-Type": "application/json"})
        assert result.json()["revision"] == 2
        graph["nodes"][0]["notes"] += "я" * 100
        assert client.put("/api/map?import_revision=2", json=graph, headers=REQUEST).status_code == 413


def test_history_search_returns_removed_objects_and_last_target_closes_immediately(tmp_path):
    with closing(Store(tmp_path / "map.db", clock=lambda: 160)) as store:
        node = host()
        node.name = "Старый узел"
        graph = store.save(Graph(nodes=[node]))
        store.result(node.addresses[0], "down", 100, None, nodes=[node])
        store.node_results([node], {node.id: "down"}, 100, 120)
        graph.nodes[0].addresses = []
        graph.settings.interval = 5
        store.save(graph, gap_after=120)
        rows = store.conn.execute("SELECT target,status,ended_at FROM history ORDER BY id").fetchall()
        assert sorted(tuple(row) for row in rows if row["status"] == "down") == [
            ("", "down", 160), ("192.0.2.1", "down", 160),
        ]
        assert not any(row["status"] == "gap" for row in rows)
        assert store.history.search("СТАРЫЙ")[0]["node_id"] == node.id
        assert store.history.search("192.0.2")[0]["target"] == "192.0.2.1"


def test_long_round_with_an_edit_keeps_fresh_results_and_netwatch_recovery():
    async def scenario():
        tick = [100]
        with closing(Store(":memory:", clock=lambda: tick[0])) as store:
            nodes = [host(str(i), f"192.0.2.{i}") for i in range(1, 4)]
            store.save(Graph(nodes=nodes, settings=Settings(concurrency=1, netwatch_minutes=1)))
            async def probe(target, timeout):
                if target == "192.0.2.2":
                    edit = store.graph()
                    edit.nodes[0].x += 10
                    store.save(edit)
                tick[0] += 25
                return ("down" if tick[0] <= 250 else "up"), None, ""
            monitor = Monitor(store, probe=probe, clock=lambda: tick[0], monotonic=lambda: tick[0],
                              netwatch_mail=True)
            await monitor.round()
            assert {x["status"] for x in monitor.snapshot()["nodes"].values()} == {"down"}
            assert store.conn.execute("SELECT COUNT(*) FROM history WHERE status='stale'").fetchone()[0] == 0
            await monitor.round()
            assert store.conn.execute("SELECT COUNT(*) FROM netwatch_outbox").fetchone()[0] == 3
            await monitor.round()
            assert store.conn.execute("SELECT COUNT(*) FROM netwatch_outbox").fetchone()[0] == 6
            assert store.conn.execute("SELECT COUNT(*) FROM netwatch_outages").fetchone()[0] == 0

    asyncio.run(scenario())


def test_backward_clock_keeps_recording_and_surfaces_health_without_parsing_graph(monkeypatch):
    async def scenario():
        tick = [1000, 1]
        with closing(Store(":memory:", clock=lambda: tick[0])) as store:
            store.save(Graph(nodes=[host()]))
            async def probe(target, timeout):
                return ("up" if tick[1] == 1 else "down"), None, ""
            monitor = Monitor(store, probe=probe, clock=lambda: tick[0], monotonic=lambda: tick[1])
            monitor.info["running"] = True
            await monitor.round()
            tick[:] = [900, 2]
            await monitor.round()
            assert monitor.snapshot()["nodes"]["one"]["status"] == "down"
            assert monitor.health()["status"] == "clock_error"
            assert store.conn.execute("SELECT COUNT(*) FROM history WHERE status='down'").fetchone()[0] == 2
            tick[:] = [1001, 103]
            await monitor.round()
            monkeypatch.setattr(store, "graph", lambda: pytest.fail("health parsed topology"))
            assert monitor.health()["ready"]
    asyncio.run(scenario())


def test_ping_preflight_uses_local_loopback_and_rejects_broken_binary():
    async def scenario():
        with closing(Store(":memory:")) as store:
            async def failed(target, timeout):
                assert target == "127.0.0.1"
                return "local_error", None, ""
            monitor = Monitor(store, probe=failed, check_ping=True)
            monitor.info["running"] = True
            await monitor.round()
            assert monitor.health()["status"] == "ping_error"
            assert monitor.info["last_completed"] is None
    asyncio.run(scenario())


def test_windows_resolver_holds_slot_until_system_call_finishes(monkeypatch):
    released = threading.Event()
    calls = []

    def getaddrinfo(target, *args, **kwargs):
        calls.append(target)
        assert released.wait(1)
        return [(socket.AF_INET, None, None, None, ("192.0.2.4", 0))]

    async def scenario():
        resolver = WindowsDNS(1)
        try:
            assert await resolver("one.example", 0.01) is None
            assert await resolver("timed-out.example", 0.01) is None
            second = asyncio.create_task(resolver("two.example", 0.5))
            await asyncio.sleep(0)
            assert calls == ["one.example"]
            released.set()
            assert await second == "192.0.2.4"
        finally:
            released.set()
            resolver.close()

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    asyncio.run(scenario())


def test_cancel_before_first_diagnostic_body_releases_slot():
    async def scenario():
        runner = Diagnostics()
        response = runner.response("ping", "192.0.2.1")
        scope = {"type": "http", "asgi": {"spec_version": "2.4"}}
        async def send(event):
            assert event["type"] == "http.response.start" and runner.active == 1
            raise asyncio.CancelledError
        with pytest.raises(asyncio.CancelledError):
            await response(scope, None, send)
        assert runner.active == 0
    asyncio.run(scenario())


def test_netwatch_retries_database_read_and_ack_without_retransmitting(monkeypatch):
    async def scenario():
        with closing(Store(":memory:", clock=lambda: 130)) as store:
            worker = store.netwatch
            with store.conn:
                worker.enqueue(host(), 100, 110)
            faults, sends, committed = {"SELECT", "DELETE"}, [], asyncio.Event()
            class FaultyConnection:
                def execute(self, sql, args=()):
                    verb = sql.split()[0]
                    if verb in faults:
                        faults.remove(verb)
                        raise sqlite3.OperationalError("locked")
                    return store.conn.execute(sql, args)
                def __enter__(self):
                    return store.conn.__enter__()
                def __exit__(self, *exc):
                    result = store.conn.__exit__(*exc)
                    if not exc[0]:
                        committed.set()
                    return result
            monkeypatch.setattr(worker, "conn", FaultyConnection())
            monkeypatch.setattr("netmap.netwatch.RETRY_SECONDS", 0)
            task = asyncio.create_task(worker.deliver(lambda message_id, *_args, **_kw: sends.append(message_id),
                                                     lambda: "alerts@example.test"))
            try:
                await asyncio.wait_for(committed.wait(), 0.5)
                assert len(sends) == 1
                assert worker.health(130) == {"status": "idle", "queued": 0, "oldest_age": None, "last_delivered": 130}
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
    asyncio.run(scenario())


@pytest.mark.parametrize(("first", "second"), [
    ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
    ("пример.example", "xn--e1afmkfd.example"),
])
def test_conflicting_address_rows_cannot_replace_metadata(tmp_path, first, second):
    with TestClient(create_app(tmp_path / "map.db", monitoring=False)) as client:
        graph = client.get("/api/state").json()["graph"]
        graph["nodes"] = [host().model_dump()]
        graph["nodes"][0].update(addresses=[first, second], address_comments={first: "first", second: "second"},
                                 address_channels={first: "wan", second: "lan"})
        response = client.put("/api/map", json=graph, headers=REQUEST)
        assert response.status_code == 422
        assert first in response.json()["detail"] and second in response.json()["detail"]
        assert client.get("/api/state").json()["graph"]["revision"] == graph["revision"]


def test_enrichment_restores_old_pair_when_second_replace_fails(tmp_path, monkeypatch):
    output, report = tmp_path / "map.json", tmp_path / "report.json"
    output.write_text("old map")
    report.write_text("old report")
    replace = Path.replace

    def fail_report(path, destination):
        if destination == report:
            raise OSError("report could not be replaced")
        return replace(path, destination)

    monkeypatch.setattr(Path, "replace", fail_report)
    with pytest.raises(OSError, match="report"):
        publish_pair((output, "new map"), (report, "new report"))
    assert output.read_text() == "old map" and report.read_text() == "old report"
    with pytest.raises(FileNotFoundError):
        publish_pair((output, "new map"), (tmp_path / "missing" / "report.json", "new report"))
    assert output.read_text() == "old map"


def test_inventory_normalizes_and_merges_equivalent_dns_keys():
    graph = Graph(nodes=[host(), host("other", "192.0.2.2")])
    network = {"routers": {"edge": {"ip": "192.0.2.1"}},
               "web-domains": {"managed.example": {"hosted_on": "routers/edge"}}}
    canonical = inventory.enrich(graph, network, {"managed.example": ["192.0.2.1", "192.0.2.2"]})
    variants = inventory.enrich(graph, network, {
        "managed.example": ["192.0.2.1"], "MANAGED.EXAMPLE.": ["192.0.2.2"]})
    assert variants == canonical
    assert variants[1]["ambiguous_dns"][0]["alias"] == "managed.example"
