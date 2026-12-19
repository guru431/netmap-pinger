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
        assert result.json()["revision"] == 1
        graph["nodes"][0]["notes"] += "я" * 100
        assert client.put("/api/map?import_revision=1", json=graph, headers=REQUEST).status_code == 413


@pytest.mark.parametrize("excluded", ["127.0.0.1", "fe80::4"])
def test_excluded_dns_answer_prevents_partial_assignment(excluded):
    graph = Graph(nodes=[host(target="2001:db8::1")])
    enriched, report = inventory.enrich(graph, {}, {"mix.example": ["2001:db8::1", excluded]})
    assert enriched == graph
    assert report["ambiguous_dns"][0]["unconfirmed"] == [excluded]


def test_batch_validation_idna_search_and_export_identity(tmp_path):
    with TestClient(create_app(tmp_path / "map.db", monitoring=False)) as client:
        client.app.state.monitor.clock = lambda: 100
        values = ["пример.рф", "https://bad.example:1234", "xn--e1afmkfd.xn--p1ai"]
        rows = client.post("/api/map/addresses", headers=REQUEST, json=values).json()["rows"]
        assert rows[0] == rows[2] == {"target": values[2]}
        assert "URL" in rows[1]["error"]
        graph = Graph(nodes=[host()]).model_dump()
        graph["nodes"][0]["addresses"] = values
        invalid = client.put("/api/map", headers=REQUEST, json=graph)
        assert invalid.status_code == 422
        assert invalid.json()["detail"][0]["loc"] == ["body", "nodes", 0, "addresses", 1]
        graph["nodes"][0]["addresses"] = values[:1]
        assert client.put("/api/map", headers=REQUEST, json=graph).status_code == 200
        assert client.get("/api/state").json()["idna"] == {values[2]: values[0]}
        assert "netmap-1-r1-1970-01-01.json" in client.get("/api/export").headers["Content-Disposition"]


def test_manual_poll_completion_survives_later_automatic_rounds(tmp_path):
    with TestClient(create_app(tmp_path / "map.db", monitoring=False)) as client:
        monitor = client.app.state.monitor
        monitor.clock = lambda: 100
        number = client.post("/api/poll", headers=REQUEST).json()["round_number"]
        assert number == 1
        client.portal.call(monitor.round)
        monitor.clock = lambda: 120
        client.portal.call(monitor.round)
        info = client.get("/api/state").json()["monitor"]
        assert info["completed_round"] == 2 and info["manual_completions"] == {"1": 100}


def test_combined_enrichment_joins_sources_by_node_and_address():
    from netmap.enrich import prepare

    network = {"routers": {"edge": {"ip": "192.0.2.1", "interfaces": {
        "uplink": {"ip": "192.0.2.7", "role": "provider"}}}}}
    result, report = prepare(Graph(nodes=[host()]), network, ["inventory", "labels", "comments"],
                             {}, {"192.0.2.7": {"wan"}})
    row = report["addresses"][1]
    assert row["address"] == result.nodes[0].addresses[1] == "192.0.2.7"
    assert row["channel"] == "wan" and "uplink" in row["comment"]
    assert set(row["evidence"]) == {"inventory", "channel", "comments"}


def test_wan_evidence_and_private_provider_overlap():
    network = {"sites": {"North": {"wan_ip": "100.64.0.2/24", "subnets": ["100.64.0.0/24"]}},
               "vpn-servers": {"svc": {"site": "North", "ip": "8.8.8.8"}}}
    graph = Graph(nodes=[host(target="100.64.0.2"), host("svc", "8.8.8.8")])
    updated, report = labels.annotate(graph, network, {})
    assert not updated.nodes[0].address_channels and report["site_conflicts"][0]["review_required"]
    assert report["changes"][-1]["match"] == "vpn-servers/svc/ip"
    described, details = comments.annotate(updated, network)
    assert described.nodes[0].address_comments["100.64.0.2"].startswith("WAN")
    assert details["site_conflicts"][0]["review_required"]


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
        assert store.history.search("СТАРЫЙ")["items"][0]["node_id"] == node.id
        assert store.history.search("192.0.2")["items"][0]["target"] == "192.0.2.1"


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
    released, entered = threading.Event(), threading.Event()
    calls = []

    def getaddrinfo(target, *args, **kwargs):
        calls.append(target)
        entered.set()
        assert released.wait(5)
        return [(socket.AF_INET, None, None, None, ("192.0.2.4", 0))]

    async def scenario():
        resolver = WindowsDNS(1)
        try:
            assert await resolver("one.example", 0.01) is None
            assert await asyncio.to_thread(entered.wait, 3)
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


@pytest.mark.parametrize("reservation", [None, (1, True)])
def test_cancel_before_first_diagnostic_body_releases_slot(reservation):
    async def scenario():
        runner = Diagnostics()
        if reservation:
            assert runner.acquire(*reservation)
        response = runner.response("ping", "192.0.2.1", reservation)
        scope = {"type": "http", "asgi": {"spec_version": "2.4"}}
        async def send(event):
            assert event["type"] == "http.response.start" and runner.active == 1
            raise asyncio.CancelledError
        with pytest.raises(asyncio.CancelledError):
            await response(scope, None, send)
        assert runner.active == 0 and not runner.owners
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
                    if not exc[0] and not store.conn.execute("SELECT COUNT(*) FROM netwatch_outbox").fetchone()[0]:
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
        assert response.json()["detail"]["params"] == [f"{first}, {second}"]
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


def test_sample_times_follow_node_probe_and_repeated_wall_time_counts_once_per_probe():
    async def scenario():
        clock = [100.0]
        with closing(Store(":memory:", clock=lambda: clock[0])) as store:
            fast, slow = host(), host("slow", "192.0.2.2")
            store.save(Graph(nodes=[fast, slow], settings=Settings(concurrency=1, netwatch_minutes=1)))
            reached = False

            async def probe(target, timeout):
                if target == slow.addresses[0]:
                    clock[0] += 25
                return ("up", 5, "") if reached else ("down", None, "")

            monitor = Monitor(store, probe=probe, clock=lambda: clock[0], monotonic=lambda: clock[0])
            await monitor.round()
            first = store.conn.execute("SELECT started_at FROM history WHERE node_id='one' AND target=''").fetchone()[0]
            assert first == 100
            assert store.conn.execute("SELECT started_at FROM netwatch_outages WHERE node_id='one'").fetchone()[0] == 100
            clock[0] = 100
            reached = True
            await monitor.round()
            state = store.results()[fast.addresses[0]]
            assert state["status"] == "up"
            store.result(fast.addresses[0], "up", state["checked_at"], 5, nodes=[fast])
            summary = store.statistics.series(fast.addresses[0], 0, 130, 300)["summary"]
            assert (summary["sent"], summary["received"]) == (2, 1)
    asyncio.run(scenario())


def test_node_history_keeps_old_name_and_breaks_when_all_addresses_change():
    tick = [100]
    with closing(Store(":memory:", clock=lambda: tick[0])) as store:
        node = host()
        node.name = "Old name"
        graph = store.save(Graph(nodes=[node]))
        store.result(node.addresses[0], "down", 100, None, nodes=[node])
        store.node_results([node], {node.id: "down"}, 100, 45)
        tick[0] = 110
        graph.nodes[0].name = "New name"
        graph = store.save(graph)
        tick[0] = 115
        graph.nodes[0].addresses = ["192.0.2.2"]
        store.save(graph)
        assert store.history.search("old name")["items"][0]["node_name"] == "Old name"
        assert store.history.search("new name")["items"][0]["node_name"] == "New name"
        assert store.history.query(since=101, until=109, now=115, stale_after=45, level="node")["items"][0]["node_name"] == "Old name"
        store.node_results(graph.nodes, {node.id: "down"}, 119, 45)
        states = store.history.query(since=100, until=120, now=120, stale_after=45, level="node")["items"]
        assert [(row["status"], row["started_at"]) for row in states] == [
            ("down", 119), ("unknown", 115), ("down", 100)]


def test_reassigned_address_discards_mixed_bucket_without_deleting_address_measurements():
    tick = [100]
    with closing(Store(":memory:", clock=lambda: tick[0])) as store:
        old, new = host("old"), host("new")
        graph = store.save(Graph(nodes=[old]))
        store.result(old.addresses[0], "up", 100, 5, nodes=[old])
        tick[0] = 150
        graph.nodes = [new]
        saved = store.save(graph)
        store.result(new.addresses[0], "up", 200, 6, nodes=[new])
        store.result(new.addresses[0], "up", 320, 7, nodes=[new])
        item, = store.statistics.query(saved, period="3h", now=330)["items"]
        assert item["binding_since"] == 150
        assert item["summary"]["received"] == 1
        assert store.statistics.series(new.addresses[0], 0, 330, 300)["summary"]["received"] == 3


def test_restoring_shared_target_keeps_each_nodes_measurement_boundary():
    with closing(Store(":memory:", clock=lambda: 100)) as store:
        a, b, c = host("a"), host("b"), host("c")
        target = a.addresses[0]
        graph = store.save(Graph(nodes=[a]))
        store.result(target, "up", 100, 1)
        graph.nodes.append(b)
        graph = store.save(graph, observed_at=300)
        store.result(target, "up", 310, 2)
        empty = store.save(Graph(revision=graph.revision), observed_at=400)
        graph = store.save(Graph(revision=empty.revision, nodes=[a, b, c]), observed_at=500)
        items = store.statistics.query(graph, period="3h", now=510)["items"]
        assert [(i["node_id"], i["binding_since"], i["summary"]["received"]) for i in items] == [
            ("a", None, 2), ("b", 300, 1), ("c", 500, 0)]


def test_maintenance_holds_mail_and_backwards_wall_time_does_not_hold_threshold():
    async def scenario():
        tick = [1000, 0]
        with closing(Store(":memory:", clock=lambda: tick[0])) as store:
            store.save(Graph(nodes=[host()], settings=Settings(netwatch_minutes=1)))
            with store.conn:
                store.conn.execute("""INSERT INTO maintenance_windows
                    (id,map_id,node_id,site,since,until,reason,suppress_mail) VALUES (1,1,'one',NULL,1000,1005,'Scheduled',1)""")
            async def probe(target, timeout):
                return "down", None, ""

            monitor = Monitor(store, probe=probe, clock=lambda: tick[0], monotonic=lambda: tick[1],
                              netwatch_mail=True)
            await monitor.round()
            for elapsed in (15, 30, 45, 60, 75):
                tick[:] = [900 + elapsed, elapsed]
                await monitor.round()
            assert monitor.clock_error is True
            assert store.netwatch.health(1000)["queued"] == 0
            tick[:] = [1006, 90]
            await monitor.round()
            tick[:] = [1021, 105]
            await monitor.round()
            assert store.netwatch.health(1021)["queued"] == 1
    asyncio.run(scenario())


def test_netwatch_records_recovery_without_mail_and_finishes_inflight_send_on_stop(monkeypatch):
    async def scenario():
        with closing(Store(":memory:", clock=lambda: 175)) as store:
            node = host()
            for ts in (100, 115, 130, 145, 160):
                store.node_results([node], {node.id: "down"}, ts, 45, netwatch_minutes=1)
            store.node_results([node], {node.id: "up"}, 175, 45)
            store.node_results([node], {node.id: "down"}, 190, 45)
            assert store.conn.execute("SELECT started_at FROM netwatch_outages").fetchone()[0] == 190
            assert [event["event"] for event in store.netwatch.delivery_events(190)] == ["recovery", "outage"]
            started, release = asyncio.Event(), asyncio.Event()
            async def smtp(function, *args, **kwargs):
                started.set()
                await release.wait()
            monkeypatch.setattr("netmap.netwatch.asyncio.to_thread", smtp)
            delivery = asyncio.create_task(store.netwatch.deliver(None, lambda: "alerts@example.test"))
            await started.wait()
            store.netwatch.stop()
            release.set()
            await delivery
            assert store.netwatch.health(190)["queued"] == 1
            newest, oldest = store.netwatch.delivery_events(190)
            assert oldest["attempts"] == 1 and oldest["delivered_at"] == 175
            assert newest["attempts"] == 0 and newest["delivered_at"] is None
    asyncio.run(scenario())


def test_inventory_rejects_multiple_nodes_and_partial_dns_and_keeps_moved_interface():
    first = host("a", "192.0.2.1")
    second = host("b", "192.0.2.2")
    inventory_data = {"routers": {"unit": {"ip": "192.0.2.1",
        "interfaces": {"retired": {"ip": "192.0.2.1", "note": "removed"},
                       "current": {"ip": "192.0.2.1", "alt_ip": "192.0.2.2"}}},
        "a": {"ip": "192.0.2.111"}}}
    graph, report = inventory.enrich(Graph(nodes=[first, second]), inventory_data, {})
    assert [node.addresses for node in graph.nodes] == [first.addresses, second.addresses]
    assert report["conflicts"][0]["nodes"] == ["a", "b"]
    assert report["interface_conflicts"][0]["active"] == ["current"]
    graph, report = inventory.enrich(Graph(nodes=[first]), inventory_data,
                                     {"pool.example": ["192.0.2.1", "192.0.2.99"]})
    assert graph.nodes[0].addresses == ["192.0.2.1", "192.0.2.2"]
    assert report["ambiguous_dns"][0]["unconfirmed"] == ["192.0.2.99"]
    labeled, _ = labels.annotate(Graph(nodes=[host("wan", "router.example")]),
                                 {"sites": {"Северный офис": {"wan_domain": "router.example"}}}, {})
    assert labeled.nodes[0].site == "Северный офис" and labeled.nodes[0].address_channels == {"router.example": "wan"}
    assert "multicast" in comments.describe("224.0.0.1", {}, {})


def test_round_skips_removed_work_and_completes_after_timeout_edit():
    async def scenario():
        now = [100]
        with closing(Store(":memory:", clock=lambda: now[0])) as store:
            first, second = host("first", "192.0.2.1"), host("second", "192.0.2.2")
            settings = Settings(concurrency=1, timeout=3)
            store.save(Graph(nodes=[first, second], settings=settings))
            called = []

            async def probe(target, timeout):
                called.append((target, timeout))
                graph = store.graph()
                graph.settings.timeout = 4
                graph.nodes[1].enabled = False
                store.save(graph)
                return "up", 1, ""

            monitor = Monitor(store, probe=probe, clock=lambda: now[0], monotonic=lambda: now[0])
            await monitor.round()
            assert called == [("192.0.2.1", 3)]
            states = monitor.snapshot()["nodes"]
            assert states["first"]["status"] == "up"
            assert states["second"]["status"] == "paused"
            result = store.history.query(since=90, until=101, now=101, stale_after=45, level="node")
            assert any(row["node_id"] == "first" and row["status"] == "up" for row in result["items"])
    asyncio.run(scenario())


def test_netwatch_preserves_confirmation_across_short_restart_and_recovers_after_address_change():
    async def scenario():
        tick = [100]
        recovered = False
        with closing(Store(":memory:", clock=lambda: tick[0])) as store:
            store.save(Graph(nodes=[host()], settings=Settings(netwatch_minutes=1)))

            async def probe(target, timeout):
                return ("up", 1, "") if recovered else ("down", None, "")

            def monitor():
                return Monitor(store, probe=probe, clock=lambda: tick[0], monotonic=lambda: tick[0], netwatch_mail=True)

            first = monitor()
            for stamp in [100, 115, 130, 145]:
                tick[0] = stamp
                await first.round()
            store.netwatch.down_durations.clear()
            second = monitor()
            tick[0] = 160
            await second.round()
            tick[0] = 165
            graph = store.graph()
            graph.nodes[0].addresses.append("192.0.2.5")
            store.save(graph)
            recovered = True
            tick[0] = 175
            await second.round()
            assert [row["event"] for row in store.netwatch.delivery_events(175)] == ["recovery", "outage"]
            with store.conn:
                store.netwatch.prune_delivery_events(175 + 31 * 86400)
            assert len(store.netwatch.delivery_events(175 + 31 * 86400)) == 2
    asyncio.run(scenario())


def test_inventory_dns_reenrichment_and_shared_address_evidence():
    dns = {"svc.example": ["192.0.2.1"]}
    inventory_data = {"routers": {
        "gw": {"ip": "192.0.2.1", "alt_ip": "198.51.100.40"},
        "other": {"ip": "192.0.2.2", "alt_ip": "192.0.2.1"},
    }}
    graph = Graph(nodes=[host("endpoint", "svc.example"), host("incomplete", "192.0.2.1")])
    result, report = inventory.enrich(graph, inventory_data, dns)
    repeated, again = inventory.enrich(result, inventory_data, dns)
    assert repeated == result and not again["changed_nodes"]
    assert result.nodes[0].addresses == ["svc.example", "192.0.2.1"]
    assert result.nodes[1].addresses == ["192.0.2.1"]
    assert report["conflicts"][0]["review_required"]
    assert report["changed_nodes"][0]["evidence"]["192.0.2.1"]["records"] == ["svc.example"]
