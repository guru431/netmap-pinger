from contextlib import closing
"""History survives restarts/edits, separates missing observations, and enriches only known devices."""
import asyncio
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from netmap.app import create_app
from netmap.history import History
from netmap.inventory import enrich
from netmap.model import Graph, Node
from netmap.monitor import Monitor
from netmap.store import Store


def node():
    return Node(id="host", name="Server", x=0, y=0, addresses=["192.0.2.1"])


def sample(store, status, ts, target="192.0.2.1"):
    store.result(target, status, ts, 1 if status == "up" else None, nodes=[node()], gap_after=45)


def query(store, **over):
    return store.history.query(**({"since": 90, "until": 400, "now": 170, "stale_after": 45} | over))


def test_only_measurements_can_be_point_events_inside_a_window():
    with closing(Store(":memory:")) as store:
        for status in ("down", "paused", "unknown", "gap", "stale", "up"):
            store.history.record("host", "Server", "192.0.2.1", status, 100, 45)
        for since in (90, 100):
            items = query(store, since=since, now=170)["items"]
            assert [(r["status"], r["duration"]) for r in items] == [("up", 0), ("down", 0), ("gap", 70)]


def test_resume_requires_existing_topology():
    with closing(Store(":memory:")) as store:
        with pytest.raises(ValueError, match="Map does not exist"):
            History(store.conn, 42).archive_changed(False, 100, 45)


def test_transitions_record_outage_boundaries_and_compress_unchanged_samples():
    store = Store(":memory:")
    try:
        for status, ts in [("up", 100), ("up", 115), ("down", 130), ("down", 145), ("up", 160)]:
            sample(store, status, ts)
        rows = query(store)["items"]
        assert len(rows) == 3
        down = next(r for r in rows if r["status"] == "down")
        assert (down["started_at"], down["ended_at"], down["duration"]) == (130, 160, 30)
        assert not down["initial"]
        assert rows[-1]["initial"] and rows[-1]["started_at"] == 100
        assert store.history.since() == 100
    finally:
        store.close()


def test_closed_interval_keeps_actual_end_and_separately_clips_to_filter():
    store = Store(":memory:")
    try:
        sample(store, "down", 100)
        sample(store, "up", 145)
        row, = query(store, since=112, until=120)["items"]
        assert (row["ended_at"], row["duration"]) == (145, 45)
        assert (row["display_start"], row["display_end"], row["display_duration"]) == (112, 120, 8)
    finally:
        store.close()


def test_dns_and_probe_reason_changes_preserve_detail_at_the_time_of_query():
    async def scenario():
        now = 100
        resolved = "192.0.2.1"
        reason = "Нет ответа ICMP"
        store = Store(":memory:", clock=lambda: now)
        host = node()
        host.addresses = ["host.example"]
        store.save(Graph(nodes=[host]))

        async def resolver(target, timeout):
            return resolved

        async def probe(target, timeout):
            return "down", None, reason

        try:
            monitor = Monitor(store, probe=probe, resolver=resolver, clock=lambda: now)
            await monitor.round()
            monitor.cache.cache.clear()  # a fresh lookup observes the next DNS answer
            now, resolved = 115, "192.0.2.2"
            await monitor.round()
            now, reason = 130, "Сеть недоступна"
            await monitor.round()
            older, = query(store, since=102, until=109, now=135)["items"]
            assert older["detail"] == "DNS → 192.0.2.1; Нет ответа ICMP"
            assert older["detail_changes"] == []
            middle, = query(store, since=116, until=132, now=135)["items"]
            assert middle["detail"] == "DNS → 192.0.2.2; Нет ответа ICMP"
            assert middle["detail_changes"] == [{"observed_at": 130, "detail": "DNS → 192.0.2.2; Сеть недоступна"}]
            assert middle["started_at"] == 100 and middle["ongoing"]
        finally:
            store.close()

    asyncio.run(scenario())


def test_restart_marks_gap_instead_of_extending_outage(tmp_path):
    path = tmp_path / "map.sqlite"
    first = Store(path)
    sample(first, "down", 100)
    sample(first, "down", 115)
    first.close()
    restarted = Store(path)
    try:
        sample(restarted, "up", 300)
        rows = query(restarted, now=310)["items"]
        down = next(r for r in rows if r["status"] == "down")
        gap = next(r for r in rows if r["status"] == "gap")
        assert down["ended_at"] == 115 and down["duration"] == 15
        assert down["next_status"] == "gap"
        assert (gap["started_at"], gap["ended_at"]) == (115, 300)
        assert rows[0]["initial"]  # The actual change during the gap is unknown.
    finally:
        restarted.close()


def test_stale_open_interval_does_not_claim_outage_is_still_observed():
    store = Store(":memory:")
    try:
        sample(store, "down", 100)
        sample(store, "down", 115)
        rows = query(store, now=400)["items"]
        row = next(r for r in rows if r["status"] == "down")
        assert row["stale"] and not row["ongoing"]
        assert row["display_end"] == 115 and row["duration"] == 15
        assert row["next_status"] == "gap"
        gap = next(r for r in rows if r["status"] == "gap")
        assert gap["started_at"] == 115 and gap["display_end"] == 400
        assert [r["status"] for r in query(store, since=200, now=400)["items"]] == ["gap"]
    finally:
        store.close()


def test_pause_remove_and_rename_preserve_address_history():
    clock = [100]
    store = Store(":memory:", clock=lambda: clock[0])
    graph = store.save(Graph(nodes=[node()]))
    try:
        sample(store, "up", 100)
        clock[0] = 115
        graph.nodes[0].enabled = False
        graph = store.save(graph)
        rows = query(store)["items"]
        assert rows[0]["status"] == "paused" and not rows[0]["stale"]
        assert rows[1]["ended_at"] == 115
        clock[0] = 130
        graph.nodes[0].enabled = True
        graph.nodes[0].name = "Renamed"
        graph = store.save(graph)
        store.result("192.0.2.1", "down", 130, None, nodes=graph.nodes)
        assert query(store, now=140)["items"][0]["node_name"] == "Renamed"
        assert query(store, now=140)["items"][0]["initial"]
        clock[0] = 145
        graph.nodes[0].addresses = []
        store.save(graph)
        assert not store.results()
        rows = query(store)["items"]
        assert rows[0]["status"] == "unmonitored"
        assert any(r["status"] == "down" and r["ended_at"] == 145 for r in rows)
    finally:
        store.close()


def test_history_write_is_atomic_with_probe_and_rejects_backwards_clock():
    store = Store(":memory:")
    try:
        sample(store, "up", 100)
        sample(store, "down", 99)
        assert store.results()["192.0.2.1"]["status"] == "up"
        assert len(query(store, now=110)["items"]) == 1
        with pytest.raises(ValueError):
            sample(store, "invalid-state", 115)
        assert store.results()["192.0.2.1"]["status"] == "up"
    finally:
        store.close()


def test_old_database_migrates_without_changing_topology_or_fabricating_history(tmp_path):
    path = tmp_path / "legacy.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE topology(id INTEGER PRIMARY KEY,revision INTEGER,body TEXT);"
                       "CREATE TABLE probes(target TEXT PRIMARY KEY,status TEXT,checked_at REAL,rtt_ms REAL,detail TEXT);")
    graph = Graph(nodes=[node()], revision=8)
    conn.execute("INSERT INTO topology VALUES(1,8,?)", (graph.model_dump_json(),))
    conn.execute("INSERT INTO probes VALUES('192.0.2.1','down',100,NULL,'')")
    conn.commit(); conn.close()
    store = Store(path)
    try:
        assert store.graph().model_dump() == graph.model_dump()
        assert store.results()["192.0.2.1"]["checked_at"] == 100
        assert store.history.since() is None
        sample(store, "up", 300)
        assert store.history.since() == 300
    finally:
        store.close()


def test_history_rejects_invalid_periods_before_querying(tmp_path, monkeypatch):
    def unexpected_query(*args, **kwargs):
        raise AssertionError("Invalid period reached the history reader")

    monkeypatch.setattr(History, "read_database", unexpected_query)
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False)) as client:
        for path, options in (("/api/history", {}), ("/api/history", {"download": "true"}),
                              ("/api/history/sites", {}), ("/api/maintenance", {})):
            for since, until in (("NaN", "100"), ("0", "NaN"), ("-Infinity", "100"),
                                 ("0", "Infinity"), ("101", "100"), ("100", "100")):
                response = client.get(path, params=options | {"since": since, "until": until})
                assert response.status_code == (422 if path == "/api/maintenance" else 400)
                assert response.json()["detail"] == "Начало периода должно быть раньше конца"


def test_history_api_filters_time_node_target_and_pages_without_duplicates(tmp_path):
    path = tmp_path / "map.sqlite"
    store = Store(path)
    try:
        for i in range(5):
            sample(store, "down", 100, f"192.0.2.{i+1}")
        store.node_results([node()], {"host": "down"}, 100, 45)
    finally:
        store.close()
    with TestClient(create_app(path, monitoring=False)) as client:
        client.app.state.monitor.clock = lambda: 120
        base = "/api/history?since=90&until=200&node_id=host&limit=2"
        first = client.get(base).json()
        second = client.get(base + "&cursor=" + first["next_cursor"]).json()
        assert len(first["items"]) == len(second["items"]) == 2
        assert not ({r["id"] for r in first["items"]} & {r["id"] for r in second["items"]})
        assert len(client.get(base + "&target=192.0.2.1").json()["items"]) == 1
        assert client.get(base + "&node_id=other").json()["items"] == []
        assert client.get(base + "&level=node").json()["items"][0]["target"] == ""
        assert client.get(base + "&cursor=invalid").status_code == 400
        assert client.get("/api/history?since=200&until=100").status_code == 400
        assert client.get("/api/history?since=nan").status_code == 400
        client.app.state.monitor.clock = lambda: 400
        identifiers, cursor = [], None
        while True:
            page = client.get(base + ("&cursor=" + cursor if cursor else "")).json()
            identifiers.extend(r["id"] for r in page["items"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        assert len(identifiers) == len(set(identifiers)) == 10
        assert sum(i < 0 for i in identifiers) == 5  # Virtual open gaps have stable cursors too.


def test_dns_failures_are_errors_and_do_not_call_icmp():
    async def scenario():
        store = Store(":memory:", clock=lambda: 100)
        n = node(); n.addresses = ["broken.example"]
        store.save(Graph(nodes=[n]))
        called = []

        async def resolver(target, timeout):
            return None

        async def probe(target, timeout):
            called.append(target)
            return "up", 1, ""

        try:
            monitor = Monitor(store, probe=probe, resolver=resolver, clock=lambda: 100, monotonic=lambda: 10)
            await monitor.round()
            assert not called
            assert monitor.snapshot()["nodes"]["host"]["status"] == "error"
            assert query(store, problems=True, now=110)["items"][0]["status"] == "error"
        finally:
            store.close()
    asyncio.run(scenario())


def test_dns_limit_does_not_serialize_icmp_and_owners_get_their_own_history():
    async def scenario():
        store = Store(":memory:", clock=lambda: 100)
        n = node(); n.addresses = [f"host{i}.example" for i in range(12)]
        store.save(Graph(nodes=[n]))
        active = peak = 0
        release = asyncio.Event()

        async def resolver(target, timeout):
            await asyncio.sleep(0)
            return "192.0.2.1"

        async def probe(target, timeout):
            nonlocal active, peak
            active += 1; peak = max(peak, active)
            if peak >= 8:
                release.set()
            await release.wait()
            active -= 1
            return "up", 1, ""

        try:
            await Monitor(store, probe=probe, resolver=resolver, clock=lambda: 100, monotonic=lambda: 10).round()
            assert peak >= 8
            assert len(query(store, now=110)["items"]) == 12
            assert query(store, level="node", now=110)["items"][0]["status"] == "up"
        finally:
            store.close()
    asyncio.run(scenario())


def test_inventory_adds_interfaces_and_confirmed_names_without_dns_servers_or_peers():
    network = {"servers-linux": {"server": {"ip": "192.0.2.1", "hostname": "server.example",
                "interfaces": {"vpn": {"ip": "10.0.0.1/24", "peer": "10.0.0.2/24"}},
                "dns": {"servers": "192.0.2.53"}}}}
    graph = Graph(nodes=[node()])
    updated, report = enrich(graph, network, {"server.example": ["192.0.2.1"], "unrelated.example": ["192.0.2.9"]})
    assert updated.nodes[0].addresses == ["192.0.2.1", "10.0.0.1", "server.example"]
    assert graph.nodes[0].addresses == ["192.0.2.1"]
    assert report["after"] == 3


def test_shared_nat_names_and_isolated_bridge_addresses_are_not_misattributed():
    network = {"routers": {"router": {"ip": "192.0.2.1", "alt_ip": "198.51.100.1"}},
               "servers-linux": {"backend": {"ip": "192.0.2.2", "alt_ip": "172.17.0.1"},
                                 "other": {"ip": "192.0.2.3", "alt_ip": "172.17.0.1"}},
               "web-domains": {"site.example": {"hosted_on": "backend"}}}
    graph = Graph(nodes=[node(), Node(id="backend", name="Backend", x=0, y=0, addresses=["192.0.2.2"])])
    updated, report = enrich(graph, network, {"site.example": ["198.51.100.1"]})
    assert "site.example" not in updated.nodes[0].addresses
    assert "site.example" not in updated.nodes[1].addresses
    assert "172.17.0.1" not in updated.nodes[1].addresses
    assert report["skipped_shared"]


def test_primary_identity_beats_stale_foreign_address_and_reports_conflict():
    network = {"servers-windows": {"first": {"ip": "192.0.2.1", "vpn_ip": "10.0.0.1"},
                                   "second": {"ip": "192.0.2.2", "vpn_ip": "10.0.0.2"}}}
    n = node(); n.addresses += ["10.0.0.2"]
    updated, report = enrich(Graph(nodes=[n]), network, {"second": ["10.0.0.2"]})
    assert "10.0.0.1" in updated.nodes[0].addresses
    assert "second" not in updated.nodes[0].addresses
    assert report["conflicts"][0]["inventory_owners"] == ["servers-windows/second"]


def test_dns_aliases_need_unique_owner_even_if_shared_ip_is_already_on_map():
    network = {"servers-linux": {"first": {"ip": "192.0.2.1", "alt_ip": "172.17.0.1"},
                                 "second": {"ip": "192.0.2.2", "alt_ip": "172.17.0.1"}}}
    graph = Graph(nodes=[Node(id="first", name="First", x=0, y=0, addresses=["192.0.2.1", "172.17.0.1"]),
                         Node(id="second", name="Second", x=0, y=0, addresses=["192.0.2.2", "172.17.0.1"])])
    updated, report = enrich(graph, network, {"bridge.test": ["172.17.0.1"],
                                              "pool.test": ["192.0.2.1", "192.0.2.2"],
                                              "one.test": ["192.0.2.1"]})
    assert [n.addresses for n in updated.nodes] == [["192.0.2.1", "172.17.0.1", "one.test"],
                                                   ["192.0.2.2", "172.17.0.1"]]
    assert [entry["alias"] for entry in report["ambiguous_dns"]] == ["bridge.test", "pool.test"]


def test_narrow_recent_window_skips_old_closed_intervals():
    with closing(Store(":memory:")) as store:
        with store.conn:
            store.conn.executemany("""INSERT INTO history
                (node_id,node_name,target,status,started_at,last_at,ended_at)
                VALUES ('node','Node','192.0.2.1','down',?,?,?)""",
                ((i, i, i+1) for i in range(50_000)))
            store.history.record("node", "Node", "192.0.2.1", "down", 50_000, 10)
        steps = []

        def count_progress():
            steps.append(None)
            return 0

        store.conn.set_progress_handler(count_progress, 100)
        result = store.history.query(since=50_001, until=50_004, now=50_050, stale_after=10, limit=1)
        assert [row["status"] for row in result["items"]] == ["gap"]
        assert len(steps) < 20


def test_search_cursor_and_full_download_include_deleted_objects(tmp_path):
    path = tmp_path / "export.db"
    with closing(Store(path, clock=lambda: 100)) as store, store.conn:
        store.conn.executemany("""INSERT INTO history
            (node_id,node_name,target,status,started_at,last_at,ended_at)
            VALUES (?,?,'','down',100,102,105)""",
                               ((f"node-{index}", f"Removed server {index}",) for index in range(510)))
    with TestClient(create_app(path, monitoring=False)) as client:
        first = client.get("/api/history/objects", params={"q": "removed"}).json()
        more = client.get("/api/history/objects", params={"q": "removed", "cursor": first["next_cursor"]}).json()
        assert len(first["items"]) == len(more["items"]) == 50
        assert not {item["id"] for item in first["items"]}.intersection(item["id"] for item in more["items"])
        response = client.get("/api/history", params={"level": "node", "since": 101, "until": 104, "download": True})
        assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
        data = response.json()
        assert len(data["items"]) == 510 and data["timezone"] == "Europe/Moscow"
        assert data["items"][0]["started_at"] == 100 and data["items"][0]["display_start"] == 101
        assert data["items"][0]["ended_at"] == 105 and data["items"][0]["display_end"] == 104


def test_site_overlap_and_maintenance_filters(tmp_path):
    path = tmp_path / "site.db"
    with closing(Store(path, clock=lambda: 100)) as store:
        nodes = [node().model_copy(update={"id": f"unit-{index}", "site": "Branch"}) for index in range(3)]
        store.save(Graph(nodes=nodes))
        for index, status in enumerate(("down", "down", "error")):
            item = nodes[index]
            store.node_results([item], {item.id: status}, 100 + index, 45)
            store.node_results([item], {item.id: "up"}, 115 + index, 45)
    with TestClient(create_app(path, monitoring=False)) as client:
        client.app.state.monitor.clock = lambda: 200
        dates = {"since": 99, "until": 120}
        response = client.get("/api/history/sites", params=dates)
        assert response.status_code == 200
        groups = {item["status"]: item for item in response.json()["items"]}
        assert set(groups) == {"down", "gap"}
        assert groups["down"]["overlap_seconds"] == 14
        assert groups["down"]["peak_nodes"] == 2
        assert groups["down"]["site"] == groups["gap"]["site"] == "Branch"
        assert {item["node_id"] for item in groups["down"]["members"]} == {"unit-0", "unit-1"}
        assert len(groups["gap"]["members"]) == 3
        headers = {"X-Netmap-Request": "1"}
        body = {"site": "Branch", "since": 105, "until": 107, "reason": "Synthetic work", "suppress_mail": True}
        response = client.post("/api/maintenance", json=body, headers=headers)
        assert response.status_code == 201
        window, = client.get("/api/maintenance", params=dates).json()["items"]
        assert window["id"] == response.json()["id"] and window["reason"] == body["reason"]
        endpoint = f"/api/maintenance/{window['id']}"
        assert client.put(endpoint + "/mail", headers=headers, json={"suppress_mail": False}).status_code == 200
        assert client.delete(endpoint, headers=headers).status_code == 204
        assert client.get("/api/maintenance", params=dates).json()["items"] == []
        upcoming = body | {"since": 1000, "until": 1200}
        saved = client.post("/api/maintenance", json=upcoming, headers=headers)
        assert client.get("/api/maintenance", params=dates).json()["items"] == []
        future, = client.get("/api/maintenance", params=dates | {"upcoming": True}).json()["items"]
        assert future["id"] == saved.json()["id"] and future["since"] == 1000


def test_history_coverage_clips_states_and_unions_maintenance_independent_of_page():
    with closing(Store(":memory:", clock=lambda: 90)) as store:
        store.save(Graph(nodes=[node()]))
        sample(store, "down", 100)
        sample(store, "up", 110)
        sample(store, "error", 120)
        with store.conn:
            store.conn.executemany("""INSERT INTO maintenance_windows
                (map_id,node_id,since,until,reason,suppress_mail) VALUES (1,?,?,?,'scheduled',0)""",
                                  [(node().id, 105, 115), (node().id, 110, 125)])
        result = store.history.query(node_id=node().id, target=node().addresses[0],
                                     since=110, until=125, now=125, stale_after=45, limit=1)
        assert [row["status"] for row in result["items"]] == ["error"]
        assert result["summary"] == {"duration": 15, "states": {"error": 5, "up": 10},
                                     "observed": 10, "maintenance": 15,
                                     "states_during_maintenance": {"error": 5, "up": 10}}
        earlier = store.history.query(node_id=node().id, target=node().addresses[0],
                                       since=100, until=110, now=125, stale_after=45)
        assert [row["status"] for row in earlier["items"]] == ["down"]


def test_history_context_follows_site_changes_and_preserves_final_name():
    with closing(Store(":memory:", clock=lambda: 90)) as store:
        device = node()
        device.site = "North"
        graph = store.save(Graph(nodes=[device]))
        store.node_results([device], {device.id: "down"}, 100, 45)
        store.conn.execute("""INSERT INTO maintenance_windows (map_id,site,since,until,reason,suppress_mail)
                              VALUES (1,'North',105,125,'work',0)""")
        graph.nodes[0].site = "South"
        graph.nodes[0].name = "Final"
        graph = store.save(graph, observed_at=115)
        graph.nodes.clear()
        store.save(graph, observed_at=130)
        result = query(store, node_id=device.id, level="node", since=100, now=135, problems=True)
        assert result["summary"]["duration"] == 35
        assert result["summary"]["states_during_maintenance"] == {"down": 10}
        assert result["work_spans"] == [[105, 115]]
        assert store.history.search("final")["items"][0]["node_name"] == "Server"
        assert query(store, node_id=device.id, level="node", since=180)["summary"]["duration"] == 0


def test_legacy_site_membership_is_marked_and_new_nodes_do_not_inherit_earlier_work(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with closing(Store(path, clock=lambda: 90)) as store:
        device = node()
        device.site = "North"
        store.save(Graph(nodes=[device]))
        store.conn.execute("DROP TABLE node_context")
        store.conn.execute("""INSERT INTO maintenance_windows (map_id,site,since,until,reason,suppress_mail)
                              VALUES (1,'North',95,125,'work',0)""")
        store.conn.commit()
    with closing(Store(path, clock=lambda: 105)) as store:
        graph = store.graph()
        graph.nodes.append(device.model_copy(update={"id": "second"}))
        store.save(graph, observed_at=110)
        assert store.history.work_spans(device.id, 90, 130) == ([[95, 125]], True)
        assert store.history.work_spans("second", 90, 130) == ([[110, 125]], False)


def test_dns_detail_excludes_right_endpoint_and_includes_latest_observation():
    with closing(Store(":memory:", clock=lambda: 90)) as store:
        for ts, detail in [(100, "first"), (120, "next")]:
            store.result("srv.example", "up", ts, 1, detail, nodes=[node()])
        assert query(store, until=120, now=120)["items"][0]["detail_changes"] == []
        assert query(store, since=120, now=130)["items"][0]["detail"] == "next"
        assert query(store, now=120)["items"][0]["detail_changes"][0]["detail"] == "next"


def test_longer_period_does_not_revive_stale_down_episode():
    with closing(Store(":memory:", clock=lambda: 0)) as store:
        device = node()
        graph = store.save(Graph(nodes=[device]))
        for ts in range(0, 61, 15):
            sample(store, "down", ts)
            store.node_results([device], {device.id: "down"}, ts, 45, netwatch_minutes=2)
        graph.settings.interval = 60
        store.save(graph, observed_at=130, gap_after=45)
        assert not store.results()
        store.node_results([device], {device.id: "down"}, 131, 180, netwatch_minutes=2)
        assert not store.conn.execute("SELECT 1 FROM netwatch_outbox").fetchone()
        assert store.conn.execute("SELECT started_at FROM netwatch_outages").fetchone()[0] == 131


def test_history_export_does_not_repeat_the_period_query_by_page():
    import json

    def instructions(count):
        with closing(Store(":memory:")) as store:
            with store.conn:
                store.conn.executemany("""INSERT INTO history
                    (node_id,node_name,target,status,started_at,last_at,ended_at)
                    VALUES ('node','Node','192.0.2.1','down',?,?,?)""",
                                       ((index, index, index + 1) for index in range(count)))
            steps = 0

            def count_batch():
                nonlocal steps
                steps += 1
                return 0

            store.conn.set_progress_handler(count_batch, 1000)
            output = store.history.download(since=0, until=count, now=count, stale_after=45, limit=500)
            assert len(json.loads(b"".join(output))["items"]) == count
            return steps

    assert instructions(4000) < instructions(2000) * 2.5


def test_reopening_store_does_not_reuse_deleted_maintenance_identifiers(tmp_path):
    database = tmp_path / "map.sqlite"
    insert = """INSERT INTO maintenance_windows (map_id,node_id,since,until,reason,suppress_mail)
        VALUES (1,'node',100,110,'scheduled',0)"""
    with closing(Store(database)) as store, store.conn:
        original = store.conn.execute(insert).lastrowid
        store.conn.execute("DELETE FROM maintenance_windows WHERE id=?", (original,))
    with closing(Store(database)) as store, store.conn:
        assert store.conn.execute(insert).lastrowid > original
