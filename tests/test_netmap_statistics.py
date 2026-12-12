"""ICMP statistics keep real gaps, distinct errors and independently labeled endpoints."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import chain
from threading import Event

from fastapi.testclient import TestClient
import pytest

from netmap.app import create_app
from netmap.labels import annotate, smokeping_targets
from netmap.model import Graph, Node, replacement_preview
from netmap.statistics import DAY, HOUR, PERIODS, ProbeStatistics
from netmap.store import Store


def test_statistics_survive_restart_and_exclude_gaps_errors_and_retries(tmp_path):
    path = tmp_path / "map.sqlite"
    with closing(Store(path)) as store:
        store.result("a.example", "down", 5, None)
        store.result("a.example", "up", 10, 10)
        store.result("a.example", "up", 15, 30)
        store.result("a.example", "up", 15, 900)  # identical time is already recorded
        store.result("a.example", "up", 9, 800)  # stale result
        store.result("a.example", "error", 605, None)
        store.result("a.example", "down", 905, None)
    with closing(Store(path)) as store:
        series = store.statistics.series("a.example", 0, 1000, 300)
        assert [point["time"] for point in series["points"]] == [0, 600, 900]
        summary = series["summary"]
        assert (summary["sent"], summary["received"], summary["errors"], summary["loss"]) == (4, 2, 1, 50)
        assert summary["rtt_ms"] == pytest.approx(
            {"min": 10, "max": 30, "median": 20, "p95": 29, "mean": 20, "stddev": 10}, abs=1)
        assert series["points"][1]["loss"] is None
        assert series["points"][2]["loss"] == 100
        assert series["points"][2]["rtt_ms"] is None


def test_removing_and_restoring_target_keeps_probe_order(tmp_path):
    target = "a.example"
    graph = Graph(nodes=[Node(id="a", name="A", x=0, y=0, addresses=[target])])
    with closing(Store(tmp_path / "map.sqlite", clock=lambda: 1)) as store:
        graph = store.save(graph)
        store.result(target, "up", 610, 10)
        empty = store.save(graph.model_copy(update={"nodes": []}), observed_at=611)
        store.save(graph.model_copy(update={"revision": empty.revision}), observed_at=612)
        for ts in (310, 609, 610):
            store.result(target, "down", ts, None)
        assert store.results() == {}
        store.result(target, "up", 613, 20)
        assert store.results()[target]["checked_at"] == 613
        for step in (300, HOUR, DAY):
            summary = store.statistics.series(target, 0, 620, step)["summary"]
            assert (summary["sent"], summary["received"], summary["last_at"]) == (2, 2, 613)


def test_resolution_changes_keep_counts_and_only_expire_the_required_buckets():
    now = 400 * DAY + HOUR + 12
    with closing(Store(":memory:")) as store:
        for age, status in [(370 * DAY, "up"), (360 * DAY, "up"), (29 * DAY, "up"),
                            (6 * DAY, "down"), (2 * HOUR, "down"), (1, "up")]:
            store.result("a.example", status, now - age, 40 if status == "up" else None)
        store.statistics.prune(now)
        for name, count in [("3h", 2), ("1d", 2), ("1w", 3), ("1m", 4), ("1y", 5)]:
            period, step = PERIODS[name]
            since = int((now - period) // step) * step
            summary = store.statistics.series("a.example", since, now, step)["summary"]
            assert summary["sent"] == count
        assert dict(store.conn.execute("SELECT resolution, count(*) FROM probe_statistics GROUP BY resolution")) == {
            300: 2, HOUR: 4, DAY: 5,
        }


def test_statistics_api_filters_addresses_and_shows_nodes_without_targets(tmp_path):
    path = tmp_path / "map.sqlite"
    with closing(Store(path)) as store:
        graph = Graph.model_validate({"nodes": [
            {"id": "dual", "name": "Router", "x": 0, "y": 0, "site": "Site A",
             "addresses": ["WAN.example", "192.0.2.1"], "address_channels": {"WAN.EXAMPLE.": "wan", "192.0.2.1": "lan"}},
            {"id": "site-b", "name": "Office", "x": 0, "y": 0, "site": "Site B",
             "addresses": ["wan.example"], "address_channels": {"wan.example": "wan"}, "enabled": False},
            {"id": "empty", "name": "Group", "x": 0, "y": 0},
        ]})
        saved = store.save(graph)
        assert replacement_preview(Graph(), saved)["nodes"]["added"][0]["site"] == "Site A"
        store.result("wan.example", "up", 100, 9)
    with TestClient(create_app(path, monitoring=False)) as client:
        client.app.state.monitor.clock = lambda: 120
        data = client.get("/api/statistics", params={"channel": "wan"}).json()
        assert [(r["node_id"], r["target"], r["enabled"]) for r in data["items"]] == [
            ("dual", "wan.example", True), ("site-b", "wan.example", False),
        ]
        assert all(row["summary"]["sent"] == 1 for row in data["items"])
        data = client.get("/api/statistics", params={"channel": "wan", "site": "Site B"}).json()
        assert data["total"] == 1
        assert data["items"][0]["site"] == "Site B"
        data = client.get("/api/statistics", params={"node_id": "dual", "target": "192.0.2.1"}).json()
        assert data["items"][0]["channel"] == "lan"
        assert not data["items"][0]["points"]
        data = client.get("/api/statistics", params={"site": ""}).json()
        assert [r["node_id"] for r in data["items"]] == ["empty"]
        response = client.get("/api/statistics/compare", params={"series": [
            "dual:192.0.2.1", "site-b:wan.example",
        ]})
        assert response.status_code == 200
        assert [item["node_id"] for item in response.json()["items"]] == ["dual", "site-b"]
        assert client.get("/api/statistics", params={"period": "15h"}).status_code == 422


def test_legacy_binding_search_is_bounded_by_address_history():
    with closing(Store(":memory:")) as store:
        unrelated = (("unrelated", "other.example", "up", at) for at in range(6000))
        bindings = [
            ("node", "unique.example", "up", 6000),
            ("previous", "shared.example", "up", 6001),
            ("node", "shared.example", "up", 6001),
            ("node", "shared.example", "paused", 6002),
            ("node", "shared.example", "up", 6003),
        ]
        with store.conn:
            store.conn.executemany("""
                INSERT INTO history (node_id, node_name, target, status, started_at, last_at, ended_at)
                VALUES (?, '', ?, ?, ?, ?, ?)
            """, (
                (node, target, status, at, at, at)
                for node, target, status, at in chain(unrelated, bindings)
            ))
        # Cap SQLite instructions so the test is independent of the host's speed.
        store.conn.set_progress_handler(lambda: 1, 5000)
        try:
            assert store.statistics.binding_boundary("node", "unique.example") is None
            assert store.statistics.binding_boundary("node", "shared.example") == 6003
        finally:
            store.conn.set_progress_handler(None, 0)


def test_statistics_read_does_not_block_the_map(tmp_path, monkeypatch):
    started, finish = Event(), Event()
    original_query = ProbeStatistics.query

    def delayed_query(self, *args, **kwargs):
        started.set()
        assert finish.wait(5)
        return original_query(self, *args, **kwargs)

    monkeypatch.setattr(ProbeStatistics, "query", delayed_query)
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False)) as client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            statistics = pool.submit(client.get, "/api/statistics")
            try:
                assert started.wait(3)
                state = pool.submit(client.get, "/api/state").result(timeout=3)
                assert state.status_code == 200
            finally:
                finish.set()
            assert statistics.result(timeout=3).status_code == 200


def test_label_import_uses_fping_and_network_inventory_without_adding_targets():
    config = """probe = FPing
+ Sites
++ SiteB
host = 10.0.0.1
+ WAN
++ SiteB
host = absent.example
++ DNS
probe = DNS
host = 10.0.0.2
"""
    graph = Graph.model_validate({"nodes": [{
        "id": "site-b", "name": "Site B", "x": 0, "y": 0,
        "addresses": ["10.0.0.1", "10.0.0.2", "wan.example", "198.51.100.1"],
        "address_channels": {"198.51.100.1": "internet"},
    }]})
    inventory = {"sites": {"site-b": {"subnets": ["10.0.0.0/24"], "wan_domain": ["wan.example"]}}}
    updated, report = annotate(graph, inventory, smokeping_targets(config))
    assert updated.nodes[0].site == "site-b"
    assert updated.nodes[0].addresses == graph.nodes[0].addresses
    assert updated.nodes[0].address_channels == {
        "10.0.0.1": "sites-vpn", "10.0.0.2": "lan", "wan.example": "wan", "198.51.100.1": "internet",
    }
    assert report["smokeping_missing"] == {"absent.example": ["wan"]}
    assert not graph.nodes[0].site


def test_statistics_uses_the_logical_time_of_its_sqlite_snapshot(tmp_path, monkeypatch):
    from netmap.monitor import Monitor

    path = tmp_path / "map.sqlite"
    first = Node(id="one", name="One", x=1, y=2, addresses=["192.0.2.1"])
    second = Node(id="two", name="Two", x=2, y=3, addresses=["192.0.2.2"])
    with closing(Store(path, clock=lambda: 90)) as writer:
        writer.save(Graph(nodes=[first, second]))
        for target in [first.addresses[0], second.addresses[0]]:
            writer.result(target, "up", 100, 1)
    original_read = Store.read_map
    pending = iter((111, 112))

    def insert_before_snapshot(database, map_id, read):
        at = next(pending)
        with closing(Store(path, clock=lambda: at)) as writer:
            for target in [first.addresses[0], second.addresses[0]]:
                writer.result(target, "up", at, 5)
        return original_read(database, map_id, read)

    monkeypatch.setattr(Monitor, "now", lambda self: 110)
    monkeypatch.setattr(Store, "read_map", staticmethod(insert_before_snapshot))
    with TestClient(create_app(path, monitoring=False)) as client:
        normal = client.get("/api/statistics").json()
        query = [("series", "one:192.0.2.1"), ("series", "two:192.0.2.2")]
        compare = client.get("/api/statistics/compare", params=query).json()
    assert [row["summary"]["sent"] for row in normal["items"]] == [2, 2]
    assert [row["summary"]["sent"] for row in compare["items"]] == [3, 3]
