"""Resource boundaries and persisted state, using synthetic data only."""
import asyncio
from contextlib import closing
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from netmap import accounts, history
from netmap.access import LoginAttempts, client_address, permits_address
from netmap.accounts import Accounts, QuotaExceeded
from netmap.app import create_app
from netmap.history import History, MAP_PAUSES
from netmap.model import Graph, Node, Settings, address
from netmap.monitor import Monitor
from netmap.store import Store

REQUEST = {"X-Netmap-Request": "1"}


def test_addresses_and_text_are_bounded_before_normalization():
    for value in ("fe80::1%eth0", "::ffff:192.0.2.1%zone", "a" + "." * 513, "host\0"):
        with pytest.raises(ValueError):
            address(value)
    assert not permits_address("fe80::1%zone", None)
    with pytest.raises(ValueError):
        Node(id="n", name="N", site="a\nb", x=1, y=1)
    with pytest.raises(ValueError):
        Settings(netwatch_minutes=525601)


def test_paste_is_bounded_and_static_assets_revalidate(tmp_path):
    with TestClient(create_app(tmp_path / "test.db", monitoring=False)) as client:
        for values in ([""] * 5001, ["a" * 513]):
            response = client.post("/api/map/addresses", headers=REQUEST, json=values)
            assert response.status_code == 422
            assert len(response.content) < 1024
        assert client.post("/api/map/addresses", headers=REQUEST, json=["x" * 524288]).status_code == 413
        asset = client.get("/static/app.js")
        assert asset.headers["cache-control"] == "no-cache"
        assert client.get("/static/app.js", headers={"If-None-Match": asset.headers["etag"]}).status_code == 304
        assert client.get("/api/state").headers["cache-control"] == "no-store"


def test_reinstating_same_owner_preserves_statistics_until_reassigned():
    with closing(Store(":memory:", clock=lambda: 50)) as store:
        node = Node(id="n", name="N", x=0, y=0, addresses=["a.example"])
        graph = store.save(Graph(nodes=[node]))
        store.result("a.example", "up", 10, 4)
        graph.nodes = []
        graph = store.save(graph)
        graph.nodes = [node]
        graph = store.save(graph)
        assert not store.statistics.binding_boundary("n", "a.example")
        graph.nodes = [node.model_copy(update={"id": "second"})]
        graph = store.save(graph)
        graph.nodes = [node]
        store.save(graph)
        assert store.statistics.binding_boundary("n", "a.example") == 50


def test_blocked_names_never_disclose_resolved_ip():
    async def resolve(*args):
        return "192.0.2.1"

    with closing(Store(":memory:", clock=lambda: 1)) as store:
        store.save(Graph(nodes=[Node(id="n", name="N", x=0, y=0, addresses=["a.example"])]))
        monitor = Monitor(store, resolver=resolve, permits=lambda ip: False, clock=lambda: 10)
        asyncio.run(monitor.round())
        assert "192.0.2.1" not in store.results()["a.example"]["detail"]


def test_ipv6_source_groups_and_success_rate_limit():
    clients = [client_address(SimpleNamespace(client=SimpleNamespace(host=host)))
               for host in ("2001:db8::1", "2001:db8::2", "2001:db8:0:1::1")]
    assert clients[0] == clients[1] != clients[2]
    attempts = LoginAttempts()
    for _ in range(30):
        attempts.reserve(clients[0], "fixture")(True)
    with pytest.raises(HTTPException) as limit:
        attempts.check(clients[2], "fixture")
    assert limit.value.status_code == 429
    attempts.check(clients[2], "other")


def test_retention_and_history_query_limits(tmp_path, monkeypatch):
    path = tmp_path / "test.sqlite"
    with closing(Store(path, clock=lambda: 10)) as db:
        directory = Accounts(db.conn)
        actor = {"username": "admin"}
        directory.save_default_probe_policy(actor, [])
        revision = directory.save_default_probe_policy(actor, ["192.0.2.0/24"])
        with db.conn:
            directory.audit(actor, "edit_map", map_id=1)
            db.conn.execute("UPDATE admin_audit SET occurred_at=1")
        directory.prune(100)
        assert [x["id"] for x in directory.audit_entries()] == [revision]
        graph = db.save(Graph(nodes=[Node(id="n", name="N", site="A", x=1, y=1, addresses=["192.0.2.1"])]))
        graph.nodes[0].site = "B"
        db.save(graph, observed_at=20)
        for ts in range(30, 42):
            db.result("192.0.2.1", "down" if ts % 2 else "up", ts, 1)
        with db.conn:
            db.history.prune(35)
        assert db.conn.execute("SELECT COUNT(*) FROM history WHERE ended_at IS NULL").fetchone()[0] == 1
        assert [row[0] for row in db.conn.execute("SELECT site FROM node_context")] == ["B"]
    monkeypatch.setattr(history, "MAX_ROWS", 2)
    monkeypatch.setenv("NETMAP_TIMEZONE", "UTC")
    with TestClient(create_app(path, monitoring=False)) as client:
        for ident, stamp in ((2**63, 1), (1, 2**65), (True, 1), (1, True)):
            cursor = History.cursor_for({"id": ident, "started_at": stamp})
            for url in ("/api/history", "/api/history/objects?q=example"):
                assert client.get(url, params={"cursor": cursor, "q": "example"}).status_code == 400
        query = {"since": 1, "until": 60, "node_id": "n", "target": "192.0.2.1"}
        assert client.get("/api/history", params=query).status_code == 400
        download = client.get("/api/history", params=dict(query, download=True)).json()
        assert download["truncated"] and len(download["items"]) == 2 and download["timezone"] == "UTC"


def test_history_index_skips_other_objects_for_both_short_and_long_windows():
    with closing(Store(":memory:", clock=lambda: 1)) as db:
        with db.conn:
            db.conn.executemany("""INSERT INTO history (node_id,node_name,target,status,started_at,last_at,ended_at)
                VALUES (?,'n','a.test','up',10,20,30)""", ((str(i),) for i in range(6000)))
        for since in (0, 29):
            operations = 0

            def count():
                nonlocal operations
                operations += 1
                return operations > 100

            db.conn.set_progress_handler(count, 100)
            result = db.history.query(node_id="10", target="a.test", since=since, until=40, now=40, stale_after=45)
            assert len(result["items"]) == 1
            db.conn.set_progress_handler(None, 0)


def test_archive_quota_and_pause_history_synchronize_across_maps(monkeypatch):
    with closing(Store(":memory:", clock=lambda: 20)) as store:
        directory = Accounts(store.conn)
        owner = directory.create_user("owner", "fixture")
        actor = directory.user("owner")
        maps = [store.for_map(directory.create_map(name, owner)) for name in ("One", "Two")]
        for db in maps:
            db.save(Graph(nodes=[Node(id="n", name="N", x=0, y=0, addresses=["192.0.2.1"])]))
            db.result("192.0.2.1", "up", 21, 1)
        monkeypatch.setattr(accounts, "PERSONAL_TARGETS", 1)
        with store.conn:
            directory.sync_pauses(None, lambda _: (25, 45))
        assert {row[0] for row in store.conn.execute(
            "SELECT detail FROM history WHERE ended_at IS NULL")} == {MAP_PAUSES["quota"]}
        directory.set_archived(actor, maps[0].map_id, True, observed_at=26)
        assert dict(store.conn.execute("SELECT map_id,detail FROM history WHERE ended_at IS NULL")) == {
            maps[0].map_id: MAP_PAUSES["archived"], maps[1].map_id: ""}
        monkeypatch.setattr(accounts, "ARCHIVE_LIMIT", 1)
        with pytest.raises(QuotaExceeded):
            directory.set_archived(actor, maps[1].map_id, True, observed_at=27)
        assert not directory.archived(maps[1].map_id)
        monkeypatch.setattr(accounts, "STORAGE_MIB", 0)
        with pytest.raises(QuotaExceeded):
            maps[0].save(maps[0].graph(), snapshot=True, observed_at=28)
        assert not store.conn.execute("SELECT 1 FROM topology_backups").fetchone()


def test_metrics_are_opt_in_local_and_do_not_identify_nodes(tmp_path, monkeypatch):
    monkeypatch.delenv("NETMAP_METRICS", raising=False)
    path = tmp_path / "map.db"
    with TestClient(create_app(path, monitoring=False)) as client:
        assert client.get("/api/metrics").status_code == 404
    monkeypatch.setenv("NETMAP_METRICS", "1")
    app = create_app(path, monitoring=False)
    with TestClient(app, client=("127.0.0.1", 1)) as client:
        data = Graph(nodes=[Node(id="secret", name="Private node", x=0, y=0)])
        assert client.put("/api/map", headers=REQUEST, json=data.model_dump()).status_code == 200
        metrics = client.get("/api/metrics")
        assert "Private node" not in metrics.text and "netmap_database_bytes" in metrics.text
        assert metrics.text.endswith("# EOF\n")
    with TestClient(app, client=("192.0.2.1", 1)) as client:
        assert client.get("/api/metrics").status_code == 403


def test_ipv6_loopback_without_explicit_hosts(tmp_path, monkeypatch):
    monkeypatch.delenv("NETMAP_HOSTS")
    with TestClient(create_app(tmp_path / "v6.db", monitoring=False), base_url="http://[::1]:8766") as client:
        assert client.get("/api/state").is_success
        assert client.get("/api/state", headers={"Host": "invalid.example"}).status_code == 400
