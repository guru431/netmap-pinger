"""Selected map backup round trips and rejects invalid measurement references."""
from contextlib import closing
import sqlite3

import pytest

from netmap.accounts import Accounts
from netmap.map_backup import export_backup, restore_backup
from netmap.model import Graph, Node, Settings
from netmap.store import Store


def test_map_backup_is_scoped_and_restores_history_details_and_aggregates(tmp_path):
    source, destination, archive = (tmp_path / name for name in ("source.db", "target.db", "map.db"))
    target = "192.0.2.1"
    with closing(Store(source)) as store:
        accounts = Accounts(store.conn)
        owner = accounts.create_user("old", "old-only-fixture")
        personal = store.for_map(accounts.create_map("Selected", owner))
        node = Node(id="one", name="One", x=1, y=2, addresses=[target])
        personal.save(Graph(name="Selected", nodes=[node], settings=Settings(netwatch_recipient="test@example.test")))
        personal.result(target, "up", 1201, 4, "first", nodes=[node])
        personal.result(target, "up", 1202, 6, "second", nodes=[node])
        store.result(target, "down", 1201, None, "outside", nodes=[node])
        export_backup(source, personal.map_id, archive, clock=lambda: 1203)
    with closing(sqlite3.connect(archive)) as copy:
        assert {row[0] for row in copy.execute("SELECT name FROM sqlite_schema WHERE type='table'")} == {
            "map_data", "history", "history_detail", "probe_statistics", "probe_bindings",
            "node_context", "maintenance_windows"}
        assert copy.execute("SELECT detail FROM history").fetchall() == [("second",)]
        assert "test@example.test" not in copy.execute("SELECT graph FROM map_data").fetchone()[0]
    with closing(Store(destination)) as store:
        accounts = Accounts(store.conn)
        owner = accounts.create_user("new", "new-only-fixture")
        accounts.save_default_probe_policy({"username": "admin"}, ["192.0.2.0/24"])
        store.result(target, "down", 1200, None, nodes=[node])
    map_id = restore_backup(destination, archive, "new")
    with closing(Store(destination)) as store:
        accounts = Accounts(store.conn)
        assert accounts.archived(map_id)
        assert accounts.personal_maps(owner, include_archived=True)[0]["id"] == map_id
        assert store.conn.execute("SELECT networks FROM map_probe_policy WHERE map_id=?", (map_id,)).fetchone()[0]
        restored = store.for_map(map_id)
        assert restored.graph().name == "Selected" and restored.revision() == 0
        assert tuple(store.conn.execute("SELECT node_id,name,added FROM node_context WHERE map_id=?",
                                        (map_id,)).fetchone()) == ("one", "One", 1)
        assert tuple(store.conn.execute("SELECT node_id,target,bound_at FROM probe_bindings WHERE map_id=?",
                                        (map_id,)).fetchone()) == ("one", target, 0)
        assert accounts.audit_entries(action="restore_map_backup", map_id=map_id)[0]["actor"] == "cli"
        history = restored.history.query(since=1200, until=1203, now=1203, stale_after=20)["items"]
        assert history[0]["id"] != 1 and history[0]["detail"] == "first"
        assert history[0]["detail_changes"] == [{"observed_at": 1202, "detail": "second"}]
        assert restored.statistics.series(target, 1200, 1203, 300)["summary"]["received"] == 2

    with closing(sqlite3.connect(archive)) as copy, copy:
        copy.execute("INSERT INTO history_detail VALUES (999,1202,'orphan')")
    with pytest.raises(ValueError, match="detail reference"):
        restore_backup(destination, archive, "new")
    with closing(Store(destination)) as store:
        assert store.conn.execute("SELECT COUNT(*) FROM topology").fetchone()[0] == 2


@pytest.mark.parametrize("version", [1, 2])
def test_legacy_backups_restore_without_context_or_windows(tmp_path, version):
    from netmap.map_backup import verify_backup

    source, archive = tmp_path / "source.db", tmp_path / "archive.db"
    with closing(Store(source, clock=lambda: 100)) as store:
        target = "192.0.2.1"
        store.save(Graph(nodes=[Node(id="n", name="N", x=1, y=2, addresses=[target])]))
        store.result(target, "up", 101, 2)
    export_backup(source, 1, archive, clock=lambda: 120)
    with closing(sqlite3.connect(archive)) as copy, copy:
        copy.execute("DROP TABLE node_context")
        copy.execute("DROP TABLE maintenance_windows")
        copy.execute("UPDATE map_data SET version=?", (version,))
        if version == 1:
            copy.execute("ALTER TABLE map_data DROP COLUMN captured_at")
    report = verify_backup(archive)
    assert report["history"] == {"intervals": 1, "first_at": 101, "last_at": 101}
    assert report["added_pauses"] == 1 and report["completed_maintenance"] == 0


def test_backup_keeps_original_pauses_and_only_completed_work(tmp_path):
    from netmap.map_backup import verify_backup

    source, archive = tmp_path / "source.db", tmp_path / "archive.db"
    with closing(Store(source, clock=lambda: 100)) as store:
        accounts = Accounts(store.conn)
        owner = accounts.create_user("test", "fixture")
        actor = accounts.user("test")
        personal = store.for_map(accounts.create_map("Sample", owner))
        target = "192.0.2.1"
        graph = personal.save(Graph(nodes=[Node(id="n", name="N", x=1, y=2, addresses=[target])]))
        personal.result(target, "up", 101, 2)
        accounts.set_archived(actor, personal.map_id, True, observed_at=105)
        for enabled, ts in [(False, 110), (True, 115)]:
            graph.nodes[0].enabled = enabled
            graph = personal.save(graph, observed_at=ts)
        store.conn.executemany("""INSERT INTO maintenance_windows
            (map_id,node_id,since,until,reason,suppress_mail) VALUES (?,'n',100,?,'work',1)""",
                               [(personal.map_id, 104), (personal.map_id, 160)])
        store.conn.commit()
        export_backup(source, personal.map_id, archive, clock=lambda: 120)
    report = verify_backup(archive)
    assert report["history"] == {"intervals": 2, "first_at": 101, "last_at": 105}
    assert report["added_pauses"] == 0 and report["completed_maintenance"] == 1
    restored = restore_backup(source, archive, "test")
    with closing(Store(source)) as store:
        assert [tuple(row) for row in store.conn.execute(
            "SELECT until,suppress_mail FROM maintenance_windows WHERE map_id=?", (restored,))] == [(104, 0)]


@pytest.mark.parametrize("damage,error", [
    ("INSERT INTO history SELECT id+1,map_id,node_id,node_name,target,'down',1203,1204,1205,0,'' FROM history",
     "Overlapping history"),
    ("UPDATE probe_statistics SET total=500", "latency sums"),
])
def test_verification_rejects_bad_intervals_and_rtt(tmp_path, damage, error):
    from netmap.map_backup import verify_backup

    source, archive = tmp_path / "source.db", tmp_path / "archive.db"
    with closing(Store(source, clock=lambda: 1200)) as store:
        node = Node(id="one", name="One", x=1, y=2, addresses=["192.0.2.1"])
        store.save(Graph(name="Source", nodes=[node]))
        store.result(node.addresses[0], "up", 1201, 5, nodes=[node])
    export_backup(source, 1, archive)
    report = verify_backup(archive)
    assert report["verified"] and report["source_revision"] == 1
    assert report["history"] == {"intervals": 1, "first_at": 1201, "last_at": 1201}
    with closing(sqlite3.connect(archive)) as copy, copy:
        copy.execute(damage)
    with pytest.raises(ValueError, match=error):
        verify_backup(archive)


def test_map_backup_checks_histogram_and_leaves_wrong_destination_alone(tmp_path):
    from netmap.map_backup import verify_backup

    source, destination, archive = (tmp_path / name for name in ("source.db", "other.db", "map.db"))
    target = "192.0.2.1"
    with closing(Store(source, clock=lambda: 100)) as store:
        node = Node(id="one", name="One", x=1, y=2, addresses=[target])
        store.save(Graph(nodes=[node]))
        store.result(target, "up", 101, 10, nodes=[node])
        store.result(target, "up", 102, 100, nodes=[node])
        export_backup(source, 1, archive, clock=lambda: 120)

    with closing(sqlite3.connect(destination)) as other:
        other.execute("CREATE TABLE unrelated(example)")
    before = destination.read_bytes()
    with pytest.raises(ValueError, match="initialized Netmap"):
        restore_backup(destination, archive, "missing")
    assert destination.read_bytes() == before

    with closing(sqlite3.connect(archive)) as copy, copy:
        copy.execute("UPDATE probe_statistics SET histogram=?", ('{"0":2}',))
    with pytest.raises(ValueError, match="histogram"):
        verify_backup(archive)
