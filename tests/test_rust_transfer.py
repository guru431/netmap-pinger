"""Compatibility of native archive and offline enrichment commands with Netmap data."""
from contextlib import closing
import json
import os
import sqlite3
import subprocess

import pytest

from netmap import comments, enrich, inventory, labels, map_backup
from netmap.accounts import Accounts
from netmap.deploy import release
from netmap.model import Graph, Node, Settings
from netmap.store import Store, writer_lock
from test_rust_server import ENV, binary

pytestmark = pytest.mark.integration


@pytest.fixture
def command(binary, tmp_path):
    def run(*args, fail=False):
        result = subprocess.run([binary, *args], cwd=tmp_path, env=ENV, capture_output=True,
                                text=True, encoding="utf-8", timeout=10)
        assert bool(result.returncode) == fail, (args, result.stderr, result.stdout)
        return result.stderr if fail else result.stdout
    return run


def host(ident, *addresses, **fields):
    return Node(id=ident, name=ident, x=1, y=2, addresses=addresses, **fields)


@pytest.fixture
def databases(tmp_path):
    source, dest = tmp_path / "source.sqlite", tmp_path / "destination.sqlite"
    target = "192.0.2.1"
    with closing(Store(source, clock=lambda: 1200)) as store:
        accounts = Accounts(store.conn)
        user = accounts.create_user("source", "fixture")
        selected = store.for_map(accounts.create_map("Sample", user))
        node = host("test", target, site="Office")
        selected.save(Graph(name="Sample", nodes=[node], settings=Settings(netwatch_recipient="private@example.test")))
        store.result(target, "error", 1200, None, "outside", nodes=[node])
        selected.result(target, "up", 1201, 4, "first", nodes=[node])
        selected.result(target, "up", 1202, 6, "second", nodes=[node])
        store.conn.executemany("""INSERT INTO maintenance_windows (map_id,node_id,since,until,reason,suppress_mail)
            VALUES (?,'test',1199,?,'planned',1)""", [(selected.map_id, 1200), (selected.map_id, 1e14)])
        store.conn.commit()
        map_id = selected.map_id
    with closing(Store(dest, clock=lambda: 1200)) as store:
        accounts = Accounts(store.conn)
        accounts.create_user("dest", "fixture")
        accounts.save_default_probe_policy({"username": "admin"}, ["192.0.2.0/24"])
        store.result(target, "down", 1200, None, nodes=[node])
    return source, dest, map_id


def test_native_and_python_single_map_archives_round_trip(command, databases, tmp_path):
    source, dest, selected = databases
    rust, python = tmp_path / "rust.sqlite", tmp_path / "python.sqlite"
    export = ("map-backup", "export", "--db", source, "--map-id", str(selected), "--output", rust)
    with writer_lock(source):
        command(*export)
    before = rust.read_bytes()
    command(*export, fail=True)
    assert rust.read_bytes() == before
    with closing(sqlite3.connect(rust)) as archive:
        assert "private@example.test" not in archive.execute("SELECT graph FROM map_data").fetchone()[0]
        assert archive.execute("SELECT detail FROM history").fetchall() == [("second",)]
    map_backup.export_backup(source, selected, python, clock=lambda: 1300)
    for path in (rust, python):
        expected = map_backup.verify_backup(path)
        assert expected["completed_maintenance"] == 1 and expected["added_pauses"] == 1
        assert json.loads(command("map-backup", "verify", "--input", path)) == expected

    first = map_backup.restore_backup(dest, rust, "dest")
    # Accept the Python command's --db position as well as export's existing Rust order.
    restore = ("map-backup", "--db", dest, "restore", "--input", python, "--owner", "dest")
    with writer_lock(dest):
        command(*restore, fail=True)
    guard = tmp_path / "destination.sqlite.deploying"
    guard.touch()
    assert "Deployment" in command(*restore, fail=True)
    guard.unlink()
    second = int(command(*restore).split()[-1])
    with closing(Store(dest, clock=lambda: 1300)) as store:
        accounts = Accounts(store.conn)
        for ident in (first, second):
            assert accounts.archived(ident)
            assert accounts.audit_entries(action="restore_map_backup", map_id=ident)[0]["actor"] == "cli"
            db = store.conn
            assert json.loads(db.execute("SELECT networks FROM map_probe_policy WHERE map_id=?", (ident,)).fetchone()[0]) == [
                "192.0.2.0/24"]
            assert store.for_map(ident).graph().revision == 0
            assert db.execute("SELECT suppress_mail FROM maintenance_windows WHERE map_id=?", (ident,)).fetchone()[0] == 0
            assert [r[0] for r in db.execute("""SELECT d.detail FROM history_detail d JOIN history h
                ON d.history_id=h.id WHERE h.map_id=? ORDER BY d.observed_at""", (ident,))] == ["first", "second"]
            assert db.execute("SELECT count(*) FROM probe_statistics WHERE map_id=?", (ident,)).fetchone()[0] == 3


@pytest.mark.parametrize("damage", [
    "INSERT INTO history_detail VALUES (999,1202,'orphan')",
    "INSERT INTO history SELECT id+1,map_id,node_id,node_name,target,'down',1203,1204,1205,0,'' FROM history",
    "UPDATE probe_statistics SET total=500",
    "UPDATE probe_statistics SET histogram='{\"0\":2}'",
    "UPDATE node_context SET added=1.0",
    "UPDATE probe_bindings SET node_id='other'",
    "UPDATE maintenance_windows SET until=1400",
])
def test_damaged_archive_rolls_back_owner_and_audit(command, databases, tmp_path, damage):
    source, dest, selected = databases
    path = tmp_path / "invalid.sqlite"
    map_backup.export_backup(source, selected, path, clock=lambda: 1300)
    with closing(sqlite3.connect(path)) as copy, copy:
        copy.execute(damage)
    command("map-backup", "verify", "--input", path, fail=True)
    command("map-backup", "restore", "--db", dest, "--input", path, "--owner", "dest", fail=True)
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute("SELECT count(*) FROM topology").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM map_owners").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM admin_audit WHERE action='restore_map_backup'").fetchone()[0] == 0


@pytest.mark.parametrize("version", [1, 2])
def test_legacy_map_archive_versions(command, databases, tmp_path, version):
    source, _, selected = databases
    path = tmp_path / "legacy.sqlite"
    map_backup.export_backup(source, selected, path, clock=lambda: 1300)
    with closing(sqlite3.connect(path)) as copy, copy:
        copy.execute("DROP TABLE node_context")
        copy.execute("DROP TABLE maintenance_windows")
        copy.execute("UPDATE map_data SET version=?", (version,))
        if version == 1:
            copy.execute("ALTER TABLE map_data DROP COLUMN captured_at")
    assert json.loads(command("map-backup", "verify", "--input", path)) == map_backup.verify_backup(path)


def test_native_rehearsal_matches_release_report_for_live_and_detached_wal(command, databases, tmp_path):
    source, _, _ = databases
    with closing(sqlite3.connect(source)) as db, writer_lock(source):
        db.execute("PRAGMA journal_mode=WAL")
        db.execute('CREATE TABLE "Проверка" (sample TEXT)')
        db.execute("UPDATE topology SET revision=7 WHERE id=1")
        db.commit()
        db.execute("UPDATE topology SET revision=8 WHERE id=1")
        expected = json.loads(json.dumps(release.database_contents(source)))
        schema = release.database_schema(source)
        assert expected["topologies"]["1"]["revision"] == 7
        # A detached WAL archive may not contain the transient shared memory file.
        archive = tmp_path / "offline.sqlite"
        archive.write_bytes(source.read_bytes())
        (tmp_path / "offline.sqlite-wal").write_bytes((tmp_path / "source.sqlite-wal").read_bytes())
        for path in (source, archive):
            output = command("rehearse", "--db", path)
            result = json.loads(output)
            assert result["before"] == schema
            assert result["contents"] == {"before": expected, "after": expected, "differences": []}
            assert "192.0.2.1" not in output and "Sample" not in output and "private@example.test" not in output
        assert db.execute("SELECT revision FROM topology WHERE id=1").fetchone()[0] == 8
        assert not (tmp_path / "offline.sqlite-shm").exists()


@pytest.mark.parametrize("damage, expected", [
    ("UPDATE map_probe_policy SET networks='[\"sensitive\"]'", "probe policy"),
    ("INSERT INTO personal_probe_defaults VALUES(1, '[\"sensitive\"]')", "default probe policy"),
    ("INSERT INTO topology_backups (map_id,revision,created_at,body) VALUES(1,0,1200,'sensitive')", "topology snapshot"),
    ("UPDATE topology SET body='{\"nodes\":[\"sensitive\"],\"edges\":[]}' WHERE id<>1", "topology"),
])
def test_native_rehearsal_rejects_invalid_saved_data_without_disclosing_it(command, databases, damage, expected):
    source, _, _ = databases
    with closing(sqlite3.connect(source)) as db, db:
        db.execute(damage)
    original = source.read_bytes()
    error = command("rehearse", "--db", source, fail=True)
    assert expected in error and "sensitive" not in error
    assert source.read_bytes() == original


def test_native_enrichment_and_dry_run_match_python(command, tmp_path):
    network = {
        "routers": {
            "edge": {"ip": "192.0.2.1", "alt_ip": "192.0.2.3", "interfaces": {
                "old": {"ip": "192.0.2.4", "note": "удалён"},
                "wan": {"ip": "192.0.2.4/24", "type": "WireGuard", "note": "not removed"}}},
            "other": {"ip": "192.0.2.2", "alt_ip": "192.0.2.3"},
        },
        "sites": {
            "North": {"name": "Север", "subnets": ["192.0.2.0/24"], "wan_ip": "100.64.0.2/24"},
        },
    }
    graph = Graph(revision=17, nodes=[
        host("edge", "192.0.2.1", address_comments={"192.0.2.1": "Original"}),
        host("service", "service.example"),
        host("provider", "100.64.0.2"),
        host("test", "2001:db8::1"),
    ])
    dns = {"EDGE.EXAMPLE.": ["192.0.2.1"], "service.example": ["192.0.2.5", "::1"]}
    config = ("*** Targets ***\nprobe=FPing6\n+ LAN\n++ v6\nhost=2001:db8::1\n"
              "+ WAN\nprobe=FPing\n++ router\nhost=192.0.2.4\n++ conflict\nhost=2001:db8::1\n"
              "*** Alerts ***\nhost=192.0.2.5\n")
    source, registry, output, report, records, targets = [
        tmp_path / name for name in ("map.json", "network.yaml", "out.json", "report.json", "dns.json", "Targets")]
    source.write_text(graph.model_dump_json(), encoding="utf-8-sig")
    registry.write_text(json.dumps(network, ensure_ascii=False), encoding="utf-8")
    records.write_text(json.dumps(dns), encoding="utf-8")
    targets.write_text(config, encoding="utf-8")
    args = ("enrich", "--map", source, "--network", registry, "--dns", records, "--smokeping-targets", targets)
    expected, details = enrich.prepare(graph, network, ["inventory", "labels", "comments"], dns,
                                       labels.smokeping_targets(config))
    assert json.loads(command(*args, "--dry-run")) == details
    assert not output.exists() and not report.exists()
    command(*args, "--output", output, "--report", report)
    assert Graph.model_validate_json(output.read_bytes()) == expected
    assert json.loads(report.read_bytes()) == details
    before = output.read_bytes(), report.read_bytes()
    alias = tmp_path / "alias"
    os.link(source, alias)
    command(*args, "--output", alias, "--report", report, fail=True)
    command(*args, "--output", output, "--report", output, fail=True)
    assert (output.read_bytes(), report.read_bytes()) == before
    assert Graph.model_validate_json(source.read_text(encoding="utf-8-sig")) == graph

    for step, options, (updated, partial) in [
        ("inventory", ("--dns", records), inventory.enrich(graph, network, dns)),
        ("labels", ("--smokeping-targets", targets), labels.annotate(graph, network, labels.smokeping_targets(config))),
        ("comments", (), comments.annotate(graph, network)),
    ]:
        single = (step, "--map", source, "--network", registry, *options)
        assert json.loads(command(*single, "--dry-run")) == partial
        command(*single, "--output", output, "--report", report)
        assert json.loads(report.read_bytes()) == partial
        assert Graph.model_validate_json(output.read_bytes()) == updated


def test_yaml_and_selected_steps_keep_ambiguous_sites_for_review(command, tmp_path):
    graph = Graph(nodes=[host("a", "10.0.0.1", site="B"), host("b", "10.0.0.2")])
    source, network = tmp_path / "map.json", tmp_path / "network.yaml"
    source.write_text(graph.model_dump_json(), encoding="utf-8")
    network.write_text("sites:\n  a: {name: First, subnets: [10.0.0.0/24]}\n"
                       "  b: {name: Second, subnets: [10.0.0.0/24]}\n", encoding="utf-8")
    args = ("enrich", "--map", source, "--network", network, "--steps", "comments", "--dry-run")
    result = json.loads(command(*args))
    assert set(result["reports"]) == {"comments"}
    assert "Second" in result["addresses"][0]["comment"]
    assert "First" not in result["addresses"][1]["comment"]
    assert len(result["reports"]["comments"]["site_conflicts"]) == 2
    network.write_text("sites: {a: {subnets: [10.0.0.1/24]}}", encoding="utf-8")
    assert "invalid CIDR" in command(*args, fail=True)
