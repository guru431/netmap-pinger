"""Compatibility of native archive and offline enrichment commands with Netmap data."""
from contextlib import closing
import json
import os
import sqlite3
import subprocess
from urllib.parse import urlencode

import pytest

from netmap import comments, enrich, inventory, labels, map_backup
from netmap.accounts import Accounts
from netmap.deploy import release
from netmap.enrichment_files import read_mapping
from netmap.history import History
from netmap.model import Graph, Node, Settings
from netmap.store import Store, writer_lock
from test_rust_server import ENV, binary, serve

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


def test_python_measurements_and_native_reports_share_intervals_cursors_and_statistics(binary, tmp_path):
    database = tmp_path / "measurements.sqlite"
    # A synthetic future observation pins the logical clock even on a clock rollback.
    start = 4_000_000_200
    address, second = "uplink.example", "2001:db8::1"
    a = host("a", address, second, site="HQ", address_channels={address: "wan"})
    b = host("b", address, site="HQ")
    a.name = "Старый узел"
    with closing(Store(database, clock=lambda: start)) as store:
        graph = store.save(Graph(nodes=[a, b]))
        for offset, state, rtt, detail in [
            (1, "up", 1.25, "first"), (10, "up", 2.5, "second"),
            (30, "down", None, "timeout"), (80, "error", None, "DNS"),
            (95, "up", 11.5, ""), (120, "up", 12.5, ""),
        ]:
            store.result(address, state, start + offset, rtt, detail)
            store.node_results([a, b], {"a": state, "b": "down"}, start + offset, 45)
        store.result(second, "up", start + 110, 0.0005)
        graph.nodes[0].name = "Новый узел"
        graph.nodes[0].site = "Branch"
        graph.nodes[1].site = "Branch"
        store.save(graph, observed_at=start + 130)
        store.result(second, "up", start + 310, 2.75)
        with store.conn:
            store.conn.executemany("""INSERT INTO maintenance_windows
                (map_id,node_id,site,since,until,reason,suppress_mail) VALUES (1,?,?,?,?,'test',0)""",
                                   [(None, "HQ", start + 15, start + 160),
                                    ("a", None, start + 115, start + 140)])

    period = {"since": start + 3, "until": start + 200}
    filters = {**period, "node_id": "a", "target": address, "limit": 2}
    with serve(binary, database) as request:
        # Feed each implementation's pagination token to the other, including
        # a virtual gap with a negative identifier on the first page.
        native_token = python_token = None
        for page in range(5):
            query = filters | ({"cursor": python_token} if python_token else {})
            actual = request("api/history?" + urlencode(query))
            expected = History.read_database(database, 1, **filters, now=actual["server_time"],
                                             stale_after=45, cursor=native_token)
            python_token = expected.pop("next_cursor")
            native_token = actual.pop("next_cursor")
            assert actual == expected
            assert bool(native_token) == bool(python_token)
            if not native_token:
                break
        assert page == 2 and native_token is None

        exported = request("api/history?" + urlencode({**period, "download": True}))
        expected = History.read_database(database, 1, **period, now=exported["server_time"], stale_after=45)
        assert exported["items"] == expected["items"]
        closed = {**period, "until": start + 110}
        sites = request("api/history/sites?" + urlencode(closed))
        assert sites["items"][0]["overlap_seconds"] == 50
        assert sites == History.read_database(database, 1, "coincident", **closed, now=exported["server_time"],
                                              stale_after=45, level="node", problems=True)
        for name in ("СТАРЫЙ", "новый"):
            result = request("api/history/objects?" + urlencode({"q": name}))
            result.pop("server_time")
            assert result == History.read_database(database, 1, "search", text=name)

        for period_name in ("3h", "1d", "1w", "1m", "1y"):
            report = request("api/statistics?" + urlencode({"period": period_name}))
            expected = Store.read_map(database, 1, lambda view: view.statistics.query(
                view.graph(), period=period_name, now=report["until"]))
            assert report == expected
        compared = request("api/statistics/compare?" + urlencode(
            [("series", "a:" + second), ("series", "b:" + address)]))
        page = Store.read_map(database, 1, lambda view: view.statistics.query(
            view.graph(), period="3h", now=compared["until"]))
        assert compared["items"] == page["items"][1:]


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


@pytest.mark.parametrize("target", ["::ffff:192.0.2.1", "::ffff:c000:201"])
def test_native_preserves_mapped_ipv4_measurement_keys(binary, command, tmp_path, target):
    db = tmp_path / "mapped.sqlite"
    archive = tmp_path / "one.sqlite"
    now = 4_000_000_200
    # Python versions use different string forms for the same IPv6 address.
    # Write both formats regardless of which interpreter runs this test.
    node = host("node")
    node.addresses = [target]
    node.address_channels = {target: "wan"}
    node.address_comments = {target: "Uplink"}
    with closing(Store(db, clock=lambda: now)) as store:
        store.save(Graph(nodes=[node]))
        store.result(target, "up", now + 30, 2.5, nodes=[node])
    with serve(binary, db) as call:
        state = call("api/state")
        assert state["nodes"]["node"]["status"] == "up"
        assert call("api/map/addresses", ["::ffff:192.0.2.1"])["rows"] == [{"target": target}]
        graph = state["graph"]
        graph["name"] = "Second"
        saved = call("api/map", graph, "PUT")
        assert saved["nodes"][0]["addresses"] == [target]
        assert saved["nodes"][0]["address_comments"] == {target: "Uplink"}
        assert saved["nodes"][0]["address_channels"] == {target: "wan"}
        assert call("api/statistics")["items"][0]["summary"]["sent"] == 1
    command("map-backup", "export", "--db", db, "--map-id", "1", "--output", archive)
    command("map-backup", "verify", "--input", archive)
    dest = tmp_path / "restored.sqlite"
    with closing(Store(dest, clock=lambda: now)) as store:
        Accounts(store.conn).create_user("operator", "fixture")
    restored = int(command("map-backup", "restore", "--db", dest, "--input", archive,
                           "--owner", "operator").split()[-1])
    with closing(sqlite3.connect(dest)) as connection:
        body = connection.execute("SELECT body FROM topology WHERE id=?", (restored,)).fetchone()[0]
        assert json.loads(body)["nodes"][0]["addresses"] == [target]
        for table in ("history", "probe_statistics"):
            keys = connection.execute(f"SELECT DISTINCT target FROM {table} WHERE map_id=? AND target<>''",
                                      (restored,)).fetchall()
            assert keys == [(target,)]


def test_native_readers_accept_utf8_json_bytes_from_sqlite(binary, command, tmp_path):
    source, backup = tmp_path / "source.sqlite", tmp_path / "one.sqlite"
    with closing(Store(source, clock=lambda: 1200)) as store:
        old = store.save(Graph(name="Ранее", nodes=[host("a", "192.0.2.1")]))
        graph = store.save(Graph(name="Сейчас", revision=old.revision), snapshot=True)
        with store.conn:
            store.conn.execute("UPDATE topology SET body=CAST(body AS BLOB)")
            store.conn.execute("UPDATE topology_backups SET body=CAST(body AS BLOB)")
        assert store.graph() == graph
    rehearsal = json.loads(command("rehearse", "--db", source))
    assert rehearsal["contents"]["differences"] == []
    with serve(binary, source) as request:
        assert request("api/export") == graph.model_dump()
        version, = request("api/map/versions")["versions"]
        assert version["name"] == old.name
        assert request(f"api/map/versions/{version['id']}")["nodes"] == old.model_dump()["nodes"]
    command("map-backup", "export", "--db", source, "--map-id", "1", "--output", backup)
    with closing(sqlite3.connect(backup)) as archive, archive:
        archive.execute("UPDATE map_data SET graph=CAST(graph AS BLOB)")
    expected = map_backup.verify_backup(backup)
    assert expected["name"] == graph.name
    assert json.loads(command("map-backup", "verify", "--input", backup)) == expected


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


def test_native_registry_merges_preserve_source_order_and_nested_evidence(command, tmp_path):
    source, network, targets = [tmp_path / name for name in ("map.json", "network.yaml", "Targets")]
    graph = Graph(nodes=[host("edge", "192.0.2.1", "wan.example", site="Zulu")])
    source.write_text(graph.model_dump_json(), encoding="utf-8")
    network.write_text("""default_sites: &sites
  Zulu: {subnets: [192.0.2.0/24], wan_domain: [WAN.EXAMPLE., wan.example], wan_domain_stale: no}
other_sites: &more
  <<: *sites
  Middle: {subnets: [192.0.2.0/24], wan_domain: wan.example, wan_domain_stale: "off"}
sites:
  <<: *more
  Alpha: {subnets: [192.0.2.0/24]}
routers:
  edge:
    ip: 192.0.2.1
    interfaces:
      zx: {ip: 192.0.2.2}
      ax: {ip: 192.0.2.2}
      old: {ip: 192.0.2.4, note: [removed]}
""", encoding="utf-8")
    config = "\u2028".join(["*** Targets ***", "probe=FPing", "+ LAN", "++ edge", "host=192.0.2.1"])
    targets.write_text(config, encoding="utf-8")
    expected, details = enrich.prepare(graph, read_mapping(network), ["inventory", "labels", "comments"], {},
                                       labels.smokeping_targets(config))
    assert expected.nodes[0].addresses == ["192.0.2.1", "wan.example", "192.0.2.2"]
    assert details["reports"]["labels"]["site_conflicts"][0]["inferred"] == ["Zulu", "Middle", "Alpha"]
    result = command("enrich", "--map", source, "--network", network, "--smokeping-targets", targets, "--dry-run")
    assert json.loads(result) == details
