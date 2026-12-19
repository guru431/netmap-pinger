"""CLI and data-quality contracts using only local synthetic files."""
import base64
from functools import partial
from contextlib import closing
import json
import os
import sqlite3

import pytest

from netmap import accounts, comments, enrich, enrichment_files, import_friendly, inventory, labels, map_backup
from netmap.model import Graph, Node
from netmap.store import Store, writer_lock


def node(name, *targets):
    return Node(id=name, name=name, addresses=targets, x=10, y=10)


def test_partial_dns_and_contested_entries_are_not_attributed():
    assert not inventory.names(["127.0.0.1", "::ffff:127.0.0.1", "fe80::1", "224.0.0.1", "::"])
    assert inventory.interface_retired({"note": "removed", "status": None})
    assert inventory.target_sites("192.0.2.1", {"empty": None, "skip": {"subnets": [123]}}) == []
    with pytest.raises(ValueError, match=r"sites/office: invalid CIDR 192.0.2.1/24"):
        inventory.target_sites("192.0.2.1", {"office": {"subnets": ["192.0.2.1/24"]}})
    graph = Graph(nodes=[node("domain", "gateway.example"), node("a", "192.0.2.1"), node("b", "192.0.2.2")])
    data = {"routers": {"gateway": {"ip": "192.0.2.1", "alt_ip": "192.0.2.2", "site": "Wrong"}}}
    result, report = enrich.prepare(graph, data, ["inventory", "labels", "comments"],
                                    {"gateway.example": ["192.0.2.3", "::1"]}, {})
    assert result.nodes[0].addresses == ["gateway.example"]
    assert report["reports"]["inventory"]["ambiguous_dns"][0]["unconfirmed"] == ["192.0.2.3", "::1"]
    for step in ("inventory", "labels", "comments"):
        assert report["reports"][step]["conflicts"][0]["nodes"] == ["a", "b"]
    assert not any(n.site for n in result.nodes)


def test_invalid_inventory_site_is_reported_instead_of_becoming_a_label():
    graph = Graph(nodes=[node("edge", "192.0.2.1")])
    network = {"routers": {"edge": {"ip": "192.0.2.1", "site": {"name": "Office"}}}}
    result, report = enrich.prepare(graph, network, ["labels", "comments"], {}, {})
    assert result.nodes[0].site == ""
    assert [(r["step"], r["kind"], r["reason"]) for r in report["addresses"][0]["review"]] == [
        ("labels", "site_conflicts", "invalid_site"), ("comments", "site_conflicts", "invalid_site")]


def test_enrichment_reports_shared_addresses_and_ambiguous_probes():
    network = {"routers": {"a": {"ip": "192.0.2.1", "alt_ip": "192.0.2.3"},
                           "b": {"ip": "192.0.2.2", "alt_ip": "192.0.2.3"}}}
    graph = Graph(nodes=[node("a", "192.0.2.1")])
    _, report = enrich.prepare(graph, network, ["inventory", "labels"], {}, {"192.0.2.1": {"lan", "wan"}})
    review = report["addresses"][0]["review"]
    assert {(item["step"], item["kind"]) for item in review} == {
        ("inventory", "skipped_shared"), ("labels", "smokeping_ambiguous")}
    assert comments.describe("192.0.2.1", {}, {"sites": {"a": {"wan_ip": "192.0.2.1", "name": None}}}) == "WAN"
    assert len(comments.describe("192.0.2.1", {"vpn": {"ip": "192.0.2.1", "type": "x" * 1500}}, {})) == 1000


def test_friendly_to_enrich_dry_run_and_invalid_input(tmp_path, monkeypatch, capsys):
    bundle, output, network, groups, targets, dns = [
        tmp_path / name for name in ("in.json", "map.json", "network.yaml", "groups.json", "Targets", "dns.json")]
    section = "[Device1]\nID=first\nAddress=2001:db8::1\n"
    bundle.write_text(json.dumps({"map": base64.b64encode(section.encode()).decode(), "config": ""}))
    monkeypatch.setattr("sys.argv", ["import", str(bundle), "--output-json", str(output)])
    import_friendly.main()
    before = output.read_bytes()
    with pytest.raises(SystemExit):
        import_friendly.main()
    assert output.read_bytes() == before
    network.write_text("sites: {unused: null}")
    groups.write_text('{"custom":"lan"}')
    targets.write_text("*** Targets ***\nprobe=FPing6\n+ custom\n++ host\nhost=2001:db8::1\n"
                       "*** Alerts ***\nhost=192.0.2.5\n")
    dns.write_text("{}")
    args = ["enrich", "--map", str(output), "--network", str(network), "--dns", str(dns),
            "--smokeping-targets", str(targets), "--group-map", str(groups), "--dry-run"]
    monkeypatch.setattr("sys.argv", args)
    capsys.readouterr()
    enrich.main()
    report = json.loads(capsys.readouterr().out)
    assert report["addresses"][0]["channel"] == "lan"
    assert output.read_bytes() == before and not report["reports"]["labels"]["smokeping_missing"]
    dns.write_text('{"host.example":"192.0.2.1"}')
    with pytest.raises(SystemExit):
        enrich.main()
    assert "expected a list" in capsys.readouterr().err
    network.write_text("")
    with pytest.raises(SystemExit):
        enrich.main()
    assert "expected an object" in capsys.readouterr().err


def test_bad_password_does_not_create_database(tmp_path, monkeypatch):
    db = tmp_path / "empty.db"
    monkeypatch.setattr("sys.argv", ["accounts", "--db", str(db)])
    monkeypatch.setattr(accounts, "getpass", lambda _: "short")
    with pytest.raises(SystemExit):
        accounts.main()
    assert not db.exists()


def test_exclusive_publication_cleans_backups_after_read_only_target(tmp_path):
    target = tmp_path / "report"
    target.write_text("before")
    target.chmod(0o400)
    try:
        if os.name == "nt":
            with pytest.raises(PermissionError):
                enrichment_files.publish_pair((target, "after"))
            assert target.read_text() == "before"
        else:
            enrichment_files.publish_pair((target, "after"))
            assert target.stat().st_mode & 0o777 == 0o400
        assert not list(tmp_path.glob(".netmap-previous-*"))
    finally:
        target.chmod(0o600)


def test_backup_cli_and_restore_lock(tmp_path, monkeypatch, capsys):
    database, archive = tmp_path / "map.db", tmp_path / "archive.db"
    with closing(Store(database, clock=lambda: 99)) as store:
        accounts.Accounts(store.conn).create_user("owner", "fixture")
        store.save(Graph(nodes=[node("a", "192.0.2.1")]))
        store.result("192.0.2.1", "up", 100, 1)
    monkeypatch.setenv("NETMAP_DB", str(database))
    missing = tmp_path / "absent"
    monkeypatch.setattr("sys.argv", ["backup", "export", "--map-id", "1", "--output", str(missing / "copy.db")])
    with pytest.raises(SystemExit):
        map_backup.main()
    assert f"Expected an existing backup directory at {missing}" in capsys.readouterr().err
    monkeypatch.setattr("sys.argv", ["backup", "export", "--map-id", "1", "--output", str(archive)])
    monkeypatch.setattr(map_backup, "export_backup", partial(map_backup.export_backup, clock=lambda: 200))
    map_backup.main()
    monkeypatch.setattr("sys.argv", ["backup", "verify", "--input", str(archive)])
    map_backup.main()
    assert json.loads(capsys.readouterr().out)["added_pauses"] == 1
    with writer_lock(database), pytest.raises(RuntimeError):
        map_backup.restore_backup(database, archive, "owner")
    guard = database.with_name(database.name + ".deploying")
    guard.touch()
    with pytest.raises(ValueError, match="Deployment"):
        map_backup.restore_backup(database, archive, "owner")
    guard.unlink()
    monkeypatch.setattr("sys.argv", ["backup", "restore", "--owner", "owner", "--input", str(database)])
    with pytest.raises(SystemExit):
        map_backup.main()
    assert "separate files" in capsys.readouterr().err
    ident = map_backup.restore_backup(database, archive, "owner")
    with closing(Store(database)) as store:
        assert [tuple(row) for row in store.conn.execute(
            "SELECT status,started_at,ended_at FROM history WHERE map_id=? ORDER BY id", (ident,))] == [
                ("up", 100, 100), ("gap", 100, 200), ("paused", 200, None)]


@pytest.mark.parametrize("damage", [
    "UPDATE map_data SET version=3.0", "UPDATE node_context SET added=1.0", "DROP TABLE maintenance_windows",
    "UPDATE history SET initial=1.0", "UPDATE probe_statistics SET resolution=300.0",
    "UPDATE probe_statistics SET last_at=125", "UPDATE probe_statistics SET sent=0,received=0,errors=0",
])
def test_bad_backup_rows_are_rejected(tmp_path, damage):
    source, archive = tmp_path / "source", tmp_path / "archive"
    with closing(Store(source, clock=lambda: 99)) as store:
        store.save(Graph(nodes=[node("a", "192.0.2.1")]))
        store.result("192.0.2.1", "down", 100, None)
    map_backup.export_backup(source, 1, archive, clock=lambda: 90)
    with closing(sqlite3.connect(archive)) as copy, copy:
        assert copy.execute("SELECT captured_at FROM map_data").fetchone()[0] == 100
        copy.execute(damage)
    with pytest.raises(ValueError):
        map_backup.verify_backup(archive)
