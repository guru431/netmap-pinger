import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from contextlib import closing
from types import SimpleNamespace

import pytest

from netmap.deploy import release


def test_backup_retention_uses_snapshot_numbers_and_ignores_other_files(tmp_path):
    for number in (9, 10, 11):
        with closing(sqlite3.connect(tmp_path / f"netmap-before-{number}.sqlite")) as conn:
            conn.execute("CREATE TABLE state (revision INTEGER)")
    for name in ("netmap-before-9.sqlite-wal", "netmap-failed-candidate-8.sqlite", "manual.sqlite"):
        (tmp_path / name).touch()
    (tmp_path / "netmap-before-12.sqlite").mkdir()
    args = SimpleNamespace(backup_dir=tmp_path, keep_backups=2, keep_releases=0)

    release.rotate(args, None, None)

    assert {p.name for p in tmp_path.iterdir()} == {
        "netmap-before-10.sqlite", "netmap-before-11.sqlite", "netmap-before-12.sqlite",
        "netmap-failed-candidate-8.sqlite", "manual.sqlite",
    }


def test_mounted_archive_requires_a_private_directory_owned_by_the_release_user(tmp_path, monkeypatch):
    archive = tmp_path / "archive"
    archive.mkdir()
    local = SimpleNamespace(stat=lambda: SimpleNamespace(st_dev=-1))
    args = SimpleNamespace(backup_dir=local, backup_mount=tmp_path, backup_archive=archive)
    monkeypatch.setattr(release, "os", SimpleNamespace(name="posix", geteuid=lambda: 42))
    monkeypatch.setattr(Path, "is_mount", lambda path: path == tmp_path)
    metadata = SimpleNamespace(st_uid=42, st_mode=0o040755)
    stat = Path.stat

    def mounted_stat(path, **kwargs):
        if path == archive and kwargs.get("follow_symlinks", True):
            return metadata
        return stat(path, **kwargs)

    monkeypatch.setattr(Path, "stat", mounted_stat)
    with pytest.raises(RuntimeError, match="0700"):
        release.mounted_archive(args)
    metadata.st_mode = 0o040700
    metadata.st_uid = 99
    with pytest.raises(RuntimeError, match="0700"):
        release.mounted_archive(args)
    metadata.st_uid = 42
    assert release.mounted_archive(args) == archive


def test_archive_keeps_local_snapshot_and_previous_copies_on_failed_round_trip(tmp_path, monkeypatch):
    archive = tmp_path / "archive"
    archive.mkdir()
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    for number in (1, 2, 3):
        with closing(sqlite3.connect(backup_dir / f"netmap-before-{number}.sqlite")) as conn, conn:
            conn.execute("CREATE TABLE state (revision INTEGER)")
            conn.execute("INSERT INTO state VALUES (?)", (number,))
    monkeypatch.setattr(release, "mounted_archive", lambda args: archive)
    args = SimpleNamespace(backup_dir=backup_dir, backup_mount=Path(tmp_path.anchor),
                           backup_passphrase_file=None, keep_backups=2)

    def transfer(source, target, passphrase, workdir, *, decrypt=False):
        data = source.read_bytes()
        if decrypt and source.name == "netmap-before-3.sqlite.gpg":
            data = (archive / "netmap-before-2.sqlite.gpg").read_bytes()
        target.write_bytes(data)

    monkeypatch.setattr(release, "gpg_file", transfer)
    with pytest.raises(RuntimeError, match="round trip changed"):
        release.archive_snapshots(args)
    assert {p.name for p in archive.iterdir()} == {"netmap-before-1.sqlite.gpg", "netmap-before-2.sqlite.gpg"}
    assert {p.name for p in backup_dir.iterdir()} == {"netmap-before-3.sqlite"}

    monkeypatch.setattr(release, "gpg_file", lambda source, target, *args, **kwargs: target.write_bytes(source.read_bytes()))
    release.archive_snapshots(args)
    assert {p.name for p in archive.iterdir()} == {"netmap-before-2.sqlite.gpg", "netmap-before-3.sqlite.gpg"}
    assert not list(backup_dir.iterdir())


@pytest.fixture
def deployment(tmp_path, monkeypatch):
    previous, candidate = tmp_path / "old", tmp_path / "new"
    previous.mkdir()
    candidate.mkdir()
    current = tmp_path / "current"
    installed = [previous]
    original_is_symlink, original_resolve = Path.is_symlink, Path.resolve
    monkeypatch.setattr(Path, "is_symlink", lambda path: path == current or original_is_symlink(path))
    monkeypatch.setattr(Path, "resolve", lambda path, **kwargs: installed[0] if path == current
                        else original_resolve(path, **kwargs))
    monkeypatch.setattr(release, "activate", lambda path, target: installed.__setitem__(0, target))
    monkeypatch.setattr(release, "stage_release", lambda root, sha, offline: candidate)
    monkeypatch.setattr(release, "service_python", lambda args: tmp_path / "venv/bin/python")

    monkeypatch.setattr(release, "check_environment", lambda *_: None)
    (tmp_path / "data").mkdir()
    database = tmp_path / "data/live.sqlite"
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("CREATE TABLE state (revision INTEGER)")
        conn.execute("INSERT INTO state VALUES (42)")
    args = SimpleNamespace(root=tmp_path, sha="example", database=database, venv=None, offline=True,
                           rehearse=None, wheels=None, keep_backups=0, keep_releases=0,
                           backup_dir=tmp_path / "backups", service="netmap-pinger.service",
                           socket_unit="netmap-pinger.socket")
    return args, current, previous, candidate


@pytest.mark.parametrize("migrates", [False, True])
def test_failed_release_checks_rollback_and_preserves_writes(deployment, monkeypatch, migrates):
    args, current, previous, candidate = deployment
    initial_schema = release.database_schema(args.database)
    started, verified = [], []
    monkeypatch.setattr(release, "preflight", lambda *args: {
        "before": initial_schema, "after": "different" if migrates else initial_schema, "guarded": True,
    })

    def service(*command):
        assert command[0] == "systemctl"
        if command[1] == "start":
            started.append(current.resolve())
            if started[-1] == candidate:
                with closing(sqlite3.connect(args.database)) as conn, conn:
                    if migrates:
                        conn.execute("ALTER TABLE state ADD COLUMN note TEXT")
                    conn.execute("UPDATE state SET revision=43")

    def verify(args, path):
        verified.append(path)
        assert current.resolve() == path
        if path == candidate:
            raise subprocess.CalledProcessError(1, "verification")
        with closing(sqlite3.connect(args.database)) as conn:
            assert conn.execute("SELECT * FROM state").fetchone() == (42 if migrates else 43,)

    monkeypatch.setattr(release, "command", service)
    monkeypatch.setattr(release, "verify", verify)
    with pytest.raises(subprocess.CalledProcessError):
        release.deploy(args)

    assert started == verified == [candidate, previous]
    assert not Path(str(args.database) + ".deploying").exists()
    old, = args.backup_dir.glob("netmap-before-*.sqlite")
    with closing(sqlite3.connect(old)) as conn:
        assert conn.execute("SELECT revision FROM state").fetchone() == (42,)
    failed = list(args.backup_dir.glob("netmap-failed-candidate-*.sqlite"))
    if migrates:
        with closing(sqlite3.connect(failed[0])) as conn:
            assert conn.execute("SELECT * FROM state").fetchone() == (43, None)
    else:
        assert not failed
    report, = args.backup_dir.glob("*.json")
    assert json.loads(report.read_text())["result"] == "rolled_back"


def test_backup_failure_restarts_previous_release_and_clears_guard(deployment, monkeypatch):
    args, current, previous, _ = deployment
    events = []
    monkeypatch.setattr(release, "preflight", lambda *args: {"before": "old", "after": "old"})
    monkeypatch.setattr(release, "command", lambda _, action, *units: events.append((action, current.resolve())))
    monkeypatch.setattr(release, "verify", lambda args, path: events.append(("verify", path)))

    def failed_backup(*args):
        raise OSError("no space")

    monkeypatch.setattr(release, "backup_database", failed_backup)
    with pytest.raises(OSError, match="no space"):
        release.deploy(args)
    assert events[-2:] == [("start", previous), ("verify", previous)]
    assert not Path(str(args.database) + ".deploying").exists()
    report, = args.backup_dir.glob("*.json")
    assert json.loads(report.read_text())["result"] == "rolled_back"


def test_dependency_failure_does_not_stop_service(deployment, monkeypatch):
    args, current, previous, _ = deployment
    def missing_dependency(*args):
        raise RuntimeError("candidate dependency is missing")
    monkeypatch.setattr(release, "preflight", missing_dependency)
    monkeypatch.setattr(release, "command", lambda *args: pytest.fail("service was changed before preflight"))
    with pytest.raises(RuntimeError, match="dependency"):
        release.deploy(args)
    assert current.resolve() == previous


def test_preflight_passes_wal_sidecars_to_service_user(deployment, monkeypatch):
    args, _, _, candidate = deployment
    account = SimpleNamespace(pw_name="netmap", pw_uid=1001, pw_gid=1002)
    group = SimpleNamespace(gr_name="netmap", gr_gid=1002)
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwnam=lambda _: account))
    monkeypatch.setitem(sys.modules, "grp", SimpleNamespace(getgrnam=lambda _: group, getgrgid=lambda _: group))
    owners = {}
    monkeypatch.setattr(release.os, "chown", lambda path, uid, gid: owners.update({path: (uid, gid)}), raising=False)
    sidecars = []

    def contents(copy):
        if not sidecars:
            sidecars.extend(release.database_files(copy)[1:3])
            for path in sidecars:
                path.touch()
        return {"maps": 1}

    def command(*argv):
        if argv[0] == "systemctl":
            return b"netmap"
        assert argv[0] == "runuser"
        copy = Path(argv[-1])
        assert owners == dict.fromkeys([copy.parent, copy, *sidecars], (1001, 1002))
        for path in sidecars:
            path.unlink()
        return b".deploying"

    monkeypatch.setattr(release, "database_contents", contents)
    monkeypatch.setattr(release, "command", command)
    result = release.preflight(args, candidate, Path("python"), args.database)
    assert result["guarded"] and result["contents"]["differences"] == []


def test_release_guard_must_match_the_service_database(tmp_path, monkeypatch):
    args = SimpleNamespace(service="netmap-pinger.service", database=tmp_path / "live.sqlite")
    requested = (tmp_path / "other.sqlite").as_posix()
    def command(*args):
        executable = "/opt/netmap-pinger/venv/bin/python"
        return f"{{ path={executable} ; argv[]={executable} -m netmap.app --db {requested} --fd 3 ; }}".encode()
    monkeypatch.setattr(release, "command", command)
    with pytest.raises(RuntimeError, match="same absolute SQLite path"):
        release.service_python(args)


@pytest.mark.parametrize("progress_field", ["progress", "last_progress"])
def test_verify_waits_for_progress_and_checks_first_completed_cycle(tmp_path, monkeypatch, progress_field):
    view = tmp_path / "netmap/static"
    view.mkdir(parents=True)
    (view / "index.html").write_bytes(b"fixture")
    args = SimpleNamespace(socket="fixture.sock", host="localhost", service="netmap",
                           startup_timeout=60, first_cycle_timeout=150)
    tick = [0]
    monkeypatch.setattr(release.time, "monotonic", lambda: tick[0])
    monkeypatch.setattr(release.time, "sleep", lambda seconds: tick.__setitem__(0, tick[0] + 30))
    original_resolve = Path.resolve
    monkeypatch.setattr(Path, "resolve", lambda path, **kwargs: tmp_path if path.name == "cwd"
                        else original_resolve(path, **kwargs))

    def command(*args):
        if args[-1].endswith("/api/health"):
            return json.dumps({"ready": tick[0] > 0, "last_completed": 1 if tick[0] >= 90 else None,
                               "status": "ready" if tick[0] > 0 else "starting", progress_field: tick[0]}).encode()
        return b"fixture"

    monkeypatch.setattr(release, "command", lambda *args: b"123")
    monkeypatch.setattr(release, "request_socket", command)
    release.verify(args, tmp_path)
    assert tick[0] == 90
    tick[0] = 0
    monkeypatch.setattr(release, "request_socket", lambda *_: json.dumps(
        {"ready": True, "status": "ready", progress_field: 1}).encode())
    with pytest.raises(RuntimeError, match="stopped reporting progress"):
        release.verify(args, tmp_path)
    assert tick[0] == 60
    monkeypatch.setattr(release, "request_socket", lambda *args: b'{"ready":false,"status":"ping_error"}')
    with pytest.raises(RuntimeError, match="ping_error"):
        release.verify(args, tmp_path)


def test_unreadable_candidate_is_saved_and_original_database_restored(deployment, monkeypatch):
    args, current, previous, candidate = deployment
    original = release.database_schema(args.database)
    monkeypatch.setattr(release, "preflight", lambda *args: {
        "before": original, "after": original, "guarded": True,
    })
    starts = []

    def service(*command):
        if command[1] == "start":
            starts.append(current.resolve())
            if starts[-1] == candidate:
                args.database.write_bytes(b"damaged database")

    def verify(args, path):
        if path == candidate:
            raise RuntimeError("failed acceptance")
        with closing(sqlite3.connect(args.database)) as conn:
            assert conn.execute("SELECT * FROM state").fetchall() == [(42,)]

    monkeypatch.setattr(release, "command", service)
    monkeypatch.setattr(release, "verify", verify)
    with pytest.raises(RuntimeError, match="failed acceptance"):
        release.deploy(args)
    assert starts == [candidate, previous]
    assert not Path(str(args.database) + ".deploying").exists()
    report, = args.backup_dir.glob("*.json")
    result = json.loads(report.read_text())
    assert result["result"] == "rolled_back"
    assert (args.backup_dir / result["candidate_backup"] / args.database.name).read_bytes() == b"damaged database"


def test_repeating_active_release_requires_clear_guard(deployment, monkeypatch):
    args, _, previous, _ = deployment
    monkeypatch.setattr(release, "stage_release", lambda *_: previous)
    monkeypatch.setattr(release, "verify", lambda *_: pytest.fail("guarded release reported as verified"))
    guard = Path(str(args.database) + ".deploying")
    guard.touch()
    with pytest.raises(RuntimeError, match="still guarded"):
        release.deploy(args)
    assert guard.exists()


def test_repeating_active_release_validates_requested_environment(deployment, monkeypatch):
    args, _, previous, _ = deployment
    args.venv = args.root / "other-venv"
    monkeypatch.setattr(release, "stage_release", lambda *_: previous)
    monkeypatch.setattr(release, "verify", lambda *_: pytest.fail("environment requirement bypassed"))
    with pytest.raises(RuntimeError, match="requires the service"):
        release.deploy(args)


def test_failed_first_install_reports_stopped_service(deployment, monkeypatch):
    args, _, _, _ = deployment
    schema = release.database_schema(args.database)
    monkeypatch.setattr(Path, "is_symlink", lambda path: False)
    monkeypatch.setattr(release, "activate", lambda link, target: link.touch())
    monkeypatch.setattr(release, "preflight", lambda *_: {"before": schema, "after": schema, "guarded": True})
    commands = []
    monkeypatch.setattr(release, "command", lambda *command: commands.append(command[1]))

    def rejected(*_):
        raise RuntimeError("acceptance failed")

    monkeypatch.setattr(release, "verify", rejected)
    with pytest.raises(RuntimeError, match="acceptance failed"):
        release.deploy(args)
    assert commands == ["stop", "start", "stop"]
    assert not (args.root / "current").exists()
    assert not Path(str(args.database) + ".deploying").exists()
    report, = args.backup_dir.glob("*.json")
    result = json.loads(report.read_text())
    assert result["result"] == "first_install_failed" and result["service_state"] == "stopped"
    assert "previous unit" in result["recovery"]


def test_sqlite_backup_rejects_broken_foreign_keys(tmp_path):
    source, destination = tmp_path / "source.sqlite", tmp_path / "copy.sqlite"
    with closing(sqlite3.connect(source)) as conn, conn:
        conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE child (parent_id INTEGER REFERENCES parent(id))")
        conn.execute("INSERT INTO child VALUES (1)")
    with pytest.raises(RuntimeError, match="foreign_key_check failed in table child"):
        release.copy_database(source, destination)


def test_same_schema_rollback_checks_legacy_topology_reader(deployment, monkeypatch):
    args, current, previous, candidate = deployment
    schema = release.database_schema(args.database)
    checked = []
    def preflight(args, path, python, database):
        checked.append(path)
        if path == previous:
            raise RuntimeError("Legacy topology rejects candidate metadata")
        return {"before": schema, "after": schema, "guarded": True}
    def service(*command):
        if command[1] == "start" and current.resolve() == candidate:
            with closing(sqlite3.connect(args.database)) as conn, conn:
                conn.execute("UPDATE state SET revision=43")
    def verify(args, path):
        if path == candidate:
            raise RuntimeError("candidate failed")
        with closing(sqlite3.connect(args.database)) as conn:
            assert conn.execute("SELECT revision FROM state").fetchone()[0] == 42
    monkeypatch.setattr(release, "preflight", preflight)
    monkeypatch.setattr(release, "command", service)
    monkeypatch.setattr(release, "verify", verify)
    with pytest.raises(RuntimeError, match="candidate failed"):
        release.deploy(args)
    assert checked == [candidate, previous]
    saved, = args.backup_dir.glob("netmap-failed-candidate-*.sqlite")
    with closing(sqlite3.connect(saved)) as conn:
        assert conn.execute("SELECT revision FROM state").fetchone()[0] == 43


@pytest.mark.parametrize("body", ["{", "[]", "{}"])
def test_rollback_preserves_incompatible_topology(deployment, monkeypatch, body):
    from netmap.store import Store

    args, current, previous, candidate = deployment
    with closing(Store(args.database, clock=lambda: 100)):
        pass
    original = release.database_contents(args.database)
    schema = release.database_schema(args.database)
    started = []

    def preflight(args, path, python, database):
        release.database_contents(database)
        return {"before": schema, "after": schema, "guarded": True}

    def service(*command):
        if command[1] == "start":
            started.append(current.resolve())
            if started[-1] == candidate:
                with closing(sqlite3.connect(args.database)) as conn, conn:
                    conn.execute("UPDATE topology SET body=?", (body,))

    def verify(args, path):
        if path == candidate:
            raise RuntimeError("candidate failed")
        assert release.database_contents(args.database) == original

    monkeypatch.setattr(release, "preflight", preflight)
    monkeypatch.setattr(release, "command", service)
    monkeypatch.setattr(release, "verify", verify)
    with pytest.raises(RuntimeError, match="candidate failed"):
        release.deploy(args)
    assert started == [candidate, previous]
    saved, = args.backup_dir.glob("netmap-failed-candidate-*.sqlite")
    with closing(sqlite3.connect(saved)) as conn:
        assert conn.execute("SELECT body FROM topology").fetchone()[0] == body
    assert not Path(str(args.database) + ".deploying").exists()


def test_complete_database_summary_rejects_empty_and_single_map_archives(tmp_path):
    import sqlite3
    from contextlib import closing
    from netmap.model import Graph, Node
    from netmap.store import Store

    database = tmp_path / "fixture.sqlite"
    with closing(sqlite3.connect(database)) as conn:
        with pytest.raises(RuntimeError, match="complete Netmap database"):
            release.database_contents(database)
        conn.execute("CREATE TABLE map_data (version, map_id, graph)")
        with pytest.raises(RuntimeError, match="complete Netmap database"):
            release.database_contents(database)
        conn.execute("DROP TABLE map_data")
    with closing(Store(database, clock=lambda: 100)) as store:
        node = Node(id="one", name="One", x=1, y=1, addresses=["192.0.2.1"])
        store.save(Graph(nodes=[node]))
        store.result(node.addresses[0], "up", 101, 2)
    result = release.database_contents(database)
    assert (result["maps"], result["nodes"], result["history"]["count"]) == (1, 1, 1)
    assert result["statistics"]["count"] == 3 and result["statistics"]["last_at"] == 101
    assert "192.0.2.1" not in repr(result)
