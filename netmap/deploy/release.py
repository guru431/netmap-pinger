"""Install a pinned Git release for an existing systemd-managed Netmap Pinger."""

import argparse
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing
from pathlib import Path


def command(*args):
    return subprocess.check_output(args, timeout=90).strip()


def stage_release(root, sha):
    git = ("git", "--git-dir", str(root / "repository.git"))
    subprocess.run((*git, "fetch", "origin", "refs/heads/main:refs/remotes/origin/main"),
                   check=True, timeout=90)
    if command(*git, "cat-file", "-t", sha) != b"commit":
        raise RuntimeError("SHA does not identify a commit")
    command(*git, "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main")
    # Keep the tar stream intact. Its zero padding is part of the archive format.
    archive = subprocess.check_output((*git, "archive", sha), timeout=90)
    release = root / "releases" / sha
    release.parent.mkdir(exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        files = {Path(item.name): item for item in tree if item.isfile()}
        if not release.exists():
            with tempfile.TemporaryDirectory(dir=release.parent) as scratch:
                staged = Path(scratch) / sha
                staged.mkdir(mode=0o755)
                staged.chmod(0o755)
                tree.extractall(staged, filter="data")
                staged.rename(release)
        installed = {path.relative_to(release) for path in release.rglob("*") if path.is_file()}
        if release.is_symlink() or installed != files.keys() or any(
            (release / path).is_symlink()
            or (release / path).read_bytes() != tree.extractfile(item).read()
            for path, item in files.items()
        ):
            raise RuntimeError(f"Release files differ from Git: {release}")
    return release


def check_foreign_keys(connection):
    violation = connection.execute("PRAGMA foreign_key_check").fetchone()
    if violation:
        raise RuntimeError(f"SQLite foreign_key_check failed in table {violation[0]}")


def copy_database(database, destination):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=10)) as source:
        with closing(sqlite3.connect(destination, timeout=10)) as copy:
            source.backup(copy)
            if copy.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("SQLite copy failed quick_check")
            check_foreign_keys(copy)


def backup_database(database, backup_dir, label="before"):
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=backup_dir) as scratch:
        temporary = Path(scratch) / "netmap.sqlite"
        copy_database(database, temporary)
        temporary.chmod(0o600)
        backup = backup_dir / f"netmap-{label}-{time.time_ns()}.sqlite"
        temporary.rename(backup)
    print(f"Verified SQLite backup: {backup}", flush=True)
    return backup


def database_files(database):
    return [database.with_name(database.name + suffix) for suffix in ("", "-wal", "-shm", "-journal")]


def preserve_unreadable(database, backup_dir):
    with tempfile.TemporaryDirectory(dir=backup_dir) as scratch:
        staging = Path(scratch) / "candidate"
        staging.mkdir(mode=0o700)
        for file in database_files(database):
            if file.exists():
                preserved = staging / file.name
                shutil.copyfile(file, preserved)
                preserved.chmod(0o600)
        target = backup_dir / f"netmap-unreadable-candidate-{time.time_ns()}"
        staging.rename(target)
    return target


def restore_database(backup, database, permissions):
    with tempfile.TemporaryDirectory(dir=database.parent) as scratch:
        restored = Path(scratch) / database.name
        copy_database(backup, restored)
        if hasattr(os, "chown"):
            os.chown(restored, permissions.st_uid, permissions.st_gid)
        restored.chmod(stat.S_IMODE(permissions.st_mode))
        for sidecar in database_files(database)[1:]:
            sidecar.unlink(missing_ok=True)
        restored.replace(database)


def database_contents(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        tables = {name for (name,) in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        if "map_data" in tables or not {"topology", "probes"} <= tables:
            raise RuntimeError("Expected a complete Netmap database, including topology and probes")
        maps = {}
        for ident, revision, body in conn.execute("SELECT id, revision, body FROM topology ORDER BY id"):
            try:
                graph = json.loads(body)
            except (TypeError, ValueError, RecursionError) as exc:
                raise RuntimeError(f"Invalid topology JSON for map {ident}") from exc
            if not isinstance(graph, dict) or not all(isinstance(graph.get(key), list) for key in ("nodes", "edges")):
                raise RuntimeError(f"Invalid topology in Netmap database for map {ident}")
            maps[ident] = {"revision": revision, "nodes": len(graph["nodes"]), "edges": len(graph["edges"])}
        if 1 not in maps:
            raise RuntimeError("Complete Netmap database is missing its original map")
        summary = {"maps": len(maps), "nodes": sum(item["nodes"] for item in maps.values()),
                   "topologies": maps}
        for key, table, first, last in (
            ("history", "history", "started_at", "last_at"),
            ("statistics", "probe_statistics", "first_at", "last_at"),
        ):
            parts = {}
            if table in tables:
                columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                map_column = "map_id" if "map_id" in columns else "CAST(1 AS INTEGER)"
                for ident, count, start, end in conn.execute(
                        f"SELECT {map_column}, count(*), min({first}), max({last}) FROM {table} "
                        f"GROUP BY {map_column}"):
                    parts[ident] = {"count": count, "first_at": start, "last_at": end}
            summary[key] = {"count": sum(item["count"] for item in parts.values()),
                            "first_at": min((item["first_at"] for item in parts.values()), default=None),
                            "last_at": max((item["last_at"] for item in parts.values()), default=None),
                            "by_map": parts}
        return summary


def database_schema(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute("""SELECT type,name,tbl_name,sql FROM sqlite_schema
            WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type,name""").fetchall()
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    return hashlib.sha256(json.dumps([version, rows]).encode()).hexdigest()


PREFLIGHT = """
import importlib.metadata
import sqlite3
from contextlib import closing
from pathlib import Path
import sys

root, database = map(Path, sys.argv[1:])
sys.path.insert(0, str(root))
for line in (root / "netmap/requirements.txt").read_text().splitlines():
    required = line.partition("#")[0].strip()
    if not required:
        continue
    package, separator, version = required.partition("==")
    if not separator or importlib.metadata.version(package) != version:
        raise SystemExit(f"Candidate dependency is not installed at the required version: {required}")
from netmap import app
from netmap.store import Store
with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as source:
    names = {row[0] for row in source.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    if "map_data" in names or not {"topology", "probes"} <= names or not source.execute(
            "SELECT 1 FROM topology WHERE id=1").fetchone():
        raise SystemExit("Expected a complete Netmap database")
app.create_app(database)
with closing(Store(database)) as store:
    if hasattr(app, "Accounts"):
        app.Accounts(store.conn)
    for row in store.conn.execute("SELECT id FROM topology"):
        store.for_map(row[0]).graph()
print(getattr(app, "RELEASE_GUARD_SUFFIX", ""))
"""


def service_python(args, *, check_database=True):
    data = command("systemctl", "show", args.service, "--property=ExecStart", "--value").decode()
    match = re.search(r"path=([^ ;]+)\s*;", data)
    if not match:
        raise RuntimeError("Could not determine the service Python executable from ExecStart")
    if check_database:
        command_line = re.search(r"argv\[\]=(.*?)\s*;", data)
        argv = shlex.split(command_line[1]) if command_line else []
        databases = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "--db"]
        databases += [arg.removeprefix("--db=") for arg in argv if arg.startswith("--db=")]
        if len(databases) != 1 or not Path(databases[0]).is_absolute() or Path(databases[0]).resolve() != args.database:
            raise RuntimeError("The service must name the same absolute SQLite path in ExecStart --db")
    return Path(match[1])


def preflight(args, release, python, database):
    import grp
    import pwd

    user = command("systemctl", "show", args.service, "--property=User", "--value").decode()
    group = command("systemctl", "show", args.service, "--property=Group", "--value").decode()
    account = pwd.getpwnam(user or "root")
    gid = grp.getgrnam(group).gr_gid if group else account.pw_gid
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        copy = directory / "verify.sqlite"
        copy_database(database, copy)
        before = database_schema(copy)
        contents_before = database_contents(copy)
        # A read-only connection can create WAL sidecars under the release user.
        for file in database_files(copy):
            if file.exists():
                os.chown(file, account.pw_uid, gid)
        os.chown(directory, account.pw_uid, gid)
        suffix = command("runuser", "-u", account.pw_name, "-g", grp.getgrgid(gid).gr_name,
                         "--", str(python), "-I", "-B", "-c", PREFLIGHT, str(release), str(copy))
        with closing(sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True)) as checked:
            check_foreign_keys(checked)
        after = database_schema(copy)
        contents_after = database_contents(copy)
    differences = [key for key, value in contents_before.items() if contents_after[key] != value]
    return {"before": before, "after": after, "guarded": suffix == b".deploying",
            "contents": {"before": contents_before, "after": contents_after, "differences": differences}}


def activate(current, release):
    with tempfile.TemporaryDirectory(dir=current.parent) as scratch:
        link = Path(scratch) / "current"
        link.symlink_to(release, target_is_directory=True)
        link.replace(current)


def verify(args, release):
    curl = ("curl", "-fsS", "--max-time", "5", "--unix-socket", str(args.socket),
            "-H", f"Host: {args.host}")
    started = time.monotonic()
    startup_deadline = started + args.startup_timeout
    cycle_deadline = started + args.first_cycle_timeout
    progress_seen = False
    last_token = None
    last_progress = started
    last = "no health response"
    while time.monotonic() < cycle_deadline:
        try:
            health = json.loads(command(curl[0], "-sS", *curl[2:], "http://localhost/api/health"))
            if not isinstance(health, dict):
                raise ValueError("Invalid health response")
            last = health.get("status", "invalid health response")
            if health.get("ready") and health.get("last_completed") is not None:
                break
            if health.get("ready"):
                token = health.get("progress", health.get("last_progress"))
                if not progress_seen or (token is not None and token != last_token):
                    progress_seen = True
                    last_token = token
                    last_progress = time.monotonic()
            elif last in {"ping_error", "clock_error", "stalled"} and (progress_seen or last != "stalled"):
                raise RuntimeError(f"Collector failed first cycle: {last}")
        except (subprocess.CalledProcessError, ValueError):
            last = "no valid health response"
        if not progress_seen and time.monotonic() >= startup_deadline:
            raise RuntimeError(f"Collector did not start within {args.startup_timeout}s: {last}")
        if progress_seen and time.monotonic() - last_progress >= args.startup_timeout:
            raise RuntimeError(f"Collector stopped reporting progress: {last}")
        time.sleep(1)
    else:
        raise RuntimeError(f"Collector did not complete first cycle within {args.first_cycle_timeout}s: {last}")
    pid = command("systemctl", "show", args.service, "--property=MainPID", "--value").decode()
    if (Path("/proc") / pid / "cwd").resolve(strict=True) != release:
        raise RuntimeError("Service is running from a different directory")
    index = command(*curl, "http://localhost/")
    if index != (release / "netmap/static/index.html").read_bytes().strip():
        raise RuntimeError("Served page differs from the Git release")


def save_report(args, release, report):
    args.backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.backup_dir) as scratch:
        path = Path(scratch) / "report.json"
        path.write_text(json.dumps({"release": release.name, **report}, indent=2) + "\n", encoding="utf-8")
        path.chmod(0o600)
        target = args.backup_dir / f"netmap-release-{time.time_ns()}.json"
        path.rename(target)
    print(f"Release report: {target}", flush=True)


def deploy(args):
    current = args.root / "current"
    python = service_python(args)
    guard = Path(str(args.database) + ".deploying")
    if guard.exists():
        raise RuntimeError(f"Previous deployment is still guarded: {guard}. Check its report and recover the service.")
    release = stage_release(args.root, args.sha)
    previous = current.resolve(strict=True) if current.is_symlink() else None
    if previous == release and args.venv is None:
        verify(args, release)
        return
    if current.exists() and previous is None:
        raise RuntimeError("Refusing to replace a non-symlink current path")
    previous_python = python
    venv_link = args.root / "venv"
    previous_venv = None
    if args.venv is not None:
        if not venv_link.is_symlink() or python != venv_link / "bin/python":
            raise RuntimeError("--venv requires the service to use the root/venv symlink")
        previous_venv = venv_link.resolve(strict=True)
        if previous == release and args.venv == previous_venv:
            verify(args, release)
            return
        previous_python = previous_venv / "bin/python"
        python = args.venv / "bin/python"
    try:
        schema = preflight(args, release, python, args.database)
    except Exception as exc:
        save_report(args, release, {"result": "preflight_failed", "error": str(exc)})
        raise
    report = {"schema": schema, "result": "preflight_passed"}
    if schema.get("contents", {}).get("differences"):
        save_report(args, release, report | {"result": "database_contents_changed"})
        raise RuntimeError("Candidate migration changed map or measurement counts")
    incompatible = schema["before"] != schema["after"]
    if incompatible and previous is not None and not schema["guarded"]:
        save_report(args, release, report | {"result": "incompatible_without_guard"})
        raise RuntimeError("Candidate changes SQLite schema and cannot block edits during verification")

    socket_unit = args.socket_unit
    guard.touch(mode=0o644, exist_ok=False)
    backup = None
    changed = False
    stage = "stop_current"
    try:
        command("systemctl", "stop", args.service, socket_unit)
        stage = "backup_database"
        permissions = args.database.stat()
        backup = backup_database(args.database, args.backup_dir)
        report["backup"] = backup.name
        if database_schema(backup) != schema["before"]:
            raise RuntimeError("Database schema changed during release preparation")
        stage = "activate_candidate"
        if previous_venv is not None:
            activate(venv_link, args.venv)
        activate(current, release)
        changed = True
        stage = "start_candidate"
        command("systemctl", "start", socket_unit, args.service)
        stage = "verify_candidate"
        verify(args, release)
        report["result"] = "active"
    except BaseException as exc:
        report.update(result="rollback_failed", failed_stage=stage, error=str(exc) or type(exc).__name__)
        try:
            command("systemctl", "stop", args.service, socket_unit)
            if changed:
                try:
                    candidate_schema = database_schema(args.database)
                except (sqlite3.Error, OSError):
                    candidate_schema = None
                compatible = candidate_schema == schema["before"]
                if compatible and previous is not None:
                    try:
                        result = preflight(args, previous, previous_python, args.database)
                        compatible = result["before"] == result["after"]
                    except (OSError, sqlite3.Error, RuntimeError, subprocess.SubprocessError) as exc:
                        report["previous_preflight_error"] = str(exc)
                        compatible = False
                if not compatible:
                    if candidate_schema is None:
                        failed = preserve_unreadable(args.database, args.backup_dir)
                    else:
                        try:
                            failed = backup_database(args.database, args.backup_dir, label="failed-candidate")
                        except (sqlite3.Error, RuntimeError):
                            failed = preserve_unreadable(args.database, args.backup_dir)
                    report["candidate_backup"] = failed.name
                    restore_database(backup, args.database, permissions)
            if previous_venv is not None:
                activate(venv_link, previous_venv)
            if previous is None:
                if changed:
                    current.unlink()
                report.update(result="first_install_failed", service_state="stopped",
                              recovery="For a migration, restore the previous unit or drop-in and start the service.")
            else:
                activate(current, previous)
                command("systemctl", "start", socket_unit, args.service)
                verify(args, previous)
                report["result"] = "rolled_back"
        except BaseException as exc:
            report["rollback_error"] = str(exc)
            raise
        finally:
            if report["result"] in {"rolled_back", "first_install_failed"}:
                guard.unlink()
            save_report(args, release, report)
        raise
    else:
        guard.unlink()
        save_report(args, release, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha", help="Full SHA of a commit on origin/main")
    parser.add_argument("--root", type=Path, default=Path("/opt/netmap-pinger"))
    parser.add_argument("--service", default="netmap-pinger.service")
    parser.add_argument("--socket", type=Path, default=Path("/run/netmap-pinger.sock"))
    parser.add_argument("--socket-unit", default="netmap-pinger.socket")
    parser.add_argument("--host", required=True)
    parser.add_argument("--database", type=Path, default=Path("/var/lib/netmap-pinger/netmap.sqlite"))
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--venv", type=Path, help="Prepared version-specific virtual environment")
    parser.add_argument("--startup-timeout", type=int, default=60)
    parser.add_argument("--first-cycle-timeout", type=int, default=900)
    parser.add_argument("--rehearse", type=Path, metavar="BACKUP", help="Check a backup on a disposable copy")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Release installation and recovery rehearsal require Linux and systemd")
    import fcntl

    if not re.fullmatch(r"[0-9a-f]{40}", args.sha):
        parser.error("sha must be a full lowercase Git SHA")
    args.root = args.root.resolve(strict=True)
    if not 0 < args.startup_timeout <= args.first_cycle_timeout:
        parser.error("timeouts must be positive and first-cycle timeout must cover startup")
    if args.venv is not None:
        args.venv = args.venv.resolve(strict=True)
    with (args.root / ".release.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.rehearse:
            started = time.monotonic()
            release = stage_release(args.root, args.sha)
            python = args.venv / "bin/python" if args.venv else service_python(args, check_database=False)
            report = {"backup": args.rehearse.name, "result": "rehearsal_failed"}
            try:
                report["schema"] = preflight(args, release, python, args.rehearse.resolve(strict=True))
                if report["schema"].get("contents", {}).get("differences"):
                    raise RuntimeError("Restored maps or measurements differ after migration")
                report["result"] = "rehearsed"
            except Exception as exc:
                report["error"] = str(exc)
                raise
            finally:
                report["duration_seconds"] = time.monotonic() - started
                save_report(args, release, report)
            return
        args.database = args.database.resolve(strict=True)
        deploy(args)
    print(f"Release active: {args.sha}")


if __name__ == "__main__":
    main()
