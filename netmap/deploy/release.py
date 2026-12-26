"""Install a pinned Git release for an existing systemd-managed Netmap Pinger."""

import argparse
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import socket
import stat
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path


DEFAULT_BACKUP_RETENTION = 2


def command(*args):
    return subprocess.check_output(args, timeout=90).strip()


def stage_release(root, sha, offline=False):
    git = ("git", "--git-dir", str(root / "repository.git"))
    if not offline:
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


def check_files(database):
    if any(parent.is_symlink() for parent in database.parents):
        raise RuntimeError(f"SQLite directory cannot be a symlink: {database.parent}")
    for path in database_files(database):
        if path.is_symlink() or path.exists() and not path.is_file():
            raise RuntimeError(f"Expected a regular SQLite file: {path}")


def check_backup_dir(database, directory):
    if any(p.is_symlink() for p in (directory, *directory.parents)):
        raise RuntimeError("Backup directory cannot be a symlink")
    if directory.resolve().is_relative_to(database.parent.resolve()):
        raise RuntimeError("Backups must be outside the service data directory")
    ensure_private_directory(directory)


def ensure_private_directory(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = directory.stat()
    if os.name == "posix" and (metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise RuntimeError("Expected private backup directory owned by the release user (0700)")


@contextmanager
def read_database(database):
    check_files(database)
    permissions = database.stat()
    try:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=10)) as conn:
            conn.execute("PRAGMA trusted_schema=OFF")
            yield conn
    finally:
        # Even mode=ro can create WAL files. Fix them before any start, including rollback.
        if os.name == "posix":
            for path in database_files(database)[1:]:
                try:
                    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except FileNotFoundError:
                    continue
                try:
                    metadata = os.fstat(descriptor)
                    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                        raise RuntimeError(f"Invalid SQLite sidecar: {path}")
                    if (metadata.st_uid, metadata.st_gid) != (permissions.st_uid, permissions.st_gid):
                        os.fchown(descriptor, permissions.st_uid, permissions.st_gid)
                    if stat.S_IMODE(metadata.st_mode) != stat.S_IMODE(permissions.st_mode):
                        os.fchmod(descriptor, stat.S_IMODE(permissions.st_mode))
                finally:
                    os.close(descriptor)


def copy_database(database, destination):
    check_files(destination)
    with read_database(database) as source:
        with closing(sqlite3.connect(destination, timeout=10)) as copy:
            copy.execute("PRAGMA trusted_schema=OFF")
            source.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE")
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
    check_files(database)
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
    check_files(database)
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
    with read_database(database) as conn:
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
    with read_database(database) as conn:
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
    source.execute("PRAGMA trusted_schema=OFF")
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


def check_environment(args, gid):
    for name in ("git", "runuser", "ping", "stdbuf", "traceroute"):
        if not shutil.which(name):
            raise RuntimeError(f"Missing executable: {name}")
    low, high = map(int, Path("/proc/sys/net/ipv4/ping_group_range").read_text().split())
    if not low <= gid <= high:
        raise RuntimeError("Service GID outside ping_group_range")
    env = {}
    if args.env_file.exists():
        for line in args.env_file.read_text().splitlines():
            key, _, value = line.partition("=")
            if key.strip().startswith("NETMAP_"):
                env[key.strip()] = value.strip().strip("'").strip('"')
    if not 1 <= int(env.get("NETMAP_SMTP_PORT", "587")) <= 65535:
        raise RuntimeError("Invalid NETMAP_SMTP_PORT")
    if env.get("NETMAP_SMTP_TLS", "starttls") not in {"ssl", "starttls"}:
        raise RuntimeError("Invalid NETMAP_SMTP_TLS")
    if env.get("NETMAP_SMTP_LOCAL") == "1" and env.get("NETMAP_SMTP_HOST") not in {"localhost", "::1", "127.0.0.1"}:
        raise RuntimeError("Invalid local relay")
    for key in ("NETMAP_HISTORY_RETENTION_DAYS", "NETMAP_AUDIT_RETENTION_DAYS"):
        if int(env.get(key, 0)) < 0:
            raise RuntimeError(f"Invalid {key}")
    if env.get("NETMAP_TIMEZONE"):
        from zoneinfo import ZoneInfo
        ZoneInfo(env["NETMAP_TIMEZONE"])


def preflight(args, release, python, database):
    import grp
    import pwd

    user = command("systemctl", "show", args.service, "--property=User", "--value").decode()
    group = command("systemctl", "show", args.service, "--property=Group", "--value").decode()
    account = pwd.getpwnam(user or "root")
    gid = grp.getgrnam(group).gr_gid if group else account.pw_gid
    check_environment(args, gid)
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch)
        copy = directory / "verify.sqlite"
        if args.rehearse:
            staged = directory / "archive.sqlite"
            check_files(database)
            for original, dest in zip(database_files(database)[:2], database_files(staged)):
                if original.exists():
                    shutil.copyfile(original, dest)
            database = staged
        copy_database(database, copy)
        before = database_schema(copy)
        contents_before = database_contents(copy)
        # A read-only connection can create WAL sidecars under the release user.
        for file in database_files(copy):
            if file.exists():
                os.chown(file, account.pw_uid, gid)
        os.chown(directory, account.pw_uid, gid)
        if args.wheels:
            lock = release / "netmap/deploy/linux-cp312.lock"
            prefix = ("runuser", "-u", account.pw_name, "-g", grp.getgrgid(gid).gr_name, "--", str(python), "-I")
            command(*prefix, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--no-index",
                    "--find-links", str(args.wheels), "--only-binary=:all:", "--require-hashes", "-r", str(lock))
            command(*prefix, "-c", "import importlib.metadata as m,sys; "
                    "sys.exit(any(m.version(n)!=v for n,v in (p.split('==') for p in sys.argv[1:])))",
                    *(line.split()[0] for line in lock.read_text().splitlines() if line and not line.startswith("#")))
        suffix = command("runuser", "-u", account.pw_name, "-g", grp.getgrgid(gid).gr_name,
                         "--", str(python), "-I", "-B", "-c", PREFLIGHT, str(release), str(copy))
        with read_database(copy) as checked:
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


def request_socket(args, path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(str(args.socket))
        with closing(http.client.HTTPConnection(args.host, timeout=5)) as client:
            client.sock = sock
            client.request("GET", path, headers={"Host": args.host})
            response = client.getresponse()
            if response.status != 200 and not (path == "/api/health" and response.status == 503):
                raise RuntimeError(f"Unexpected response {response.status} for {path}")
            return response.read(2 * 1024 * 1024).strip()


def verify(args, release):
    started = time.monotonic()
    startup_deadline = started + args.startup_timeout
    cycle_deadline = started + args.first_cycle_timeout
    progress_seen = False
    last_token = None
    last_progress = started
    last = "no health response"
    while time.monotonic() < cycle_deadline:
        try:
            health = json.loads(request_socket(args, "/api/health"))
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
        except (OSError, http.client.HTTPException, ValueError):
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
    index = request_socket(args, "/")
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


def snapshots(directory, suffix=""):
    pattern = re.compile(r"netmap-before-([0-9]+)\.sqlite" + re.escape(suffix))
    files = []
    for path in directory.iterdir():
        match = pattern.fullmatch(path.name)
        if match and not path.is_symlink() and path.is_file():
            files.append((int(match[1]), path))
    return [path for _, path in sorted(files, reverse=True)]


def check_passphrase(path):
    if path is None or not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
        raise RuntimeError("Expected an absolute passphrase file path without symlinks")
    metadata = path.stat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) not in {0o400, 0o600} or not metadata.st_size):
        raise RuntimeError("Expected a nonempty passphrase file owned by the release user (0400 or 0600)")
    if not (shutil.which("gpg") and shutil.which("gpgconf")):
        raise RuntimeError("GnuPG is required for encrypted backup archives")


def gpg_file(source, target, passphrase, workdir, *, decrypt=False):
    with tempfile.TemporaryDirectory(dir=workdir) as home:
        operation = ("--decrypt",) if decrypt else ("--cipher-algo", "AES256", "--symmetric")
        try:
            subprocess.run(("gpg", "--no-options", "--homedir", home, "--batch", "--no-tty", "--quiet",
                            "--pinentry-mode", "loopback", "--no-symkey-cache", "--passphrase-file",
                            str(passphrase), "--output", str(target), *operation, str(source)),
                           check=True, timeout=300, stdin=subprocess.DEVNULL)
        finally:
            subprocess.run(("gpgconf", "--homedir", home, "--kill", "gpg-agent"), timeout=10)


def file_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").digest()


def verify_snapshot(path):
    check_files(path)
    _, wal, _, journal = database_files(path)
    if any(sidecar.exists() and sidecar.stat().st_size for sidecar in (wal, journal)):
        raise RuntimeError(f"Expected a standalone SQLite snapshot: {path}")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise RuntimeError(f"SQLite snapshot failed quick_check: {path}")
        check_foreign_keys(conn)


def remove_snapshot(path):
    check_files(path)
    for file in database_files(path):
        file.unlink(missing_ok=True)


def mounted_archive(args):
    mount = args.backup_mount
    archive = args.backup_archive
    if (not archive.is_absolute() or not mount.is_absolute() or not archive.is_relative_to(mount)
            or mount == archive or ".." in archive.parts
            or any(p.is_symlink() for p in (archive, *archive.parents))):
        raise RuntimeError("Backup archive must be a subdirectory of the specified mount without symlinks")
    if not mount.is_mount():
        raise RuntimeError(f"Backup filesystem is not mounted: {mount}")
    if args.backup_dir.stat().st_dev == mount.stat().st_dev:
        raise RuntimeError("SQLite backup staging must be on a separate local filesystem")
    ensure_private_directory(archive)
    return archive


def archive_snapshots(args):
    archive = mounted_archive(args)
    for backup in reversed(snapshots(args.backup_dir)):
        verify_snapshot(backup)
        target = archive / (backup.name + ".gpg")
        with tempfile.TemporaryDirectory(dir=args.backup_dir) as local, tempfile.TemporaryDirectory(dir=archive) as remote:
            local, remote = Path(local), Path(remote)
            encrypted, staged = local / target.name, remote / target.name
            gpg_file(backup, encrypted, args.backup_passphrase_file, local)
            shutil.copyfile(encrypted, staged)
            with staged.open("rb+") as uploaded:
                os.fsync(uploaded.fileno())
            restored = local / backup.name
            gpg_file(staged, restored, args.backup_passphrase_file, local, decrypt=True)
            verify_snapshot(restored)
            if file_digest(backup) != file_digest(restored):
                raise RuntimeError(f"Backup archive round trip changed {backup.name}")
            if not args.backup_mount.is_mount():
                raise RuntimeError(f"Backup filesystem was unmounted: {args.backup_mount}")
            staged.replace(target)
            published = snapshots(archive, ".gpg")
            expired = published[args.keep_backups:]
            if expired:
                restored.unlink()
                for retained in published[:args.keep_backups]:
                    if retained != target:
                        gpg_file(retained, restored, args.backup_passphrase_file, local, decrypt=True)
                        verify_snapshot(restored)
                        restored.unlink()
                for old in expired:
                    old.unlink()
        print(f"Verified encrypted backup: {target}", flush=True)
        remove_snapshot(backup)


def rotate_backups(args):
    if getattr(args, "backup_archive", None) is not None:
        archive_snapshots(args)
    elif args.keep_backups:
        files = snapshots(args.backup_dir)
        if len(files) > args.keep_backups:
            for retained in files[:args.keep_backups]:
                verify_snapshot(retained)
            for old in files[args.keep_backups:]:
                remove_snapshot(old)


def rotate(args, release, previous):
    rotate_backups(args)
    if args.keep_releases:
        releases = args.root / "releases"
        directories = sorted((p for p in releases.iterdir() if re.fullmatch("[0-9a-f]{40}", p.name)
                              and p.is_dir() and not p.is_symlink()), key=lambda p: p.stat().st_mtime_ns, reverse=True)
        protected = {release, previous, (args.root / "current").resolve(strict=True)}
        for old in directories[args.keep_releases:]:
            if old.resolve(strict=True).parent == releases.resolve(strict=True) and old.resolve() not in protected:
                shutil.rmtree(old)


def deploy(args):
    check_files(args.database)
    check_backup_dir(args.database, args.backup_dir)
    current = args.root / "current"
    python = service_python(args)
    guard = Path(str(args.database) + ".deploying")
    if guard.exists():
        raise RuntimeError(f"Previous deployment is still guarded: {guard}. Check its report and recover the service.")
    release = stage_release(args.root, args.sha, args.offline)
    previous = current.resolve(strict=True) if current.is_symlink() else None
    if previous == release and args.venv is None:
        verify(args, release)
        rotate_backups(args)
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
            rotate_backups(args)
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
        rotate(args, release, previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha", nargs="?", help="Full SHA of a commit on origin/main")
    parser.add_argument("--root", type=Path, default=Path("/opt/netmap-pinger"))
    parser.add_argument("--service", default="netmap-pinger.service")
    parser.add_argument("--socket", type=Path, default=Path("/run/netmap-pinger.sock"))
    parser.add_argument("--socket-unit", default="netmap-pinger.socket")
    parser.add_argument("--host", help="HTTP Host for the systemd service")
    parser.add_argument("--database", type=Path, default=Path("/var/lib/netmap-pinger/netmap.sqlite"))
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--backup-archive", type=Path, help="Mounted directory for encrypted SQLite snapshots")
    parser.add_argument("--backup-mount", type=Path, help="Required mount point containing the backup archive")
    parser.add_argument("--backup-passphrase-file", type=Path, help="Private GnuPG passphrase file")
    parser.add_argument("--archive-only", action="store_true", help="Archive pending snapshots without updating the service")
    parser.add_argument("--venv", type=Path, help="Prepared version-specific virtual environment")
    parser.add_argument("--startup-timeout", type=int, default=60)
    parser.add_argument("--first-cycle-timeout", type=int, default=900)
    parser.add_argument("--rehearse", type=Path, metavar="BACKUP", help="Check a backup on a disposable copy")
    parser.add_argument("--offline", action="store_true", help="Use the local origin/main ref")
    parser.add_argument("--env-file", type=Path, default=Path("/etc/netmap-pinger/netmap-pinger.env"))
    parser.add_argument("--wheels", type=Path, help="Verify Linux CPython 3.12 wheels against the hashed lockfile")
    parser.add_argument("--keep-backups", type=int, default=DEFAULT_BACKUP_RETENTION)
    parser.add_argument("--keep-releases", type=int, default=0)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Release installation and recovery rehearsal require Linux and systemd")
    import fcntl

    if not args.archive_only and (not re.fullmatch(r"[0-9a-f]{40}", args.sha or "") or not args.host):
        parser.error("a full lowercase Git SHA and --host are required for deployment or rehearsal")
    args.root = args.root.resolve(strict=True)
    if not 0 < args.startup_timeout <= args.first_cycle_timeout:
        parser.error("timeouts must be positive and first-cycle timeout must cover startup")
    if min(args.keep_backups, args.keep_releases) < 0:
        parser.error("Retention counts must be non-negative")
    if args.archive_only and (args.backup_archive is None or args.rehearse):
        parser.error("--archive-only requires --backup-archive and cannot be combined with --rehearse")
    if args.backup_archive is not None:
        if args.backup_mount is None or not 1 <= args.keep_backups <= DEFAULT_BACKUP_RETENTION:
            parser.error("--backup-archive requires --backup-mount and a retention count of 1 or 2")
        check_passphrase(args.backup_passphrase_file)
        if any(path.resolve().is_relative_to(args.backup_mount.resolve())
               for path in (args.backup_dir, args.backup_passphrase_file)):
            parser.error("SQLite staging and the passphrase file must be on local storage")
    check_files(args.database)
    if args.rehearse:
        check_files(args.rehearse)
    check_backup_dir(args.database, args.backup_dir)
    args.backup_dir = args.backup_dir.resolve(strict=True)
    if args.venv is not None:
        args.venv = args.venv.resolve(strict=True)
    with (args.root / ".release.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.archive_only:
            if Path(str(args.database) + ".deploying").exists():
                raise RuntimeError("Finish deployment recovery before archiving its rollback snapshot")
            archive_snapshots(args)
            return
        if args.rehearse:
            started = time.monotonic()
            release = stage_release(args.root, args.sha, args.offline)
            python = args.venv / "bin/python" if args.venv else service_python(args, check_database=False)
            report = {"backup": args.rehearse.name, "result": "rehearsal_failed"}
            try:
                backup = args.rehearse.resolve(strict=True)
                if backup.suffix == ".gpg":
                    check_passphrase(args.backup_passphrase_file)
                    with tempfile.TemporaryDirectory(dir=args.backup_dir) as scratch:
                        restored = Path(scratch) / "restored.sqlite"
                        gpg_file(backup, restored, args.backup_passphrase_file, restored.parent, decrypt=True)
                        verify_snapshot(restored)
                        report["schema"] = preflight(args, release, python, restored)
                else:
                    report["schema"] = preflight(args, release, python, backup)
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
