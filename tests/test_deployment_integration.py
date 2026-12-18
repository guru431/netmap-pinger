"""Deployment checks on disposable files only. No system service or remotes."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netmap.deploy import release
from netmap.store import Store, writer_lock

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[1]


def test_real_preflight_migrates_disposable_database(tmp_path):
    path = tmp_path / "test.sqlite"
    with closing(Store(path, clock=lambda: 10)) as db:
        db.conn.execute("PRAGMA user_version=0")
    result = release.command(sys.executable, "-I", "-B", "-c", release.PREFLIGHT, str(ROOT), str(path))
    assert result == b".deploying"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] > 0
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_local_git_stage_and_validate_offline(tmp_path):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path, timeout=15).strip()

    git("init", "--initial-branch=main", "source")
    (tmp_path / "source" / "version").write_bytes(b"fixture")
    git("-C", "source", "add", "version")
    git("-C", "source", "-c", "user.email=fixture@example.org", "-c", "user.name=Test",
        "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
    sha = git("-C", "source", "rev-parse", "HEAD").decode()
    git("clone", "--bare", "source", "repository.git")
    staged = release.stage_release(tmp_path, sha)
    git("--git-dir", "repository.git", "remote", "set-url", "origin", str(tmp_path / "missing"))
    assert staged == release.stage_release(tmp_path, sha, offline=True)
    (staged / "version").write_bytes(b"changed")
    with pytest.raises(RuntimeError, match="differ"):
        release.stage_release(tmp_path, sha, offline=True)


def test_second_process_cannot_write_during_restore(tmp_path):
    path = tmp_path / "map.db"
    with writer_lock(path):
        result = subprocess.run([sys.executable, "-c",
                                 "import sys; from netmap.store import writer_lock; writer_lock(sys.argv[1]).__enter__()",
                                 str(path)], cwd=ROOT, timeout=15, capture_output=True)
    assert result.returncode != 0 and b"RuntimeError" in result.stderr
    with writer_lock(path):
        assert Path(str(path) + ".lock").is_file()


def test_wal_backup_is_standalone_and_schema_is_unchanged(tmp_path):
    database, archive = tmp_path / "live.db", tmp_path / "copy.db"
    with closing(Store(database, clock=lambda: 100)):
        pass
    database.chmod(0o600)
    release.copy_database(database, archive)
    assert release.database_schema(archive) == release.database_schema(database)
    with release.read_database(archive) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
    assert not any(file.exists() for file in release.database_files(archive)[1:])
    if os.name == "posix":
        for path in release.database_files(database)[1:]:
            if path.exists():
                assert path.stat().st_uid == database.stat().st_uid
                assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform != "linux", reason="Linux permissions, symbolic links and fcntl")
def test_linux_deployment_paths_rehearsal_and_activation(tmp_path, monkeypatch):
    live = tmp_path / "data" / "map.db"
    backup_dir = tmp_path / "backups"
    with closing(Store(live, clock=lambda: 1)):
        pass
    with pytest.raises(RuntimeError, match="outside"):
        release.check_backup_dir(live, live.parent / "backups")
    release.check_backup_dir(live, backup_dir)
    backup_dir.chmod(0o755)
    with pytest.raises(RuntimeError, match="0700"):
        release.check_backup_dir(live, backup_dir)
    backup_dir.chmod(0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(live)
    with pytest.raises(RuntimeError, match="regular"):
        release.copy_database(alias, tmp_path / "bad")
    backup = release.backup_database(live, backup_dir)
    backup.chmod(0o400)
    sha = "a" * 40
    candidate = tmp_path / "releases" / sha
    candidate.mkdir(parents=True)
    current = tmp_path / "current"
    release.activate(current, candidate)
    assert current.resolve() == candidate
    monkeypatch.setattr(release, "stage_release", lambda root, ident, offline: candidate if offline else None)
    monkeypatch.setattr(release, "service_python", lambda *args, **kwargs: Path(sys.executable))

    def preflight(args, folder, python, path):
        assert folder == candidate and path == backup and python == Path(sys.executable)
        return {"guarded": True, "contents": {"differences": []}}

    monkeypatch.setattr(release, "preflight", preflight)
    monkeypatch.setattr(sys, "argv", ["release", sha, "--offline", "--host", "localhost",
                                    "--root", str(tmp_path), "--database", str(live),
                                    "--backup-dir", str(backup_dir), "--rehearse", str(backup)])
    release.main()
    assert json.loads(next(backup_dir.glob("*.json")).read_text())["result"] == "rehearsed"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux release and venv symlinks")
def test_linux_rollback_switches_both_links_and_preserves_failed_copy(tmp_path, monkeypatch):
    release_dir = tmp_path / "releases"
    previous, candidate, older = [release_dir / (c * 40) for c in "abc"]
    old_env, new_env = tmp_path / "old-env", tmp_path / "new-env"
    for folder in (older, previous, candidate, old_env, new_env):
        folder.mkdir(parents=True)
    current, venv = tmp_path / "current", tmp_path / "venv"
    release.activate(current, previous)
    release.activate(venv, old_env)
    db = tmp_path / "data" / "map.sqlite"
    with closing(Store(db, clock=lambda: 1)):
        pass
    schema = release.database_schema(db)
    args = SimpleNamespace(root=tmp_path, database=db, backup_dir=tmp_path / "backups", sha=candidate.name,
                           offline=True, service="test.service", socket_unit="test.socket", venv=new_env,
                           keep_backups=1, keep_releases=1)
    monkeypatch.setattr(release, "command", lambda *argv: b"")
    monkeypatch.setattr(release, "service_python", lambda args: venv / "bin/python")
    monkeypatch.setattr(release, "stage_release", lambda *_: candidate)
    monkeypatch.setattr(release, "preflight", lambda *_: {"before": schema, "after": schema, "guarded": True})

    def verify(args, path):
        assert current.resolve() == path
        if path == candidate:
            assert venv.resolve() == new_env
            raise RuntimeError("rejected")
        assert venv.resolve() == old_env

    monkeypatch.setattr(release, "verify", verify)
    with pytest.raises(RuntimeError, match="rejected"):
        release.deploy(args)
    assert current.resolve() == previous and venv.resolve() == old_env
    saved = args.backup_dir / "netmap-failed-candidate-1.sqlite"
    saved.touch()
    release.rotate(args, candidate, previous)
    assert saved.is_file() and previous.is_dir() and candidate.is_dir()
