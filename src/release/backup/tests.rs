use super::*;
use tempfile::TempDir;

fn database(path: &Path, revision: i64) -> Result<()> {
    let db = Connection::open(path)?;
    db.execute_batch("CREATE TABLE state (revision INTEGER)")?;
    db.execute("INSERT INTO state VALUES (?)", [revision])?;
    Ok(())
}

fn revision(path: &Path) -> Result<i64> {
    with_database(path, |db| {
        Ok(db.query_row("SELECT revision FROM state", [], |r| r.get(0))?)
    })
}

fn fixture() -> Result<(TempDir, PathBuf, Options)> {
    let temp = tempfile::tempdir()?;
    let live = temp.path().join("data/live.sqlite");
    fs::create_dir(live.parent().unwrap())?;
    database(&live, 42)?;
    let mut options = Options {
        backup_dir: temp.path().join("backup #100%"),
        backup_archive: None,
        backup_mount: None,
        backup_passphrase_file: None,
        keep_backups: 2,
    };
    options.prepare(&live)?;
    Ok((temp, live, options))
}

#[test]
fn live_wal_backup_is_standalone_and_rehearsal_is_disposable() -> Result<()> {
    let (_temp, live, options) = fixture()?;
    let db = Connection::open(&live)?;
    db.execute_batch("PRAGMA journal_mode=WAL; UPDATE state SET revision=43")?;
    assert!(files(&live)[1].metadata()?.len() > 0);
    let snapshot = options.save(&live, "before", 7)?;
    assert!(options.save(&live, "before", 7).is_err());
    db.execute_batch("UPDATE state SET revision=44")?;
    drop(db);
    let before = fs::read(&snapshot)?;
    let scratch = options.rehearse(&snapshot, |path| {
        let db = Connection::open(path)?;
        assert_eq!(
            db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?,
            "delete"
        );
        assert_eq!(revision(path)?, 43);
        db.execute_batch("UPDATE state SET revision=45")?;
        Ok(path.to_owned())
    })?;
    assert!(!scratch.exists());
    assert_eq!(fs::read(&snapshot)?, before);
    assert!(files(&snapshot)[1..].iter().all(|f| !f.exists()));
    assert_eq!(revision(&live)?, 44);
    let permissions = live.metadata()?;
    restore(&snapshot, &live, &permissions)?;
    assert_eq!(revision(&live)?, 43);
    assert_eq!(live.metadata()?.permissions(), permissions.permissions());
    Ok(())
}

#[test]
fn rehearsal_recovers_a_saved_wal_without_touching_the_source() -> Result<()> {
    let (temp, live, options) = fixture()?;
    let db = Connection::open(&live)?;
    db.execute_batch("PRAGMA journal_mode=WAL; UPDATE state SET revision=52")?;
    let snapshot = temp.path().join("offline.sqlite");
    let [_, wal, shm, journal] = files(&snapshot);
    let saved_wal = fs::read(&files(&live)[1])?;
    let saved_main = fs::read(&live)?;
    fs::write(&snapshot, &saved_main)?;
    fs::write(&wal, &saved_wal)?;
    drop(db);
    assert_eq!(options.rehearse(&snapshot, revision)?, 52);
    assert_eq!(fs::read(&snapshot)?, saved_main);
    assert_eq!(fs::read(wal)?, saved_wal);
    assert!(!shm.exists());
    fs::write(journal, b"transaction")?;
    assert!(options.rehearse(&snapshot, revision).is_err());
    Ok(())
}

#[test]
fn invalid_candidate_is_preserved_with_sidecars_before_restore() -> Result<()> {
    let (_temp, live, options) = fixture()?;
    let snapshot = options.save(&live, "before", 8)?;
    let permissions = live.metadata()?;
    for (i, path) in files(&live).iter().enumerate() {
        fs::write(path, [i as u8; 128])?;
    }
    let failed = options.preserve_at(&live, 9)?;
    restore(&snapshot, &live, &permissions)?;
    for (i, path) in files(&live).iter().enumerate() {
        let copy = failed.join(path.file_name().unwrap());
        assert_eq!(fs::read(copy)?, [i as u8; 128]);
        assert_eq!(path.exists(), i == 0);
    }
    assert_eq!(revision(&live)?, 42);
    Ok(())
}

#[test]
fn incomplete_backups_cannot_replace_the_database_or_be_published() -> Result<()> {
    let (_temp, live, options) = fixture()?;
    let backup = options.save(&live, "before", 9)?;
    fs::write(&files(&backup)[1], b"pending")?;
    assert!(restore(&backup, &live, &live.metadata()?).is_err());
    assert!(options.rehearse(&backup, |_| Ok(())).is_err());
    assert_eq!(revision(&live)?, 42);
    Connection::open(&live)?.execute_batch(
        "PRAGMA foreign_keys=OFF;
         CREATE TABLE parent (id INTEGER PRIMARY KEY);
         CREATE TABLE child (parent_id INTEGER REFERENCES parent(id));
         INSERT INTO child VALUES (1)",
    )?;
    let err = options.save(&live, "before", 10).unwrap_err();
    assert!(err.to_string().contains("foreign_key_check"));
    assert_eq!(snapshots(&options.backup_dir, ".sqlite")?, [backup]);
    Ok(())
}

#[test]
fn retention_verifies_survivors_and_ignores_unrelated_files() -> Result<()> {
    let (_temp, _live, options) = fixture()?;
    let dir = &options.backup_dir;
    for n in [9, 10, 11] {
        database(&dir.join(format!("netmap-before-{n}.sqlite")), n)?;
    }
    let unrelated = [
        "netmap-failed-candidate-8.sqlite",
        "manual.sqlite",
        "netmap-before-+1.sqlite",
    ];
    for file in unrelated {
        fs::write(dir.join(file), b"manual")?;
    }
    fs::create_dir(dir.join("netmap-before-14.sqlite"))?;
    let old = dir.join("netmap-before-9.sqlite");
    let sidecar = &files(&old)[1];
    fs::write(sidecar, b"")?;
    let bad = dir.join("netmap-before-12.sqlite");
    fs::write(&bad, b"")?;
    assert!(options.rotate(|| Ok(())).is_err());
    assert!(old.exists() && sidecar.exists());
    fs::remove_file(bad)?;
    let started = std::cell::Cell::new(false);
    let cancelled = options.rotate(|| {
        ensure!(
            !started.replace(true),
            "Interrupted after verifying retained backups"
        );
        Ok(())
    });
    assert!(cancelled.is_err() && old.exists() && sidecar.exists());
    options.rotate(|| Ok(()))?;
    assert!(!old.exists() && !sidecar.exists());
    let retained = snapshots(dir, ".sqlite")?;
    assert_eq!(retained.len(), 2);
    assert_eq!((revision(&retained[0])?, revision(&retained[1])?), (11, 10));
    for file in unrelated {
        assert_eq!(fs::read(dir.join(file))?, b"manual");
    }
    Ok(())
}

#[test]
fn archive_never_removes_the_source_after_a_bad_round_trip_or_unmount() -> Result<()> {
    let (temp, _live, options) = fixture()?;
    let remote = temp.path().join("remote");
    private_directory(&remote)?;
    for n in 1..=3 {
        database(
            &options.backup_dir.join(format!("netmap-before-{n}.sqlite")),
            n,
        )?;
    }
    // Simulate a remote read returning an older, still structurally valid snapshot.
    let err = options
        .transfer(
            &remote,
            || Ok(()),
            |source, target, decrypt| {
                if decrypt && source.ends_with("netmap-before-3.sqlite.gpg") {
                    copy_file(&remote.join("netmap-before-2.sqlite.gpg"), target)
                } else {
                    copy_file(source, target)
                }
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("round trip changed"));
    let pending = options.backup_dir.join("netmap-before-3.sqlite");
    assert_eq!(
        snapshots(&options.backup_dir, ".sqlite")?,
        std::slice::from_ref(&pending)
    );
    let first = remote.join("netmap-before-1.sqlite.gpg");
    let second = remote.join("netmap-before-2.sqlite.gpg");
    let transfer = |source: &Path, target: &Path, _: bool| copy_file(source, target);
    assert!(
        options
            .transfer(&remote, || anyhow::bail!("unmounted"), transfer)
            .is_err()
    );
    assert_eq!(
        snapshots(&remote, ".sqlite.gpg")?,
        [second.clone(), first.clone()]
    );
    assert!(pending.is_file());
    fs::write(&second, b"damaged")?;
    assert!(options.transfer(&remote, || Ok(()), transfer).is_err());
    assert!(first.is_file() && pending.is_file());
    fs::remove_file(&second)?;
    database(&second, 2)?;
    options.transfer(&remote, || Ok(()), transfer)?;
    assert!(snapshots(&options.backup_dir, ".sqlite")?.is_empty());
    assert_eq!(
        snapshots(&remote, ".sqlite.gpg")?,
        [remote.join("netmap-before-3.sqlite.gpg"), second]
    );
    Ok(())
}

#[test]
fn backup_destination_must_be_separate() -> Result<()> {
    let (_temp, live, mut options) = fixture()?;
    options.backup_dir = live.parent().unwrap().join("backup");
    assert!(options.prepare(&live).is_err());
    assert!(!options.backup_dir.exists());
    Ok(())
}

#[test]
fn archive_paths_and_retention_are_checked_before_transfer() -> Result<()> {
    let (temp, live, mut options) = fixture()?;
    let mount = temp.path().join("mount");
    options.backup_archive = Some(temp.path().join("outside"));
    options.backup_mount = Some(mount.clone());
    let error = options.prepare(&live).unwrap_err();
    assert!(error.to_string().contains("subdirectory"));
    options.backup_archive = Some(mount.join("archive"));
    options.keep_backups = 0;
    let error = options.prepare(&live).unwrap_err();
    assert!(error.to_string().contains("--keep-backups"));
    options.keep_backups = 2;
    options.backup_dir = mount.join("staging");
    let error = options.prepare(&live).unwrap_err();
    assert!(error.to_string().contains("local storage"));
    assert!(!mount.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_permissive_staging_links_and_sidecar_aliases() -> Result<()> {
    let (temp, live, mut options) = fixture()?;
    fs::set_permissions(&options.backup_dir, fs::Permissions::from_mode(0o755))?;
    assert!(options.prepare(&live).is_err());
    let alias = temp.path().join("alias");
    std::os::unix::fs::symlink(live.parent().unwrap(), &alias)?;
    assert!(check_files(&alias.join("live.sqlite")).is_err());
    let secret = temp.path().join("secret");
    fs::write(&secret, b"private")?;
    fs::hard_link(&secret, &files(&live)[1])?;
    assert!(check_files(&live).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_failure_still_repairs_wal_permissions() -> Result<()> {
    let (_temp, live, _options) = fixture()?;
    fs::set_permissions(&live, fs::Permissions::from_mode(0o600))?;
    let sidecar = &files(&live)[1];
    let result: Result<()> = with_database(&live, |_| {
        fs::write(sidecar, b"")?;
        fs::set_permissions(sidecar, fs::Permissions::from_mode(0o644))?;
        anyhow::bail!("read failed")
    });
    assert_eq!(result.unwrap_err().to_string(), "read failed");
    assert_eq!(sidecar.metadata()?.mode() & 0o777, 0o600);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires GnuPG on Linux"]
fn gpg_round_trip_uses_a_disposable_home_and_local_sqlite_copy() -> Result<()> {
    let (temp, live, mut options) = fixture()?;
    let key = temp.path().join("passphrase");
    fs::write(&key, b"test-only passphrase\n")?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o400))?;
    options.backup_passphrase_file = Some(key.clone());
    let backup = options.save(&live, "before", 11)?;
    let encrypted = temp.path().join("backup.sqlite.gpg");
    archive::gpg(&backup, &encrypted, &key, false)?;
    assert_ne!(fs::read(&backup)?, fs::read(&encrypted)?);
    assert_eq!(options.rehearse(&encrypted, revision)?, 42);
    assert_eq!(fs::read_dir(&options.backup_dir)?.count(), 1);
    Ok(())
}
