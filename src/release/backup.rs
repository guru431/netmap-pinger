//! Private, verified rollback snapshots and the optional encrypted archive.
use crate::{rehearse, store};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod archive;
#[cfg(test)]
mod tests;

#[derive(clap::Args, Debug)]
pub(super) struct Options {
    /// Local, private staging directory outside the service data directory.
    #[arg(long)]
    pub(super) backup_dir: PathBuf,
    /// Private directory on a separate mounted volume for encrypted snapshots.
    #[arg(long, requires_all = ["backup_mount", "backup_passphrase_file"])]
    pub(super) backup_archive: Option<PathBuf>,
    #[arg(long, requires = "backup_archive")]
    pub(super) backup_mount: Option<PathBuf>,
    /// Absolute path of the local GnuPG passphrase file (0400 or 0600).
    #[arg(long)]
    pub(super) backup_passphrase_file: Option<PathBuf>,
    /// Keep N snapshots (0 disables local rotation, encrypted archives require 1 or 2).
    #[arg(long, default_value_t = 2)]
    pub(super) keep_backups: usize,
}

pub(super) fn files(database: &Path) -> [PathBuf; 4] {
    ["", "-wal", "-shm", "-journal"].map(|suffix| {
        let mut path = database.as_os_str().to_owned();
        path.push(suffix);
        path.into()
    })
}

fn metadata(path: &Path) -> Result<Option<Metadata>> {
    match path.symlink_metadata() {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn no_symlinks(path: &Path) -> Result<()> {
    ensure!(
        !path.components().any(|c| c == Component::ParentDir),
        "Unexpected parent directory in {}",
        path.display()
    );
    for ancestor in path.ancestors() {
        ensure!(
            !metadata(ancestor)?.is_some_and(|m| m.is_symlink()),
            "Symlinks are not allowed: {}",
            ancestor.display()
        );
    }
    Ok(())
}

fn regular(meta: &Metadata) -> bool {
    #[cfg(unix)]
    if meta.nlink() != 1 {
        return false;
    }
    meta.is_file()
}

pub(super) fn check_files(database: &Path) -> Result<()> {
    let path = std::path::absolute(database)?;
    no_symlinks(path.parent().context("Expected a SQLite filename")?)?;
    for file in files(&path) {
        ensure!(
            metadata(&file)?.as_ref().is_none_or(regular),
            "Expected a regular SQLite file: {}",
            file.display()
        );
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    no_symlinks(path)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.recursive(true).create(path)?;
    #[cfg(unix)]
    {
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o7777 == 0o700,
            "Expected private backup directory owned by the release user (0700)"
        );
    }
    Ok(())
}

fn scratch(dir: &Path) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    Ok(builder.prefix(".netmap-").tempdir_in(dir)?)
}

fn set_permissions(path: &Path, permissions: &Metadata) -> Result<()> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let current = file.metadata()?;
    ensure!(regular(&current), "Expected a regular SQLite file");
    #[cfg(unix)]
    if (current.uid(), current.gid()) != (permissions.uid(), permissions.gid()) {
        use rustix::fs::{Gid, Uid, fchown};
        fchown(
            &file,
            Some(Uid::from_raw(permissions.uid())),
            Some(Gid::from_raw(permissions.gid())),
        )?;
    }
    if current.permissions() != permissions.permissions() {
        file.set_permissions(permissions.permissions())?;
    }
    Ok(())
}

fn check_header(path: &Path) -> Result<()> {
    // SQLite accepts a zero-byte file as a valid empty database in quick_check.
    let mut header = [0; 100];
    File::open(path)?.read_exact(&mut header)?;
    ensure!(
        &header[..16] == b"SQLite format 3\0",
        "Expected a SQLite database"
    );
    Ok(())
}

pub(super) fn with_database<T>(
    database: &Path,
    read: impl FnOnce(&Connection) -> Result<T>,
) -> Result<T> {
    check_files(database)?;
    check_header(database)?;
    #[cfg(unix)]
    let permissions = database.metadata()?;
    let result = (|| {
        let db = Connection::open_with_flags(
            database,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "trusted_schema", false)?;
        db.pragma_update(None, "query_only", true)?;
        read(&db)
    })();
    // Even an unsuccessful read-only open can leave root-owned WAL files behind.
    #[cfg(unix)]
    for sidecar in &files(database)[1..] {
        if let Err(e) = set_permissions(sidecar, &permissions)
            && !e
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            return Err(e);
        }
    }
    result
}

fn new_database(destination: &Path) -> Result<()> {
    check_files(destination)?;
    for file in files(destination) {
        ensure!(!file.try_exists()?, "SQLite destination already exists");
    }
    Ok(())
}

pub(super) fn copy_database(database: &Path, destination: &Path) -> Result<()> {
    new_database(destination)?;
    with_database(database, |db| {
        let tx = db.unchecked_transaction()?;
        tx.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
        store::private_file(destination)?;
        tx.backup("main", destination, None)?;
        let copy = Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        copy.pragma_update(None, "trusted_schema", false)?;
        let mode: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        ensure!(mode == "delete", "SQLite backup still uses a journal");
        rehearse::check(&copy)
    })
}

fn copy_file(source: &Path, destination: &Path) -> Result<()> {
    let mut copy = store::private_file(destination)?;
    io::copy(&mut File::open(source)?, &mut copy)?;
    copy.sync_all()?;
    Ok(())
}

fn standalone(path: &Path) -> Result<()> {
    check_files(path)?;
    check_header(path)?;
    let [_, wal, _, journal] = files(path);
    for sidecar in [wal, journal] {
        ensure!(
            metadata(&sidecar)?.is_none_or(|m| m.len() == 0),
            "Expected a standalone SQLite snapshot: {}",
            path.display()
        );
    }
    Ok(())
}

// Do not open the original for rehearsal: a read-only connection can still alter shared
// memory. Let SQLite replay a saved WAL in a private directory, rebuilding its own index.
fn stage_rehearsal(path: &Path, restored: &Path) -> Result<()> {
    let source = files(path);
    let state = || {
        source
            .iter()
            .map(|p| rehearse::fingerprint(p))
            .collect::<Result<Vec<_>>>()
    };
    let before = state()?;
    ensure!(
        before[3].is_none_or(|(len, _)| len == 0),
        "Unfinished SQLite transaction"
    );
    let wal = before[1].map_or(0, |(len, _)| len);
    let staged = if wal > 0 {
        restored.with_file_name("source.sqlite")
    } else {
        restored.to_owned()
    };
    copy_file(path, &staged)?;
    if wal > 0 {
        let mut header = [0; 20];
        File::open(&staged)?.read_exact(&mut header)?;
        ensure!(header[18..] == [2, 2] && wal >= 32, "Unexpected SQLite WAL");
        copy_file(&source[1], &files(&staged)[1])?;
    }
    ensure!(
        state()? == before,
        "SQLite database changed while staging the backup"
    );
    if wal > 0 {
        copy_database(&staged, restored)?;
    }
    Ok(())
}

fn verify_snapshot(path: &Path) -> Result<()> {
    standalone(path)?;
    // Immutable mode avoids creating a WAL or shared memory alongside an offline archive.
    let absolute = std::path::absolute(path)?;
    let name = absolute
        .to_str()
        .context("Expected a UTF-8 SQLite filename")?;
    let encoded = name
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    let db = Connection::open_with_flags(
        format!("file:{encoded}?immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.pragma_update(None, "trusted_schema", false)?;
    rehearse::check(&db)
}

pub(super) fn restore(backup: &Path, database: &Path, permissions: &Metadata) -> Result<()> {
    check_files(database)?;
    standalone(backup)?;
    let staging = scratch(database.parent().context("Missing data directory")?)?;
    let restored = staging.path().join("restored.sqlite");
    copy_database(backup, &restored)?;
    set_permissions(&restored, permissions)?;
    for sidecar in &files(database)[1..] {
        remove_if_present(sidecar)?;
    }
    fs::rename(restored, database)?;
    Ok(())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn snapshots(directory: &Path, suffix: &str) -> Result<Vec<PathBuf>> {
    let mut snapshots = Vec::new();
    for item in fs::read_dir(directory)? {
        let item = item?;
        let name = item.file_name();
        if let Some(number) = name
            .to_str()
            .and_then(|s| s.strip_prefix("netmap-before-"))
            .and_then(|s| s.strip_suffix(suffix))
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u128>().ok())
            && item.file_type()?.is_file()
        {
            snapshots.push((number, item.path()));
        }
    }
    snapshots.sort_unstable_by(|a, b| b.cmp(a));
    Ok(snapshots.into_iter().map(|(_, p)| p).collect())
}

fn remove_snapshot(path: &Path) -> Result<()> {
    check_files(path)?;
    for file in files(path) {
        remove_if_present(&file)?;
    }
    Ok(())
}

fn timestamp() -> Result<u128> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
}

impl Options {
    pub(super) fn prepare(&mut self, database: &Path) -> Result<()> {
        check_files(database)?;
        let data = std::path::absolute(database)?;
        let directory = std::path::absolute(&self.backup_dir)?;
        ensure!(
            !directory.starts_with(data.parent().context("Missing data directory")?),
            "Backups must be outside the service data directory"
        );
        self.backup_dir = directory;
        if self.backup_archive.is_some() {
            self.check_archive()?;
        }
        private_directory(&self.backup_dir)?;
        self.backup_dir = self.backup_dir.canonicalize()?;
        Ok(())
    }

    fn save(&self, database: &Path, label: &str, stamp: u128) -> Result<PathBuf> {
        let backup = self
            .backup_dir
            .join(format!("netmap-{label}-{stamp}.sqlite"));
        new_database(&backup)?;
        store::publish(&backup, |temp| copy_database(database, temp))?;
        println!("Verified SQLite backup: {}", backup.display());
        Ok(backup)
    }

    pub(super) fn create(&self, database: &Path) -> Result<PathBuf> {
        self.save(database, "before", timestamp()?)
    }

    pub(super) fn preserve(&self, database: &Path) -> Result<PathBuf> {
        self.preserve_at(database, timestamp()?)
    }

    fn preserve_at(&self, database: &Path, stamp: u128) -> Result<PathBuf> {
        if let Ok(backup) = self.save(database, "failed-candidate", stamp) {
            return Ok(backup);
        }
        // A damaged candidate may be unreadable by SQLite. Preserve all remaining files.
        check_files(database)?;
        let staging = scratch(&self.backup_dir)?;
        for file in files(database) {
            if file.try_exists()? {
                let name = file.file_name().context("Missing SQLite filename")?;
                copy_file(&file, &staging.path().join(name))?;
            }
        }
        let target = self
            .backup_dir
            .join(format!("netmap-unreadable-candidate-{stamp}"));
        fs::rename(staging.path(), &target)?;
        Ok(target)
    }

    pub(super) fn rehearse<T>(
        &self,
        path: &Path,
        test: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        check_files(path)?;
        let staging = scratch(&self.backup_dir)?;
        let restored = staging.path().join("restored.sqlite");
        if path.extension().is_some_and(|ext| ext == "gpg") {
            self.decrypt(&path.canonicalize()?, &restored)?;
        } else {
            stage_rehearsal(path, &restored)?;
        }
        verify_snapshot(&restored)?;
        test(&restored)
    }

    pub(super) fn rotate(&self, running: impl Fn() -> Result<()>) -> Result<()> {
        running()?;
        if let Some(archive) = &self.backup_archive {
            return self.archive(archive, running);
        }
        if self.keep_backups != 0 {
            let backups = snapshots(&self.backup_dir, ".sqlite")?;
            if backups.len() > self.keep_backups {
                let (retained, expired) = backups.split_at(self.keep_backups);
                for file in retained {
                    verify_snapshot(file)?;
                }
                for file in expired {
                    running()?;
                    remove_snapshot(file)?;
                }
            }
        }
        Ok(())
    }
}
