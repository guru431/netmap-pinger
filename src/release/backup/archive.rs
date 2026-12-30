use super::{
    Options, copy_file, no_symlinks, private_directory, regular, remove_snapshot, scratch,
    snapshots, verify_snapshot,
};
use crate::release::run;
use anyhow::{Context, Result, ensure};
use ring::digest::{self, SHA256};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    process::Command,
};

pub(super) fn gpg(source: &Path, target: &Path, passphrase: &Path, decrypt: bool) -> Result<()> {
    // Both operations keep the temporary GnuPG home on local storage.
    let local = if decrypt { target } else { source };
    let home = scratch(local.parent().context("Missing working directory")?)?;
    let mut command = Command::new("gpg");
    command
        .args(["--no-options", "--homedir"])
        .arg(home.path())
        .args([
            "--batch",
            "--no-tty",
            "--quiet",
            "--pinentry-mode",
            "loopback",
            "--no-symkey-cache",
            "--passphrase-file",
        ])
        .arg(passphrase)
        .arg("--output")
        .arg(target);
    if decrypt {
        command.arg("--decrypt");
    } else {
        command.args(["--cipher-algo", "AES256", "--symmetric"]);
    }
    let result = run(command.arg(source), 300);
    let _ = run(
        Command::new("gpgconf")
            .arg("--homedir")
            .arg(home.path())
            .args(["--kill", "gpg-agent"]),
        10,
    );
    result?;
    Ok(())
}

fn digest_file(path: &Path) -> Result<digest::Digest> {
    let mut hash = digest::Context::new(&SHA256);
    let mut file = File::open(path)?;
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok(hash.finish());
        }
        hash.update(&buffer[..n]);
    }
}

impl Options {
    fn passphrase(&self) -> Result<&Path> {
        let path = self
            .backup_passphrase_file
            .as_deref()
            .context("Expected --backup-passphrase-file")?;
        ensure!(
            path.is_absolute(),
            "Expected an absolute passphrase file path"
        );
        no_symlinks(path)?;
        let info = path.symlink_metadata()?;
        ensure!(
            regular(&info) && info.len() > 0,
            "Expected a nonempty passphrase file"
        );
        #[cfg(unix)]
        ensure!(
            info.uid() == rustix::process::geteuid().as_raw()
                && matches!(info.mode() & 0o7777, 0o400 | 0o600),
            "Expected a private passphrase file owned by the release user (0400 or 0600)"
        );
        for program in ["gpg", "gpgconf"] {
            run(Command::new(program).arg("--version"), 10)
                .context("GnuPG is required for encrypted backup archives")?;
        }
        Ok(path)
    }

    pub(super) fn decrypt(&self, source: &Path, target: &Path) -> Result<()> {
        gpg(source, target, self.passphrase()?, true)
    }

    pub(super) fn check_archive(&self) -> Result<()> {
        let archive = self
            .backup_archive
            .as_deref()
            .context("Expected --backup-archive")?;
        let mount = self
            .backup_mount
            .as_deref()
            .context("Expected --backup-mount")?;
        ensure!(
            matches!(self.keep_backups, 1 | 2),
            "Encrypted archives require --keep-backups 1 or 2"
        );
        ensure!(
            mount.is_absolute() && archive.starts_with(mount) && archive != mount,
            "Backup archive must be a subdirectory of the specified mount"
        );
        no_symlinks(archive)?;
        ensure!(
            !self.backup_dir.starts_with(mount) && !self.passphrase()?.starts_with(mount),
            "SQLite staging and the passphrase file must be on local storage"
        );
        Ok(())
    }

    pub(super) fn archive(&self, archive: &Path, running: impl Fn() -> Result<()>) -> Result<()> {
        let mount = self
            .backup_mount
            .as_deref()
            .context("Expected --backup-mount")?;
        let passphrase = self.passphrase()?;
        ensure!(
            matches!(self.keep_backups, 1 | 2),
            "Invalid encrypted backup retention"
        );
        let verify_mount = || -> Result<()> {
            running()?;
            no_symlinks(archive)?;
            #[cfg(unix)]
            {
                let device = mount.metadata()?.dev();
                ensure!(
                    device
                        != mount
                            .parent()
                            .context("Invalid backup mount")?
                            .metadata()?
                            .dev(),
                    "Backup filesystem is not mounted: {}",
                    mount.display()
                );
                ensure!(
                    device != self.backup_dir.metadata()?.dev()
                        && device != passphrase.metadata()?.dev(),
                    "SQLite staging and the passphrase file must be on a separate local filesystem"
                );
                if archive.try_exists()? {
                    ensure!(
                        archive.metadata()?.dev() == device,
                        "Archive is on a different filesystem"
                    );
                }
            }
            #[cfg(not(unix))]
            anyhow::bail!(
                "Cannot verify mount point {} on this platform",
                mount.display()
            );
            #[cfg(unix)]
            Ok(())
        };
        verify_mount()?;
        private_directory(archive)?;
        self.transfer(archive, verify_mount, |source, target, decrypt| {
            gpg(source, target, passphrase, decrypt)
        })
    }

    pub(super) fn transfer(
        &self,
        archive: &Path,
        verify_mount: impl Fn() -> Result<()>,
        transform: impl Fn(&Path, &Path, bool) -> Result<()>,
    ) -> Result<()> {
        // Process oldest first so a retry never lets an older snapshot evict a newer one.
        for backup in snapshots(&self.backup_dir, ".sqlite")?.iter().rev() {
            verify_snapshot(backup)?;
            let name = backup.file_name().context("Missing backup filename")?;
            let mut filename = name.to_os_string();
            filename.push(".gpg");
            let target = archive.join(&filename);
            let local = scratch(&self.backup_dir)?;
            let remote = scratch(archive)?;
            let encrypted = local.path().join(&filename);
            let staged = remote.path().join(&filename);
            let restored = local.path().join(name);
            transform(backup, &encrypted, false)?;
            copy_file(&encrypted, &staged)?;
            transform(&staged, &restored, true)?;
            verify_snapshot(&restored)?;
            ensure!(
                digest_file(backup)?.as_ref() == digest_file(&restored)?.as_ref(),
                "Backup archive round trip changed {}",
                backup.display()
            );
            verify_mount()?;
            fs::rename(staged, &target)?;
            let published = snapshots(archive, ".sqlite.gpg")?;
            ensure!(published.contains(&target), "Published backup disappeared");
            if published.len() > self.keep_backups {
                let (retained, expired) = published.split_at(self.keep_backups);
                for file in retained {
                    if file != &target {
                        fs::remove_file(&restored)?;
                        transform(file, &restored, true)?;
                        verify_snapshot(&restored)?;
                    }
                }
                verify_mount()?;
                for file in expired {
                    fs::remove_file(file)?;
                }
            }
            verify_mount()?;
            println!("Verified encrypted backup: {}", target.display());
            remove_snapshot(backup)?;
        }
        Ok(())
    }
}
