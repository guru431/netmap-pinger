use super::{install::Service, *};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NAME: &str = "netmap-pinger";

fn trusted(path: &Path) -> Result<fs::Metadata> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o022 == 0,
        "Expected a release path owned by the installer without group or public write access: {}",
        path.display()
    );
    Ok(meta)
}

fn directory(path: &Path) -> Result<()> {
    ensure!(
        trusted(path)?.is_dir(),
        "Invalid release directory: {}",
        path.display()
    );
    Ok(())
}

fn installed(path: &Path) -> Result<()> {
    directory(path)?;
    let binary = trusted(&path.join(NAME))?;
    ensure!(
        binary.is_file()
            && binary.mode() & 0o7111 == 0o111
            && binary.nlink() == 1
            && path.read_dir()?.count() == 1,
        "Invalid native release: {}",
        path.display()
    );
    Ok(())
}

fn output(command: &mut Command) -> Result<String> {
    Ok(String::from_utf8(run(command, 90)?)?.trim().to_owned())
}

// Catch cancellation before creating the deployment marker. Finish any
// in-flight filesystem/systemd operation, then take the normal rollback path.
fn watch_interrupts(interrupted: Arc<AtomicBool>) -> Result<tokio::runtime::Runtime> {
    use tokio::signal::unix::{SignalKind, signal};
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_io()
        .build()?;
    let (mut stop, mut interrupt) = {
        let _entered = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        )
    };
    runtime.spawn(async move {
        tokio::select! {
            _ = stop.recv() => {},
            _ = interrupt.recv() => {}
        }
        interrupted.store(true, Ordering::Release);
    });
    Ok(runtime)
}

impl Options {
    pub fn execute(mut self) -> Result<()> {
        self.root = self.root.canonicalize()?;
        directory(&self.root)?;
        self.database = std::path::absolute(&self.database)?;
        if !self.archive_only {
            ensure!(
                self.sha.as_deref().is_some_and(commit),
                "Expected a full lowercase commit SHA"
            );
            let host = self.host.as_deref().context("Missing --host")?;
            ensure!(
                !host.contains('@') && host.parse::<axum::http::uri::Authority>().is_ok(),
                "Invalid --host"
            );
            ensure!(
                self.startup_timeout > 0 && self.startup_timeout <= self.first_cycle_timeout,
                "Invalid startup or first-cycle timeout"
            );
            for (unit, suffix) in [(&self.service, ".service"), (&self.socket_unit, ".socket")] {
                ensure!(
                    !unit.starts_with('-')
                        && unit.ends_with(suffix)
                        && unit
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b)),
                    "Invalid systemd unit"
                );
            }
        }
        let lock = fs::File::options()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.root.join(".release.lock"))?;
        lock.lock()?;
        self.backup.prepare(&self.database)?;
        if self.rehearse.is_none() {
            self.require_clear_guard()?;
        }
        if self.archive_only {
            ensure!(
                self.backup.backup_archive.is_some(),
                "Specify --backup-archive"
            );
            return self.backup.rotate(|| self.check_interrupted());
        }
        let sha = self.sha.as_deref().unwrap();
        let release = self.stage(sha)?;
        if let Some(snapshot) = &self.rehearse {
            return self.rehearsal(&self, &release, snapshot);
        }
        self.database = self.database.canonicalize()?;
        let current = self.root.join("current");
        service_command(&self.property("ExecStart")?, &current, &self.database)?;
        ensure!(
            Path::new(&self.property("WorkingDirectory")?) == current,
            "Expected WorkingDirectory={}",
            current.display()
        );
        let previous = match current.symlink_metadata() {
            Ok(meta) => {
                ensure!(meta.is_symlink(), "Refusing to replace non-symlink current");
                let path = current.canonicalize()?;
                ensure!(
                    path.parent() == Some(self.root.join("releases").as_path())
                        && path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(commit),
                    "Expected current to point to a pinned Rust release"
                );
                installed(&path)?;
                Some(path)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let _signals = watch_interrupts(self.interrupted.clone())?;
        self.deploy(&self, &release, previous.as_deref())?;
        println!("Release active: {sha}");
        Ok(())
    }

    fn stage(&self, sha: &str) -> Result<PathBuf> {
        let repo = self.root.join("repository.git");
        directory(&repo)?;
        let git = |args: &[&str]| {
            run(
                Command::new("git")
                    .arg("--no-replace-objects")
                    .arg("--git-dir")
                    .arg(&repo)
                    .args(args),
                90,
            )
        };
        if !self.offline {
            git(&[
                "fetch",
                "origin",
                "refs/heads/main:refs/remotes/origin/main",
            ])?;
        }
        ensure!(
            git(&["cat-file", "-t", sha])?.trim_ascii() == b"commit",
            "SHA does not identify a commit"
        );
        git(&[
            "merge-base",
            "--is-ancestor",
            sha,
            "refs/remotes/origin/main",
        ])?;
        check_inputs(&git(&[
            "ls-tree",
            "-rz",
            sha,
            "--",
            "build.rs",
            "Cargo.toml",
            "Cargo.lock",
            "src",
            "netmap/static",
        ])?)?;

        let releases = self.root.join("releases");
        if !releases.try_exists()? {
            fs::create_dir(&releases)?;
            fs::set_permissions(&releases, fs::Permissions::from_mode(0o755))?;
        }
        directory(&releases)?;
        let release = releases.join(sha);
        let source = Path::new("/proc/self/exe");
        if !release.try_exists()? {
            let tmp = tempfile::tempdir_in(&releases)?;
            let staged = tmp.path().join(sha);
            fs::create_dir(&staged)?;
            let binary = staged.join(NAME);
            fs::copy(source, &binary)?;
            for item in [&staged, &binary] {
                fs::set_permissions(item, fs::Permissions::from_mode(0o755))?;
            }
            fs::File::open(binary)?.sync_all()?;
            fs::rename(staged, &release)?;
        }
        installed(&release)?;
        ensure!(
            fs::read(source)? == fs::read(release.join(NAME))?,
            "A different executable is already installed for this commit"
        );
        Ok(release)
    }

    fn property(&self, key: &str) -> Result<String> {
        output(Command::new("systemctl").args([
            "show",
            &self.service,
            "--property",
            key,
            "--value",
        ]))
    }

    fn account(&self) -> Result<(String, String, u32, u32)> {
        let user = self.property("User")?;
        ensure!(
            !user.is_empty() && !user.starts_with('-'),
            "Expected a non-root service user"
        );
        let uid = output(Command::new("id").args(["-u", &user]))?.parse::<u32>()?;
        ensure!(uid != 0, "Expected a non-root service user");
        let mut group = self.property("Group")?;
        if group.is_empty() {
            group = output(Command::new("id").args(["-gn", &user]))?;
        }
        ensure!(!group.starts_with('-'), "Invalid service group");
        let gid = output(Command::new("getent").args(["group", &group]))?
            .split(':')
            .nth(2)
            .context("Unknown service group")?
            .parse::<u32>()?;
        Ok((user, group, uid, gid))
    }

    fn environment(&self, gid: u32) -> Result<()> {
        for program in ["runuser", "ping", "stdbuf", "traceroute"] {
            ensure!(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|dir| {
                    let file = dir.join(program);
                    file.metadata()
                        .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
                }),
                "Missing executable: {program}"
            );
        }
        let range = fs::read_to_string("/proc/sys/net/ipv4/ping_group_range")?;
        let range = range
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            matches!(range.as_slice(), [lo, hi] if *lo <= gid && gid <= *hi),
            "Service GID outside ping_group_range"
        );
        if self.env_file.try_exists()? {
            check_config(
                &fs::read_to_string(&self.env_file)?,
                self.host.as_deref().context("Missing --host")?,
            )?;
        }
        Ok(())
    }

    fn request(&self, runtime: &tokio::runtime::Runtime, path: &str) -> Result<Vec<u8>> {
        let host = self.host.as_deref().unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
                stream
                    .write_all(
                        format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                            .as_bytes(),
                    )
                    .await?;
                let mut bytes = Vec::new();
                stream
                    .take(2 * 1024 * 1024 + 1)
                    .read_to_end(&mut bytes)
                    .await?;
                ensure!(bytes.len() <= 2 * 1024 * 1024, "Oversized service response");
                Ok(response(&bytes, path == "/api/health")?.to_owned())
            })
            .await?
        })
    }
}

impl Service for Options {
    fn preflight(&self, release: &Path, database: &Path) -> Result<Value> {
        let (user, group, uid, gid) = self.account()?;
        self.environment(gid)?;
        let scratch = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let copy = scratch.path().join("verify.sqlite");
        backup::copy_database(database, &copy)?;
        let original = preflight_input(&copy)?;
        for path in backup::files(&copy) {
            if path.try_exists()? {
                chown(&path, Some(uid), Some(gid))?;
            }
        }
        chown(scratch.path(), Some(uid), Some(gid))?;
        let (status, data) = capture(
            Command::new("runuser")
                .args(["-u", &user, "-g", &group, "--"])
                .arg(release.join(NAME))
                .args(["rehearse", "--db"])
                .arg(copy),
            90,
        )?;
        let report = preflight_output(&data, &original)?;
        // A failed rehearsal can still describe a data change. Keep that report for the operator.
        ensure!(
            status.success() || changed(&report)?,
            "Candidate preflight failed with {status}"
        );
        Ok(report)
    }

    fn units(&self, action: &str) -> Result<()> {
        run(
            Command::new("systemctl").args([action, &self.service, &self.socket_unit]),
            90,
        )?;
        Ok(())
    }

    fn activate(&self, release: Option<&Path>) -> Result<()> {
        let current = self.root.join("current");
        if let Some(path) = release {
            let staging = tempfile::tempdir_in(&self.root)?;
            let link = staging.path().join("current");
            symlink(path, &link)?;
            fs::rename(link, current)?;
        } else {
            ensure!(
                current.symlink_metadata()?.is_symlink(),
                "Invalid current link"
            );
            fs::remove_file(current)?;
        }
        Ok(())
    }

    fn verify(&self, release: &Path) -> Result<()> {
        let sha = release
            .file_name()
            .and_then(|s| s.to_str())
            .context("Missing release ID")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let started = Instant::now();
        let mut progress = Progress::default();
        loop {
            // A cancellation must not abort verification of the rollback.
            if self.sha.as_deref() == Some(sha) {
                self.check_interrupted()?;
            }
            let data = self
                .request(&runtime, "/api/health")
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
            ensure!(
                started.elapsed() < Duration::from_secs(self.first_cycle_timeout),
                "Collector did not complete its first cycle"
            );
            if progress.complete(
                &data,
                started.elapsed(),
                Duration::from_secs(self.startup_timeout),
            )? {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
        let pid = self.property("MainPID")?.parse::<u32>()?;
        let process = Path::new("/proc").join(pid.to_string());
        ensure!(
            process.join("cwd").canonicalize()? == release
                && process.join("exe").canonicalize()? == release.join(NAME),
            "Service is running a different release"
        );
        // On rollback compare against the previous commit's page, not the installer's assets.
        let page = run(
            Command::new("git")
                .arg("--no-replace-objects")
                .arg("--git-dir")
                .arg(self.root.join("repository.git"))
                .args([
                    "cat-file",
                    "blob",
                    &format!("{sha}:netmap/static/index.html"),
                ]),
            90,
        )?;
        ensure!(
            self.request(&runtime, "/")? == page,
            "Served page differs from the Git release"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires local Git and Linux filesystem permissions"]
    fn offline_install_only_uses_the_matching_tree_and_binary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let repo = root.join("repository.git");
        run(
            Command::new("git")
                .args(["init", "--quiet", "--bare", "--object-format=sha1"])
                .arg(&repo),
            30,
        )?;
        let git = |args: &[&str]| {
            output(
                Command::new("git")
                    .current_dir(env!("CARGO_MANIFEST_DIR"))
                    .arg("--git-dir")
                    .arg(&repo)
                    .arg("--work-tree")
                    .arg(env!("CARGO_MANIFEST_DIR"))
                    .args([
                        "-c",
                        "user.name=Fixture",
                        "-c",
                        "user.email=fixture@example.invalid",
                    ])
                    .env("GIT_AUTHOR_DATE", "2000-01-01T12:00:00Z")
                    .env("GIT_COMMITTER_DATE", "2000-01-01T12:00:00Z")
                    .args(args),
            )
        };
        git(&[
            "add",
            "-f",
            "--",
            "build.rs",
            "Cargo.toml",
            "Cargo.lock",
            "src",
            "netmap/static",
        ])?;
        let tree = git(&["write-tree"])?;
        let sha = git(&["commit-tree", &tree, "-m", "synthetic release"])?;
        git(&["update-ref", "refs/remotes/origin/main", &sha])?;
        let cli = crate::Args::try_parse_from([
            "netmap-pinger",
            "release",
            &sha,
            "--offline",
            "--host",
            "localhost",
            "--backup-dir",
            "unused",
        ])?;
        let Some(crate::Command::Release(mut options)) = cli.command else {
            panic!("missing release")
        };
        options.root = root.to_owned();
        let release = options.stage(&sha)?;
        assert_eq!(options.stage(&sha)?, release);
        options.activate(Some(&release))?;
        assert_eq!(root.join("current").canonicalize()?, release);
        options.activate(None)?;
        fs::write(release.join(NAME), b"changed")?;
        assert!(options.stage(&sha).is_err());
        git(&["update-index", "--force-remove", "netmap/static/index.html"])?;
        let other = git(&["commit-tree", &git(&["write-tree"])?, "-m", "missing asset"])?;
        git(&["update-ref", "refs/remotes/origin/main", &other])?;
        assert!(options.stage(&other).is_err());
        assert!(!root.join("releases").join(other).exists());
        Ok(())
    }
}
