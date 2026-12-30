//! Keep the deployment marker until the new or previous service has passed verification.
use super::*;

pub(super) trait Service {
    fn preflight(&self, release: &Path, database: &Path) -> Result<Value>;
    fn units(&self, action: &str) -> Result<()>;
    fn activate(&self, release: Option<&Path>) -> Result<()>;
    fn verify(&self, release: &Path) -> Result<()>;
}

impl Options {
    pub(super) fn check_interrupted(&self) -> Result<()> {
        ensure!(
            !self.interrupted.load(Ordering::Acquire),
            "Release interrupted"
        );
        Ok(())
    }

    pub(super) fn guard(&self) -> PathBuf {
        let mut path = self.database.as_os_str().to_owned();
        path.push(".deploying");
        path.into()
    }

    pub(super) fn require_clear_guard(&self) -> Result<()> {
        match self.guard().symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
            Ok(_) => bail!(
                "Previous deployment is still guarded. Check its report and recover the service first"
            ),
        }
    }

    pub(super) fn rehearsal(
        &self,
        service: &impl Service,
        release: &Path,
        path: &Path,
    ) -> Result<()> {
        let started = Instant::now();
        let mut report =
            json!({"backup":path.file_name().and_then(|s| s.to_str()),"result":"rehearsal_failed"});
        let result = self.backup.rehearse(path, |snapshot| {
            report["schema"] = service.preflight(release, snapshot)?;
            ensure!(
                !changed(&report["schema"])?,
                "Map or measurement counts changed after migration"
            );
            report["result"] = json!("rehearsed");
            Ok(())
        });
        if let Err(e) = &result {
            report["error"] = json!(e.to_string());
        }
        report["duration_seconds"] = json!(started.elapsed().as_secs_f64());
        save_report(
            &self.backup.backup_dir,
            self.sha.as_deref().unwrap(),
            &mut report,
        )?;
        result
    }

    pub(super) fn deploy(
        &self,
        service: &impl Service,
        release: &Path,
        previous: Option<&Path>,
    ) -> Result<()> {
        self.require_clear_guard()?;
        if previous == Some(release) {
            service.verify(release)?;
            return self.backup.rotate(|| self.check_interrupted());
        }
        let mut report = json!({"result":"preflight_failed"});
        let result = self.install(service, release, previous, &mut report);
        if let Err(e) = &result
            && report.get("error").is_none()
        {
            report["error"] = json!(e.to_string());
        }
        save_report(
            &self.backup.backup_dir,
            self.sha.as_deref().unwrap(),
            &mut report,
        )?;
        result?;
        self.backup.rotate(|| self.check_interrupted())?;
        self.rotate_releases(release, previous)
    }

    fn install(
        &self,
        service: &impl Service,
        release: &Path,
        previous: Option<&Path>,
        report: &mut Value,
    ) -> Result<()> {
        let schema = service.preflight(release, &self.database)?;
        report["schema"] = schema.clone();
        if changed(&schema)? {
            report["result"] = json!("database_contents_changed");
            bail!("Candidate migration changed map or measurement counts");
        }
        if schema["guarded"] != true {
            report["result"] = json!("incompatible_without_guard");
            bail!("Candidate cannot block edits during verification");
        }
        self.check_interrupted()?;
        let guard = self.guard();
        crate::store::private_file(&guard)?;
        let mut stage = "stop_current";
        let mut activated = None;
        let result = (|| -> Result<()> {
            service.units("stop")?;
            self.check_interrupted()?;
            stage = "backup_database";
            backup::check_files(&self.database)?;
            let permissions = self.database.metadata()?;
            let copy = self.backup.create(&self.database)?;
            report["backup"] = json!(copy.file_name().unwrap().to_str());
            ensure!(
                backup::with_database(&copy, rehearse::schema)? == schema["before"],
                "Database schema changed during release preparation"
            );
            self.check_interrupted()?;
            stage = "activate_candidate";
            service.activate(Some(release))?;
            activated = Some((copy, permissions));
            self.check_interrupted()?;
            stage = "start_candidate";
            service.units("start")?;
            self.check_interrupted()?;
            stage = "verify_candidate";
            service.verify(release)?;
            self.check_interrupted()?;
            report["result"] = json!("active");
            Ok(())
        })();
        if let Err(error) = &result {
            report["result"] = json!("rollback_failed");
            report["failed_stage"] = json!(stage);
            report["error"] = json!(error.to_string());
            let rollback = (|| -> Result<()> {
                service.units("stop")?;
                if let Some((copy, permissions)) = activated {
                    let compatible = backup::with_database(&self.database, rehearse::schema)
                        .is_ok_and(|hash| hash == schema["before"])
                        && previous.is_none_or(|old| {
                            match service.preflight(old, &self.database) {
                                Ok(info) => {
                                    info["before"] == schema["before"]
                                        && info["before"] == info["after"]
                                        && matches!(changed(&info), Ok(false))
                                }
                                Err(e) => {
                                    report["previous_preflight_error"] = json!(e.to_string());
                                    false
                                }
                            }
                        });
                    if !compatible {
                        let failed = self.backup.preserve(&self.database)?;
                        report["candidate_backup"] = json!(failed.file_name().unwrap().to_str());
                        backup::restore(&copy, &self.database, &permissions)?;
                    }
                    service.activate(previous)?;
                }
                if let Some(old) = previous {
                    service.units("start")?;
                    service.verify(old)?;
                    report["result"] = json!("rolled_back");
                } else {
                    report["result"] = json!("first_install_failed");
                    report["service_state"] = json!("stopped");
                    report["recovery"] =
                        json!("Restore the previous unit or drop-in before starting the service");
                }
                Ok(())
            })();
            if let Err(e) = rollback {
                report["rollback_error"] = json!(e.to_string());
                return Err(e.context(format!(
                    "{stage}: {error}. Rollback failed, marker retained"
                )));
            }
        }
        fs::remove_file(guard).context("Could not clear the deployment marker")?;
        result
    }

    fn rotate_releases(&self, release: &Path, previous: Option<&Path>) -> Result<()> {
        if self.keep_releases == 0 {
            return Ok(());
        }
        let releases = self.root.join("releases");
        ensure!(
            releases.symlink_metadata()?.is_dir(),
            "Invalid releases directory"
        );
        let active = self.root.join("current").canonicalize()?;
        let mut entries = Vec::new();
        for entry in releases.read_dir()? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.file_name().to_str().is_some_and(commit) {
                entries.push((entry.metadata()?.modified()?, entry.path()));
            }
        }
        entries.sort_unstable_by(|a, b| b.cmp(a));
        for (_, path) in entries.into_iter().skip(self.keep_releases) {
            self.check_interrupted()?;
            if path != release && Some(path.as_path()) != previous && path != active {
                // Older Python releases or unrelated content must be left intact.
                let bin = path.join("netmap-pinger");
                if path.canonicalize()?.parent() == Some(&releases)
                    && bin.symlink_metadata().is_ok_and(|m| m.is_file())
                    && path.read_dir()?.count() == 1
                {
                    fs::remove_file(bin)?;
                    fs::remove_dir(path)?;
                }
            }
        }
        Ok(())
    }
}
