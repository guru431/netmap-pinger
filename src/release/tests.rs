use super::*;

#[test]
fn commit_inputs_are_exact_even_for_embedded_assets() {
    let inputs = include_str!(concat!(env!("OUT_DIR"), "/inputs"));
    let tree = inputs
        .split_terminator('\0')
        .map(|input| {
            let (oid, path) = input.split_once(' ').unwrap();
            format!("100644 blob {oid}\t{path}\0")
        })
        .collect::<String>();
    assert!(check_inputs(tree.as_bytes()).is_ok());
    assert!(
        check_inputs(
            tree.replace("netmap/static/index.html", "netmap/static/other.html")
                .as_bytes()
        )
        .is_err()
    );
    assert!(check_inputs(tree.replacen("100644", "120000", 1).as_bytes()).is_err());
    assert!(check_inputs(&[]).is_err());
    assert!(commit(&"f".repeat(40)));
    assert!(!commit(&"F".repeat(40)));
    assert!(!commit("main"));
}

#[test]
#[ignore = "requires local Git"]
fn build_manifest_matches_git_blob_ids() -> Result<()> {
    let inputs = include_str!(concat!(env!("OUT_DIR"), "/inputs"));
    let (ids, paths): (Vec<_>, Vec<_>) = inputs
        .split_terminator('\0')
        .map(|pair| pair.split_once(' ').unwrap())
        .unzip();
    let data = run(
        Command::new("git")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["hash-object", "--no-filters", "--"])
            .args(paths),
        30,
    )?;
    assert_eq!(std::str::from_utf8(&data)?.lines().collect::<Vec<_>>(), ids);
    Ok(())
}

#[test]
fn first_cycle_requires_completion_and_continuous_progress() -> Result<()> {
    for name in ["last_progress", "progress"] {
        let mut cycle = Progress::default();
        let startup = Duration::from_secs(3);
        let mut poll = |info, t| cycle.complete(&info, Duration::from_secs(t), startup);
        assert!(!poll(Value::Null, 0)?);
        assert!(!poll(json!({"ready":true, name:1}), 1)?);
        assert!(!poll(json!({"ready":true, name:2}), 3)?);
        assert!(!poll(json!({"ready":true, name:2}), 5)?);
        assert!(poll(json!({"ready":true,"last_completed":123.0}), 6)?);
        assert!(poll(json!({"ready":true, name:2}), 6).is_err());
        assert!(poll(json!({"ready":false,"status":"stalled"}), 6).is_err());
    }
    Ok(())
}

#[test]
fn service_must_monitor_the_guarded_database() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let current = dir.path().join("current");
    let bin = current.join("netmap-pinger");
    let db = dir.path().join("service.sqlite");
    let check = |options: &str| {
        let data = format!(
            "{{ path={} ; argv[]=netmap-pinger --db '{}' {options} ; }}",
            bin.display(),
            db.display()
        );
        service_command(&data, &current, &db)
    };
    assert!(check("--fd 3").is_ok());
    assert!(check("--fd=3 --no-monitor").is_err());
    assert!(check("--fd=3 --root-path /map").is_ok());
    assert!(check("--fd=3 --root-path /map/../invalid").is_err());
    assert!(check("--fd=3 --db=other.sqlite").is_err());
    assert!(check("--fd=3 --create-admin").is_err());
    assert!(check("--port 0").is_err());
    assert!(
        check_config(
            "NETMAP_SMTP_LOCAL=1\nNETMAP_SMTP_HOST='127.0.0.1'",
            "localhost"
        )
        .is_ok()
    );
    assert!(check_config("NETMAP_HOSTS='host.example, localhost'", "HOST.EXAMPLE:443").is_ok());
    for line in [
        "NETMAP_HISTORY_RETENTION_DAYS=-1",
        "NETMAP_HOSTS=*",
        "NETMAP_HOSTS=unrelated.invalid",
        "NETMAP_SMTP_PORT",
        "NETMAP_SMTP_PORT=0",
        "NETMAP_SMTP_TLS=plain",
        "NETMAP_SMTP_HOST=smtp.invalid\nNETMAP_SMTP_SENDER=invalid",
        "NETMAP_TIMEZONE=Invalid",
        "NETMAP_SMTP_LOCAL=1\nNETMAP_SMTP_HOST=example.invalid",
    ] {
        assert!(check_config(line, "localhost").is_err());
    }
    Ok(())
}

#[test]
fn service_rehearsal_must_describe_the_installers_actual_copy() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("verify.sqlite");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE probes(ts INTEGER)")?;
    assert!(preflight_input(&path).is_err());
    db.execute_batch(
        r#"CREATE TABLE topology(id INTEGER PRIMARY KEY,revision INTEGER,body TEXT);
        INSERT INTO topology VALUES(1,8,'{"nodes":[],"edges":[]}');
        CREATE TABLE history(started_at REAL,last_at REAL);
        INSERT INTO history VALUES(10,12);"#,
    )?;
    let original = preflight_input(&path)?;
    let mut report = json!({"before":original.0,"after":original.0,"guarded":true,
        "contents":{"before":original.1,"after":original.1,"differences":[]}});
    let valid = serde_json::to_vec(&report)?;
    assert_eq!(preflight_output(&valid, &original)?, report);
    db.execute_batch("UPDATE topology SET revision=9")?;
    let newer = preflight_input(&path)?;
    assert_eq!(original.0, newer.0);
    assert!(preflight_output(&valid, &newer).is_err());
    report["contents"]["before"]["history"]["count"] = json!(0);
    report["contents"]["after"]["history"]["count"] = json!(0);
    assert!(preflight_output(&serde_json::to_vec(&report)?, &original).is_err());
    Ok(())
}

#[test]
fn local_health_accepts_complete_503_responses_only() {
    let data = b"HTTP/1.0 503 Unavailable\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(response(data, true).unwrap(), b"{}");
    assert!(response(data, false).is_err());
    assert!(response(&data[..data.len() - 1], true).is_err());
    assert!(response(&data[..25], true).is_err());
}

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Ready,
    Changed,
    Failed,
    Incompatible,
    BrokenSchema,
    FailedRollback,
    PreflightFailed,
    SchemaRace,
    Interrupted,
}

struct TestService<'a> {
    options: &'a Options,
    actions: std::cell::RefCell<Vec<String>>,
    scenario: Scenario,
}

impl install::Service for TestService<'_> {
    fn preflight(&self, release: &Path, database: &Path) -> Result<Value> {
        ensure!(
            self.scenario != Scenario::PreflightFailed,
            "Required program is missing"
        );
        if self.scenario == Scenario::Incompatible && release == Path::new("old") {
            bail!("Previous topology reader rejected the candidate");
        }
        let hash = if self.scenario == Scenario::SchemaRace {
            "0".repeat(64)
        } else {
            backup::with_database(database, rehearse::schema)?
        };
        let changed = self.scenario == Scenario::Changed;
        Ok(json!({"before":hash,"after":hash,"guarded":true,
            "contents":{"before":{"nodes":1},"after":{"nodes":if changed {2} else {1}},"differences":[]}}))
    }

    fn units(&self, action: &str) -> Result<()> {
        assert!(self.options.guard().exists());
        self.actions.borrow_mut().push(action.to_owned());
        if self.scenario == Scenario::Interrupted && action == "start" {
            self.options.interrupted.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn activate(&self, release: Option<&Path>) -> Result<()> {
        self.actions
            .borrow_mut()
            .push(release.map_or("unlink", |p| p.to_str().unwrap()).to_owned());
        Ok(())
    }

    fn verify(&self, release: &Path) -> Result<()> {
        assert!(self.options.guard().exists());
        self.actions.borrow_mut().push("verify".to_owned());
        if release == Path::new("old") {
            ensure!(
                self.scenario != Scenario::FailedRollback,
                "Previous version failed"
            );
            return Ok(());
        }
        let db = rusqlite::Connection::open(&self.options.database)?;
        db.execute_batch("UPDATE probes SET ts=2")?;
        if self.scenario == Scenario::BrokenSchema {
            db.execute_batch("ALTER TABLE probes ADD COLUMN detail TEXT")?;
        }
        ensure!(self.scenario == Scenario::Ready, "Candidate failed");
        Ok(())
    }
}

#[test]
fn failed_deployment_preserves_compatible_writes_and_backs_up_incompatible_ones() -> Result<()> {
    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        opts: Options,
    }
    use Scenario::*;
    for (scenario, first, result) in [
        (Ready, false, "active"),
        (Changed, false, "database_contents_changed"),
        (Failed, false, "rolled_back"),
        (Failed, true, "first_install_failed"),
        (Incompatible, false, "rolled_back"),
        (BrokenSchema, false, "rolled_back"),
        (FailedRollback, false, "rollback_failed"),
        (PreflightFailed, false, "preflight_failed"),
        (SchemaRace, false, "rolled_back"),
        (Interrupted, false, "rolled_back"),
    ] {
        let dir = tempfile::tempdir()?;
        let mut opts = Wrapper::try_parse_from([
            "release",
            &"a".repeat(40),
            "--host",
            "localhost",
            "--backup-dir",
            "unused",
        ])?
        .opts;
        opts.database = dir.path().join("db/map.sqlite");
        fs::create_dir(dir.path().join("db"))?;
        opts.backup.backup_dir = dir.path().join("backup");
        opts.backup.prepare(&opts.database)?;
        rusqlite::Connection::open(&opts.database)?
            .execute_batch("CREATE TABLE probes(ts INTEGER); INSERT INTO probes VALUES(1)")?;
        let service = TestService {
            options: &opts,
            actions: Default::default(),
            scenario,
        };
        let old = (!first).then(|| Path::new("old"));
        let test = || opts.deploy(&service, Path::new("new"), old);
        assert_eq!(test().is_ok(), scenario == Ready);
        let report = opts
            .backup
            .backup_dir
            .read_dir()?
            .flatten()
            .map(|e| e.path())
            .find(|f| f.extension().is_some_and(|s| s == "json"))
            .unwrap();
        let data: Value = serde_json::from_slice(&fs::read(report)?)?;
        assert_eq!(data["result"], result);
        let actions = service.actions.borrow();
        if matches!(scenario, Changed | PreflightFailed) {
            assert!(actions.is_empty());
        } else if scenario == SchemaRace {
            assert_eq!(data["failed_stage"], "backup_database");
            assert_eq!(actions[..], ["stop", "stop", "start", "verify"]);
        } else if scenario == Interrupted {
            assert_eq!(data["failed_stage"], "start_candidate");
            assert_eq!(data["error"], "Release interrupted");
            assert_eq!(
                actions[..],
                ["stop", "new", "start", "stop", "old", "start", "verify"]
            );
        } else {
            assert_eq!(actions[..4], ["stop", "new", "start", "verify"]);
            if first {
                assert_eq!(actions[4..], ["stop", "unlink"]);
            } else if scenario != Ready {
                assert_eq!(actions[4..], ["stop", "old", "start", "verify"]);
            }
        }
        let value = |p: &Path| {
            backup::with_database(p, |db| {
                Ok(db.query_row("SELECT ts FROM probes", [], |r| r.get::<_, i64>(0))?)
            })
        };
        if matches!(
            scenario,
            Changed | PreflightFailed | SchemaRace | Interrupted
        ) {
            assert_eq!(value(&opts.database)?, 1);
            assert!(data["candidate_backup"].is_null());
        } else if matches!(scenario, Incompatible | BrokenSchema) {
            assert_eq!(value(&opts.database)?, 1);
            assert_eq!(
                value(
                    &opts
                        .backup
                        .backup_dir
                        .join(data["candidate_backup"].as_str().unwrap())
                )?,
                2
            );
        } else {
            assert_eq!(value(&opts.database)?, 2);
            assert!(data["candidate_backup"].is_null());
        }
        assert_eq!(opts.guard().exists(), scenario == FailedRollback);
        if scenario == FailedRollback {
            assert!(test().is_err());
        }
    }
    Ok(())
}
