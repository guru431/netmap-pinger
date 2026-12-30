use super::*;
use std::path::Path;

fn fixture(path: &Path) -> Result<App> {
    let app = App::new(
        crate::Store::open_service(path)?,
        path,
        true,
        chrono_tz::UTC,
        None,
    )?;
    {
        let mut c = app.core.lock().unwrap();
        c.clock = || 3_000_000.;
        let mut graph = Graph::parse(&serde_json::to_vec(&json!({
            "nodes":[
                {"id":"a","name":"First","x":0,"y":0,"addresses":["192.0.2.1"]},
                {"id":"b","name":"Second","x":0,"y":0,"addresses":["host.example"]}
            ],
            "settings":{"interval":15, "netwatch_minutes":1}
        }))?)?;
        graph.revision = 1;
        c.map(1).save(&c.maps[&1].graph, &graph, 900., 45., false)?;
        let runtime = c.maps.get_mut(&1).unwrap();
        runtime.graph = graph;
        runtime.policy = Policy(Some(vec![]), false);
    }
    Ok(app)
}

#[tokio::test]
async fn release_guard_allows_a_complete_round_but_defers_retention() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fixture.sqlite");
    let guard = dir.path().join("fixture.sqlite.deploying");
    std::fs::write(&guard, b"")?;
    assert!(crate::Store::open(&path).is_err());
    let app = fixture(&path)?;
    assert!(app.guarded()?);
    {
        let c = app.core.lock().unwrap();
        c.store.db.execute("INSERT INTO netwatch_delivery_events(message_id,node_id,node_name,event,queued_at,delivered_at) VALUES('keep','a','First','outage',100,110)", [])?;
    }
    initial_round(&app).await?;
    {
        let c = app.core.lock().unwrap();
        let state = &c.maps[&1];
        let health = state.monitor.health(&state.graph.settings);
        assert_eq!(health["status"], "ready");
        assert_eq!(health["progress"], 4);
        assert_eq!(health["completed_round"], 1);
        assert_eq!(health["completed"], 2);
        assert!(health["round_timings"][0]["phases"].get("dns").is_none());
        assert_eq!(
            c.store.db.query_row(
                "SELECT count(*) FROM probes WHERE detail=?",
                [DENIED],
                |r| r.get::<_, usize>(0)
            )?,
            2
        );
        assert_eq!(
            c.store.db.query_row(
                "SELECT count(*) FROM history WHERE target='' AND status='error'",
                [],
                |r| r.get::<_, usize>(0)
            )?,
            2
        );
        assert!(
            c.store
                .db
                .prepare("SELECT 1 FROM netwatch_delivery_events")?
                .exists([])?
        );
    }
    std::fs::remove_file(guard)?;
    initial_round(&app).await?;
    let c = app.core.lock().unwrap();
    assert!(
        !c.store
            .db
            .prepare("SELECT 1 FROM netwatch_delivery_events")?
            .exists([])?
    );
    Ok(())
}

#[tokio::test]
async fn conditional_snapshot_avoids_sql_until_freshness_or_access_changes() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    initial_round(&app).await?;
    let mut c = app.core.lock().unwrap();
    let access = (1, 2);
    let initial = c.state(1, 3_000_001., false, None, access)?;
    let token = initial["state_version"].as_str();
    assert_eq!(initial["counts"]["error"], 2);
    // Taking the tables out of scope proves conditional polling does not rescan them.
    c.store.db.execute_batch(
        "ALTER TABLE probes RENAME TO off_probes;
                              ALTER TABLE probe_memberships RENAME TO off_memberships",
    )?;
    let hit = c.state(1, 3_000_045., true, token, access)?;
    assert!(hit.get("nodes").is_none());
    assert_eq!(hit["state_version"], initial["state_version"]);
    assert!(c.state(1, 3_000_045., true, token, (1, 1)).is_err());
    c.store.db.execute_batch(
        "ALTER TABLE off_probes RENAME TO probes;
                              ALTER TABLE off_memberships RENAME TO probe_memberships",
    )?;
    let stale = c.state(1, 3_000_046., true, token, access)?;
    assert_eq!(stale["counts"]["stale"], 2);
    assert_ne!(stale["state_version"], initial["state_version"]);
    // When a round runs long, the same measurements can become fresh again.
    c.maps.get_mut(&1).unwrap().monitor.duration = 50.;
    let fresh = c.state(1, 3_000_047., true, stale["state_version"].as_str(), access)?;
    assert_eq!(fresh["counts"]["error"], 2);
    Ok(())
}

#[test]
fn batched_observations_keep_their_own_timestamps_and_monotonic_outage_duration() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    let mut c = app.core.lock().unwrap();
    c.mail.enabled = true;
    let Core {
        store, mail, maps, ..
    } = &mut *c;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    let runtime = maps.get_mut(&1).unwrap();
    let start = Instant::now();
    for elapsed in [0, 20, 40, 60] {
        let clock: fn() -> f64 = if elapsed == 0 { || 1030. } else { || 900. };
        let mut batch = [
            ("192.0.2.1".into(), Sample::new("down", None, "")),
            ("host.example".into(), Sample::new("up", Some(1.), "")),
        ];
        for (index, (_, sample)) in batch.iter_mut().enumerate() {
            sample.measured = Some(start + Duration::from_secs(elapsed + index as u64 * 10));
            sample.checked_at = if elapsed == 0 {
                1000. + 10. * index as f64
            } else {
                900.
            };
        }
        runtime.now(if elapsed == 0 { 999. } else { 900. });
        assert!(runtime.flush(map, clock, 1, &mut batch)?);
        runtime.finish(
            map,
            clock,
            mail,
            false,
            batch.into_iter().collect(),
            json!({}),
        )?;
        let episodes = map
            .db
            .query_row("SELECT count(*) FROM netwatch_outbox", [], |r| {
                r.get::<_, usize>(0)
            })?;
        assert_eq!(episodes, usize::from(elapsed == 60));
    }
    assert!(runtime.monitor.clock_error);
    assert_eq!(
        map.db.query_row(
            "SELECT started_at FROM netwatch_outages WHERE node_id='a'",
            [],
            |r| r.get::<_, f64>(0)
        )?,
        1000.
    );
    assert_eq!(
        map.db.query_row(
            "SELECT started_at FROM history WHERE node_id='b' AND target=''",
            [],
            |r| r.get::<_, f64>(0)
        )?,
        1010.
    );
    let last = runtime.now(900.);
    assert!(last > 1030.);
    assert!(runtime.now(900.) > last);
    assert_eq!(runtime.now(1040.), 1040.);
    assert!(!runtime.monitor.clock_error);
    Ok(())
}
