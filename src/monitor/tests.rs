use super::*;
use crate::tests::request;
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

async fn save(app: &App, graph: &Graph) {
    let response = request(app, "PUT", "/api/map", json!(graph), Some(&app.generation)).await;
    assert_eq!(response.0, 200);
}

#[tokio::test]
async fn edit_keeps_unchanged_bindings_and_never_reattributes_an_inflight_sample() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    let mut graph = {
        let mut c = app.core.lock().unwrap();
        let rt = c.maps.get_mut(&1).unwrap();
        rt.monitor.index(&rt.graph);
        rt.monitor.polling = true;
        rt.monitor.round_number = 1;
        rt.monitor.requested.insert(1);
        rt.graph.clone()
    };
    graph.nodes.reverse();
    graph.nodes[0].enabled = false;
    graph.nodes[1].x += 10.;
    graph.settings.timeout = 4.;
    save(&app, &graph).await;
    graph.revision += 1;
    graph.nodes[0].enabled = true;
    graph.nodes[0].addresses.push("192.0.2.1".into());
    save(&app, &graph).await;

    let mut c = app.core.lock().unwrap();
    let Core {
        store, mail, maps, ..
    } = &mut *c;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    let rt = maps.get_mut(&1).unwrap();
    let mut batch = [
        ("192.0.2.1".into(), Sample::new("down", None, "")),
        ("host.example".into(), Sample::new("up", Some(1.), "")),
    ];
    for (_, sample) in &mut batch {
        sample.measured = Some(Instant::now());
        sample.checked_at = 3_000_000.;
    }
    assert!(rt.flush(map, || 3_000_001., 1, &mut batch)?);
    assert!(batch[0].1.measured.is_some());
    assert!(batch[1].1.measured.is_none());
    rt.finish(
        map,
        || 3_000_001.,
        mail,
        false,
        batch.into_iter().collect(),
        json!({}),
    )?;
    assert_eq!(rt.monitor.manual_completions[&1], 3_000_001.);
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM probes", [], |r| r.get::<_, usize>(0))?,
        1
    );
    assert_eq!(
        store.db.query_row(
            "SELECT count(*) FROM history WHERE node_id='a' AND status='down'",
            [],
            |r| r.get::<_, usize>(0)
        )?,
        2
    );
    assert!(
        !store
            .db
            .prepare("SELECT 1 FROM history WHERE node_id='b' AND status IN ('up','down')")?
            .exists([])?
    );
    let state = c.state(1, 3_000_001., false, None, None, (1, 2))?;
    assert_eq!(state["nodes"]["a"]["status"], "down");
    for address in state["nodes"]["b"]["addresses"].as_array().unwrap() {
        assert_eq!(address["status"], "unknown");
    }
    Ok(())
}

#[tokio::test]
async fn removing_waiting_dns_work_finishes_the_round_and_schedules_one_follow_up() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    // Neither target can reach the network. The literal is outside the policy
    // and no DNS permit becomes available while this test is running.
    let _slots = app.pools.initial.dns.acquire_many(3).await?;
    let mut graph = {
        let mut c = app.core.lock().unwrap();
        let rt = c.maps.get_mut(&1).unwrap();
        rt.policy = Policy(Some(vec!["198.51.100.0/24".parse()?]), false);
        rt.graph.clone()
    };
    let worker = app.clone();
    let round = tokio::spawn(async move { initial_round(&worker).await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !app.core.lock().unwrap().maps[&1].monitor.polling {
            tokio::task::yield_now().await;
        }
        graph.nodes[1].enabled = false;
        save(&app, &graph).await;
        round.await??;
        let wake = app.core.lock().unwrap().maps[&1].wake.clone();
        wake.notified().await;
        initial_round(&app).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let c = app.core.lock().unwrap();
    let monitor = &c.maps[&1].monitor;
    assert_eq!(monitor.completed_round, 2);
    assert_eq!(monitor.targets, 1);
    for timing in &monitor.timings {
        assert_eq!(timing["phases"]["worker_wait"]["count"], 1);
        assert!(timing["phases"].get("dns").is_none());
    }
    let state = c.state(1, 3_000_001., false, None, None, (1, 2))?;
    assert_eq!(state["nodes"]["b"]["status"], "paused");
    Ok(())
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
        let health = state.monitor.health(&state.graph.settings, (c.clock)());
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
async fn serial_polling_uses_first_occurrence_in_map_order_for_shared_targets() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    let mut graph = app.core.lock().unwrap().maps[&1].graph.clone();
    graph.settings.concurrency = 1;
    graph.nodes.reverse();
    graph.nodes[0].addresses.push("192.0.2.1".into());
    save(&app, &graph).await;
    initial_round(&app).await?;
    let c = app.core.lock().unwrap();
    let targets = c
        .store
        .db
        .prepare("SELECT target FROM probes ORDER BY checked_at")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(targets, ["host.example", "192.0.2.1"]);
    assert_eq!(c.maps[&1].monitor.completed, 2);
    Ok(())
}

#[tokio::test]
async fn health_uses_wall_time_when_only_last_observations_are_available() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    for (progress, expected) in [
        (None, "stale"),
        (Some(44.), "ready"),
        (Some(46.), "stalled"),
    ] {
        {
            let mut c = app.core.lock().unwrap();
            let m = &mut c.maps.get_mut(&1).unwrap().monitor;
            m.last_completed = Some(2_999_900.);
            m.last_progress = progress.map(|age| 3_000_000. - age);
            m.polling = progress.is_some();
        }
        let response = request(&app, "GET", "/api/health", Value::Null, None).await;
        assert_eq!(response.0, if expected == "ready" { 200 } else { 503 });
        assert_eq!(response.2["status"], expected);
        assert_eq!(response.2["data_age"], 100.);
    }
    Ok(())
}

#[tokio::test]
async fn operations_preserves_collector_health_when_queue_read_fails() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    initial_round(&app).await?;
    app.core
        .lock()
        .unwrap()
        .store
        .db
        .execute_batch("ALTER TABLE netwatch_outbox RENAME TO off_outbox")?;
    let (status, _, info) = request(&app, "GET", "/api/operations", Value::Null, None).await;
    assert_eq!(status, 200);
    assert_eq!(info["maps"][0]["collector"]["status"], "ready");
    assert_eq!(info["mail"]["status"], "database_error");
    assert_eq!(info["mail"]["queued"], Value::Null);
    assert_eq!(info["mail"]["oldest_age"], Value::Null);
    let c = app.core.lock().unwrap();
    c.store
        .db
        .execute_batch("ALTER TABLE topology RENAME TO off_topology")?;
    assert!(c.mail_info(3_000_001.).is_err());
    Ok(())
}

#[tokio::test]
async fn conditional_state_tracks_selection_and_live_delivery_details() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    let selected = request(&app, "GET", "/api/state?selected_node=a", Value::Null, None)
        .await
        .2;
    let poll = |node| {
        format!(
            "/api/state?generation={}&revision=1&state_version={}&selected_node={node}",
            app.generation,
            selected["state_version"].as_str().unwrap()
        )
    };
    let hit = request(&app, "GET", &poll("a"), Value::Null, None).await.2;
    assert!(hit.get("nodes").is_none());
    let changed = request(&app, "GET", &poll("b"), Value::Null, None).await.2;
    assert!(changed["nodes"]["b"]["netwatch"].is_object());
    assert!(changed["nodes"]["a"].get("netwatch").is_none());
    assert_ne!(changed["state_version"], selected["state_version"]);
    app.core.lock().unwrap().mail.enabled = true;
    let refreshed = request(&app, "GET", &poll("a"), Value::Null, None).await.2;
    assert!(refreshed["nodes"]["a"]["netwatch"].is_object());
    Ok(())
}

#[tokio::test]
async fn conditional_snapshot_avoids_sql_until_freshness_or_access_changes() -> Result<()> {
    let app = fixture(Path::new(":memory:"))?;
    initial_round(&app).await?;
    let mut c = app.core.lock().unwrap();
    let access = (1, 2);
    let initial = c.state(1, 3_000_001., false, None, None, access)?;
    let token = initial["state_version"].as_str();
    assert_eq!(initial["counts"]["error"], 2);
    // Taking the tables out of scope proves conditional polling does not rescan them.
    c.store.db.execute_batch(
        "ALTER TABLE probes RENAME TO off_probes;
                              ALTER TABLE probe_memberships RENAME TO off_memberships",
    )?;
    let hit = c.state(1, 3_000_045., true, token, None, access)?;
    assert!(hit.get("nodes").is_none());
    assert_eq!(hit["state_version"], initial["state_version"]);
    assert!(c.state(1, 3_000_045., true, token, None, (1, 1)).is_err());
    c.store.db.execute_batch(
        "ALTER TABLE off_probes RENAME TO probes;
                              ALTER TABLE off_memberships RENAME TO probe_memberships",
    )?;
    let stale = c.state(1, 3_000_046., true, token, None, access)?;
    assert_eq!(stale["counts"]["stale"], 2);
    assert_ne!(stale["state_version"], initial["state_version"]);
    // When a round runs long, the same measurements can become fresh again.
    c.maps.get_mut(&1).unwrap().monitor.duration = 50.;
    let fresh = c.state(
        1,
        3_000_047.,
        true,
        stale["state_version"].as_str(),
        None,
        access,
    )?;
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
