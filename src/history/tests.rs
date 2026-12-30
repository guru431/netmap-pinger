use super::*;
use crate::store::Store;
use rusqlite::{Connection, StatementStatus};

pub(super) fn fixture() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    Store::register(&db)?;
    db.execute_batch(include_str!("../schema.sql"))?;
    db.execute(
        "INSERT INTO topology VALUES(1,0,?)",
        [serde_json::to_string(&Graph::default())?],
    )?;
    Ok(db)
}

#[test]
fn interval_selection_skips_unrelated_nodes_and_closed_periods() -> Result<()> {
    let db = fixture()?;
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<6000)
        INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
        SELECT i,'Node','a.test','up',10,20,30 FROM n",
    )?;
    for (node, since, expected) in [(Some("10"), 0., 1), (Some("10"), 29., 1), (None, 31., 0)] {
        let target = node.map(|_| "a.test");
        let sql = intervals(
            node.is_some(),
            false,
            target.is_some(),
            "address",
            Report::Events,
        );
        let mut stmt = db.prepare(&sql)?;
        let result = stmt
            .query_map(
                params![
                    1,
                    40.,
                    45.,
                    since,
                    40.,
                    node,
                    None::<&str>,
                    "address",
                    target,
                    false,
                    None::<&str>,
                    None::<f64>,
                    0,
                    201
                ],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        assert_eq!(result.len(), expected);
        // Count SQLite VM instructions, independent of host timing.
        assert!(stmt.get_status(StatementStatus::VmStep) < 2_000);
    }
    Ok(())
}

#[test]
fn pages_search_unicode_and_removed_nodes_without_crossing_map_boundaries() -> Result<()> {
    let db = fixture()?;
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<51)
        INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
        SELECT i,'Straße','','down',100,105,110 FROM n;
        INSERT INTO history(map_id,node_id,node_name,target,status,started_at,last_at,ended_at)
            VALUES (2,'private','Straße','','down',100,105,110);
         INSERT INTO node_context VALUES(1,'51',108,'Final label','HQ',0),
             (1,'50',108,'ᲗᲑᲘᲚᲘᲡᲘ','HQ',0);",
    )?;
    let map = Map { db: &db, id: 1 };
    let search = |raw: &str| map.search(Search::new(&Query::parse(raw))?, 130.);
    let first = search("q=STRASSE")?;
    assert_eq!(first["items"].as_array().unwrap().len(), 50);
    assert_eq!(first["items"][0]["id"], 51);
    let more = search(&format!(
        "q=STRASSE&cursor={}",
        first["next_cursor"].as_str().unwrap()
    ))?;
    assert_eq!(more["items"].as_array().unwrap().len(), 1);
    assert_eq!(more["items"][0]["id"], 1);
    assert_eq!(search("q=final")?["items"][0]["node_name"], "Straße");
    assert_eq!(search("q=თბილისი")?["items"][0]["node_id"], "50");
    assert_eq!(search("q=%20%20&cursor=x")?["items"], json!([]));
    let cursor = BASE64.encode("[true,4]");
    assert!(search(&format!("q=final&cursor={cursor}")).is_err());
    Ok(())
}

#[tokio::test]
async fn excessive_details_truncate_exports_at_batch_boundary_and_reject_pages() -> Result<()> {
    async fn export(store: &Store, text: &str) -> Result<Value> {
        let reader = store.report_reader(1, 0)?;
        let q = Query::parse(text);
        let body = stream(move |sink| {
            (Map { db: &reader, id: 1 }).download(
                Filters::new(&q, 510., false)?,
                510.,
                45.,
                "UTC",
                sink,
            )
        })
        .await?;
        let bytes = axum::body::to_bytes(body, crate::model::MAX_BODY).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }
    let store = Store::open(std::path::Path::new(":memory:"))?;
    let db = &store.db;
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<501)
         INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
         SELECT i,'N','a.test','down',1,502,503 FROM n;
         WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<502)
         INSERT INTO history_detail SELECT 1,i,'changed' FROM n;",
    )?;
    let map = Map { db, id: 1 };
    assert!(
        map.history(
            Filters::new(&Query::parse("node_id=1"), 510., false)?,
            510.,
            45.
        )
        .is_err()
    );
    let result = export(&store, "download=True&cursor=invalid").await?;
    assert_eq!(result["truncated"], true);
    assert_eq!(result["timezone"], "UTC");
    assert_eq!(result["items"].as_array().unwrap().len(), 500);
    db.execute("DELETE FROM history_detail WHERE observed_at=502", [])?;
    let export = export(&store, "download=true&node_ids=1&node_ids=3").await?;
    assert!(export.get("truncated").is_none());
    assert_eq!(export["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        export["items"][1]["detail_changes"]
            .as_array()
            .unwrap()
            .len(),
        500
    );
    Ok(())
}

#[test]
fn detail_baselines_and_clipped_maintenance_are_independent_of_page_filters() -> Result<()> {
    let db = fixture()?;
    let map = Map { db: &db, id: 1 };
    let item = ("node", "Name", "host.example");
    for (ts, status, detail) in [
        (100., "down", "first"),
        (115., "down", "second"),
        (130., "down", "third"),
        (135., "up", ""),
    ] {
        map.record(item, status, ts, 45., detail)?;
    }
    db.execute_batch("INSERT INTO node_context VALUES (1,'node',100,'Name','Old',1),(1,'node',120,'Name','New',0);
         INSERT INTO maintenance_windows(map_id,node_id,site,since,until,reason,suppress_mail)
         VALUES (1,NULL,'Old',105,150,'work',0),(1,'node',NULL,118,125,'work',0);")?;
    let query = |start, end| {
        let q = Query::parse(&format!(
            "node_id=node&target=host.example&status=down&limit=1&since={start}&until={end}"
        ));
        map.history(Filters::new(&q, 145., false)?, 145., 45.)
    };
    let report = query(116, 140)?;
    assert_eq!(report["items"][0]["detail"], "second");
    assert_eq!(
        report["items"][0]["detail_changes"],
        json!([{"observed_at":130.,"detail":"third"}])
    );
    assert_eq!(report["work_spans"], json!([[116., 125.]]));
    assert_eq!(report["summary"]["states"], json!({"down":19.,"up":5.}));
    assert_eq!(
        report["summary"]["states_during_maintenance"],
        json!({"down":9.})
    );
    assert_eq!(query(102, 115)?["items"][0]["detail_changes"], json!([]));
    assert!(map.record(item, "invalid", 200., 45., "").is_err());
    Ok(())
}

#[test]
fn work_windows_follow_site_changes_deletions_and_legacy_membership() -> Result<()> {
    let db = fixture()?;
    let map = Map { db: &db, id: 1 };
    db.execute(
        "UPDATE topology SET body=? WHERE id=1",
        [r#"{"nodes":[
        {"id":"old","name":"Existing","x":0,"y":0,"site":"A","addresses":["fe80::a%eth0"]},
        {"id":"new","name":"Added","x":1,"y":0,"site":"A"}
    ]}"#],
    )?;
    db.execute_batch(
        "INSERT INTO topology SELECT 2,revision,body FROM topology WHERE id=1;
         INSERT INTO node_context VALUES
            (1,'old',100,'Old','A',0),(1,'old',120,'Old','B',0),
            (1,'old',130,NULL,NULL,0),(1,'old',160,'Existing','A',1),
            (1,'new',100,'Added','A',1);
         INSERT INTO maintenance_windows(map_id,node_id,site,since,until,reason,suppress_mail) VALUES
            (1,NULL,'A',10,170,'site A',0),
            (1,NULL,'B',125,150,'site B',0),
            (1,'old',NULL,128,140,'node',0),
            (2,NULL,'A',150,200,'unrelated',0);"
    )?;
    assert_eq!(
        map.work_spans("old", 75., 180.)?,
        (vec![(75., 120.), (125., 140.), (160., 170.)], true)
    );
    assert_eq!(
        map.work_spans("new", 75., 180.)?,
        (vec![(100., 170.)], false)
    );
    assert_eq!(
        map.work_spans("old", 125., 155.)?,
        (vec![(125., 140.)], false)
    );
    Ok(())
}

#[test]
fn site_overlap_counts_distinct_nodes_and_preserves_virtual_gaps() -> Result<()> {
    let db = fixture()?;
    let map = Map { db: &db, id: 1 };
    let graph = Graph::parse(
        br#"{"nodes":[
        {"id":"a","name":"A","x":0,"y":0,"site":"HQ"},
        {"id":"b","name":"B","x":1,"y":0,"site":"HQ"},
        {"id":"c","name":"C","x":2,"y":0,"site":"HQ"}
    ]}"#,
    )?;
    for (node, start, end) in [("a", 10., 35.), ("b", 15., 25.), ("c", 25., 40.)] {
        map.record((node, node, ""), "down", start, 45., "")?;
        map.record((node, node, ""), "up", end, 45., "")?;
    }
    db.execute(
        "UPDATE topology SET body=? WHERE id=1",
        [serde_json::to_string(&graph)?],
    )?;
    let query = Query::parse("since=0&until=110");
    let report = map.history(Filters::new(&query, 110., true)?, 110., 45.)?;
    let items = report["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["status"], "gap");
    assert_eq!(items[0]["overlap_seconds"], 75.);
    assert_eq!(items[0]["peak_nodes"], 3);
    assert!(items[0]["members"][0]["id"].as_i64().unwrap() < 0);
    assert_eq!(items[1]["status"], "down");
    assert_eq!(items[1]["overlap_seconds"], 20.);
    assert_eq!(items[1]["peak_nodes"], 2);
    Ok(())
}
