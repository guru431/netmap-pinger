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
        let sql = intervals(node.is_some(), false, target.is_some(), "address");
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
        INSERT INTO node_context VALUES(1,'51',108,'Final label','HQ',0);",
    )?;
    let map = Map { db: &db, id: 1 };
    let first = map.search(&Query::parse("q=STRASSE"), 130.)?;
    assert_eq!(first["items"].as_array().unwrap().len(), 50);
    assert_eq!(first["items"][0]["id"], 51);
    let more = map.search(
        &Query::parse(&format!(
            "q=STRASSE&cursor={}",
            first["next_cursor"].as_str().unwrap()
        )),
        130.,
    )?;
    assert_eq!(more["items"].as_array().unwrap().len(), 1);
    assert_eq!(more["items"][0]["id"], 1);
    assert_eq!(
        map.search(&Query::parse("q=final"), 130.)?["items"][0]["node_name"],
        "Straße"
    );
    assert_eq!(
        map.search(&Query::parse("q=%20%20&cursor=x"), 130.)?["items"],
        json!([])
    );
    let cursor = BASE64.encode("[true,4]");
    assert!(
        map.search(&Query::parse(&format!("q=final&cursor={cursor}")), 130.)
            .is_err()
    );
    Ok(())
}

#[test]
fn excessive_details_truncate_exports_at_batch_boundary_and_reject_pages() -> Result<()> {
    let db = fixture()?;
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<501)
         INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
         SELECT i,'N','a.test','down',1,502,503 FROM n;
         WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<502)
         INSERT INTO history_detail SELECT 1,i,'changed' FROM n;",
    )?;
    let map = Map { db: &db, id: 1 };
    let graph = Graph::default();
    let query = |text: &str| map.history(&Query::parse(text), &graph, 510., 45., false, "UTC");
    assert!(query("node_id=1").is_err());
    let export = query("download=True&cursor=invalid")?;
    assert_eq!(export["truncated"], true);
    assert_eq!(export["timezone"], "UTC");
    assert_eq!(export["items"].as_array().unwrap().len(), 500);
    db.execute("DELETE FROM history_detail WHERE observed_at=502", [])?;
    let export = query("download=true&node_ids=1&node_ids=3")?;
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
    let graph = Graph::default();
    let query = |start, end| {
        map.history(
            &Query::parse(&format!(
                "node_id=node&target=host.example&status=down&limit=1&since={start}&until={end}"
            )),
            &graph,
            145.,
            45.,
            false,
            "UTC",
        )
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
