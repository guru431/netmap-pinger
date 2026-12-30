use super::*;
use crate::api::status;

#[test]
fn report_keeps_its_snapshot_without_holding_the_writer() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for path in [Path::new(":memory:"), &temp.path().join("live.sqlite")] {
        let store = Store::open(path)?;
        let map = Map {
            db: &store.db,
            id: 1,
        };
        let graph = map.graph()?;
        map.record(("n", "Node", "host.example"), "up", 100., 45., "")?;
        let reader = store.report_reader(1, graph.revision)?;
        assert!(reader.execute("DELETE FROM history", []).is_err());
        map.record(("n", "Node", "host.example"), "down", 110., 45., "")?;
        let snapshot = Map { db: &reader, id: 1 };
        assert_eq!(snapshot.latest()?, Some(100.));
        assert_eq!(map.latest()?, Some(110.));
        let err = store.report_reader(1, graph.revision + 1).unwrap_err();
        assert_eq!(status(&err), Some(409));
        assert_eq!(
            reader.query_row("SELECT casefold('Straße')", [], |row| row
                .get::<_, String>(0))?,
            "strasse"
        );
    }
    Ok(())
}

#[test]
fn only_the_service_can_open_a_guarded_database_and_it_still_locks_it() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = temp.path().join("service.sqlite");
    fs::write(temp.path().join("service.sqlite.deploying"), [])?;
    assert!(Store::open(&db).is_err());
    assert!(!db.exists());
    let store = Store::open_service(&db)?;
    assert!(Store::open_service(&db).is_err());
    drop(store);
    assert!(Store::open(&db).is_err());
    Ok(())
}

#[test]
fn nested_topology_save_cleans_only_orphaned_probes_and_joins_the_outer_rollback() -> Result<()> {
    let store = Store::open(Path::new(":memory:"))?;
    let db = &store.db;
    db.execute_batch(
        "INSERT INTO topology SELECT 2,revision,body FROM topology WHERE id=1;
         INSERT INTO probes VALUES
           (1,'removed.example','down',30,NULL,''),
           (1,'live.example','up',30,1,''),
           (2,'removed.example','up',30,2,'');",
    )?;
    let map = Map { db, id: 1 };
    let original = map.graph()?;
    let updated = Graph::parse(br#"{"revision":1,"nodes":[{"id":"a","name":"A","x":0,"y":0,"addresses":["live.example"]}]}"#)?;
    let outer = db.unchecked_transaction()?;
    map.save(&original, &updated, 45., 45., true)?;
    assert_eq!(map.graph()?.revision, 1);
    assert_eq!(
        rows(db, "SELECT map_id,target FROM probes ORDER BY map_id", [])?,
        vec![
            json!({"map_id":1,"target":"live.example"}),
            json!({"map_id":2,"target":"removed.example"})
        ],
    );
    outer.rollback()?;
    assert_eq!(map.graph()?.revision, 0);
    assert_eq!(
        db.query_row("SELECT count(*) FROM probes", [], |r| r.get::<_, usize>(0))?,
        3
    );
    assert!(!db.prepare("SELECT 1 FROM topology_backups")?.exists([])?);
    Ok(())
}
