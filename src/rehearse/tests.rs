use super::*;

#[test]
fn legacy_database_changes_only_inside_the_copy() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("legacy.sqlite");
    Connection::open(&source)?.execute_batch(r#"
        CREATE TABLE topology (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER, body TEXT);
        INSERT INTO topology VALUES(1,7,'{"name":"Private","nodes":[],"edges":[]}');
        CREATE TABLE probes (target TEXT PRIMARY KEY, status TEXT, checked_at REAL, rtt_ms REAL, detail TEXT);
        CREATE TABLE history (id INTEGER PRIMARY KEY, node_id TEXT, node_name TEXT, target TEXT,
            status TEXT, started_at REAL, last_at REAL, ended_at REAL, initial INTEGER, detail TEXT);
        INSERT INTO history VALUES(1,'n','Private','192.0.2.1','down',100,105,NULL,1,'test');
    "#)?;
    let before = fs::read(&source)?;
    let result = report(&source, 120.)?;
    assert_ne!(result["before"], result["after"]);
    assert_eq!(result["contents"]["differences"], json!([]));
    assert_eq!(
        result["contents"]["before"]["history"]["by_map"]["1"],
        json!({"count":1,"first_at":100.,"last_at":105.})
    );
    assert_eq!(
        result["contents"]["after"]["topologies"]["1"]["revision"],
        7
    );
    assert!(!result.to_string().contains("Private"));
    assert_eq!(fs::read(&source)?, before);
    assert_eq!(temp.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn newly_applied_archival_pause_is_reported_as_a_difference() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("fixture.sqlite");
    let mut store = Store::open(&source)?;
    let db = &mut store.db;
    accounts::init_at(db, 100.)?;
    db.execute(
        "INSERT INTO users (username,password_hash,admin) VALUES ('owner','fixture',0)",
        [],
    )?;
    let id = accounts::insert_map(db, &Graph::default(), Some(1))?;
    (Map { db, id }).record(("a", "A", "192.0.2.7"), "up", 100., 45., "")?;
    db.execute("INSERT INTO map_archives VALUES (?)", [id])?;
    drop(store);
    let before = fs::read(&source)?;
    let result = report(&source, 110.)?;
    assert_eq!(result["contents"]["differences"], json!(["history"]));
    assert_eq!(result["contents"]["before"]["history"]["count"], 1);
    assert_eq!(result["contents"]["after"]["history"]["count"], 2);
    assert_eq!(fs::read(&source)?, before);
    assert!(!sidecar(&source, "-wal").exists() && !sidecar(&source, "-shm").exists());
    Ok(())
}

#[test]
fn refuses_map_archives_and_foreign_key_violations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("fixture.sqlite");
    let store = Store::open(&path)?;
    store
        .db
        .execute("CREATE TABLE map_data (version, map_id, graph)", [])?;
    drop(store);
    assert!(
        report(&path, 100.)
            .unwrap_err()
            .to_string()
            .contains("complete Netmap")
    );
    let db = Connection::open(&path)?;
    db.execute_batch(
        "PRAGMA foreign_keys=OFF;
        DROP TABLE map_data;
        INSERT INTO history_detail VALUES(999,100,'invalid');",
    )?;
    drop(db);
    assert!(
        report(&path, 100.)
            .unwrap_err()
            .to_string()
            .contains("foreign_key_check")
    );
    Ok(())
}
