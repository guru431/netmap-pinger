use super::*;
use std::fs;

#[test]
fn export_never_silently_repairs_the_source_graph() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("legacy.sqlite");
    let output = temp.path().join("archive.sqlite");
    let store = Store::open(&source)?;
    let db = &store.db;
    db.execute(
        "UPDATE topology SET body=? WHERE id=1",
        [r#"{"nodes":[{"id":"a","name":"A","x":1,"y":1,"addresses":["fe80::a%eth0"]}]}"#],
    )?;
    // The server can display this legacy map safely, but exporting the
    // repaired in-memory version would lose an address without warning.
    assert!((Map { db, id: 1 }).graph()?.nodes[0].addresses.is_empty());
    assert!(export(&source, 1, &output, || 110.).is_err());
    assert!(!output.exists());
    Ok(())
}

#[test]
fn snapshot_uses_latest_measurement_and_keeps_existing_pauses() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("source.sqlite");
    let output = temp.path().join("archive.sqlite");
    let store = Store::open(&source)?;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    map.record(("n", "Node", ""), "paused", 100., 45., "Владелец отключён")?;
    map.record(("n", "Node", "192.0.2.1"), "up", 100., 45., "")?;
    map.aggregate("192.0.2.1", "up", 120., Some(1.25))?;
    map.aggregate("192.0.2.1", "up", 180., Some(0.))?;
    map.aggregate("192.0.2.1", "error", 181., None)?;
    export(&source, 1, &output, || 110.)?;
    let report = verify(&output)?;
    assert_eq!(report["added_pauses"], 1);
    assert_eq!(report["statistics"]["last_at"], 181.);
    let archive = read_only(&output)?;
    assert_eq!(
        archive.query_row("SELECT captured_at FROM map_data", [], |r| r
            .get::<_, f64>(0))?,
        181.
    );

    let mut store = Store::open(Path::new(":memory:"))?;
    let db = &mut store.db;
    accounts::init_at(db, 181.)?;
    db.execute(
        "INSERT INTO users (username,password_hash,admin) VALUES ('owner','fixture',0)",
        [],
    )?;
    let restored = restore_archive(db, &archive, "owner", || 200.)?;
    assert_eq!(
        rows(
            db,
            "SELECT status,started_at,ended_at FROM history WHERE map_id=? AND target<>'' ORDER BY id",
            [restored.id]
        )?,
        vec![
            json!({"status":"up", "started_at":100., "ended_at":100.}),
            json!({"status":"gap", "started_at":100., "ended_at":181.}),
            json!({"status":"paused", "started_at":181., "ended_at":null}),
        ]
    );
    assert_eq!(
        db.query_row(
            "SELECT detail FROM history WHERE map_id=? AND target=''",
            [restored.id],
            |r| r.get::<_, String>(0)
        )?,
        "Владелец отключён"
    );
    Ok(())
}

#[test]
fn refuse_uninitialized_destination_without_altering_it() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("source.sqlite");
    let backup = temp.path().join("archive.sqlite");
    let other = temp.path().join("unrelated.sqlite");
    let _source = Store::open(&source)?;
    export(&source, 1, &backup, || 100.)?;
    Connection::open(&other)?.execute("CREATE TABLE unrelated(example)", [])?;
    let before = fs::read(&other)?;
    let error = restore(&other, &backup, "missing", false).unwrap_err();
    assert!(error.to_string().contains("initialized Netmap"));
    assert_eq!(fs::read(&other)?, before);
    let alias = temp.path().join("alias.sqlite");
    fs::hard_link(&backup, &alias)?;
    assert!(
        restore(&alias, &backup, "owner", false)
            .unwrap_err()
            .to_string()
            .contains("separate files")
    );
    Ok(())
}
