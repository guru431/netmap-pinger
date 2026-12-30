use super::*;
use crate::{accounts, store::rows};
use serde_json::json;

fn legacy() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.execute_batch(r#"
        CREATE TABLE topology (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER, body TEXT);
        INSERT INTO topology VALUES(1,7,'{"name":"Lab","nodes":[{"id":"a","name":"A","site":"HQ","addresses":["192.0.2.7"],"x":1,"y":1}]}');
        CREATE TABLE probes (target TEXT PRIMARY KEY, status TEXT, checked_at REAL, rtt_ms REAL, detail TEXT);
        INSERT INTO probes VALUES ('192.0.2.7','up',1201,4,'sample');
        CREATE TABLE history (id INTEGER PRIMARY KEY, node_id TEXT, node_name TEXT, target TEXT,
            status TEXT, started_at REAL, last_at REAL, ended_at REAL, initial INTEGER, detail TEXT);
        CREATE UNIQUE INDEX history_open ON history(node_id,target) WHERE ended_at IS NULL;
        INSERT INTO history VALUES(2,'a','A','192.0.2.7','up',1200,1201,NULL,1,'sample');
        CREATE TABLE history_detail (history_id INTEGER, observed_at REAL, detail TEXT, PRIMARY KEY(history_id,observed_at));
        INSERT INTO history_detail VALUES(2,1200,'start');
        CREATE TABLE probe_statistics (target TEXT,resolution INTEGER,bucket INTEGER,sent INTEGER,
            received INTEGER,errors INTEGER,minimum REAL,maximum REAL,total REAL,squares REAL,
            histogram TEXT,first_at REAL,last_at REAL,PRIMARY KEY(target,resolution,bucket));
        CREATE INDEX probe_statistics_expiry ON probe_statistics(resolution,bucket);
        INSERT INTO probe_statistics VALUES('192.0.2.7',300,1200,1,1,0,4,4,4,16,'{"26":1}',1201,1201);
        CREATE TABLE maintenance_windows (id INTEGER PRIMARY KEY, map_id INTEGER REFERENCES topology(id),
            node_id TEXT,site TEXT,since REAL,until REAL,reason TEXT,suppress_mail INTEGER);
        CREATE INDEX maintenance_map_time ON maintenance_windows(map_id,until,since);
        INSERT INTO maintenance_windows VALUES(42,1,'a',NULL,100,200,'test',1);
        CREATE TABLE netwatch_outages(node_id TEXT PRIMARY KEY,started_at REAL,last_down_at REAL,announced INTEGER);
        INSERT INTO netwatch_outages VALUES('a',100,105,1);
        CREATE TABLE netwatch_outbox(id INTEGER PRIMARY KEY,message_id TEXT,subject TEXT,body TEXT);
        INSERT INTO netwatch_outbox VALUES(5,'msg','test','body');
    "#)?;
    Ok(db)
}

#[test]
fn historical_data_remains_on_map_one_across_repeated_upgrades() -> Result<()> {
    let mut db = legacy()?;
    initialize(&mut db, 1300.)?;
    accounts::init_at(&mut db, 1300.)?;
    initialize(&mut db, 1400.)?;
    let graph = (Map { db: &db, id: 1 }).graph()?;
    assert_eq!(graph.name, "Lab");
    assert_eq!(graph.revision, 7);
    assert_eq!(
        rows(
            &db,
            "SELECT node_id,changed_at,site,added FROM node_context",
            []
        )?,
        [json!({"node_id":"a","site":"HQ","changed_at":1300.,"added":0})]
    );
    assert_eq!(
        rows(&db, "SELECT map_id,rtt_ms FROM probes", [])?,
        [json!({"map_id":1,"rtt_ms":4.})]
    );
    assert_eq!(
        rows(&db, "SELECT map_id,received FROM probe_statistics", [])?,
        [json!({"map_id":1,"received":1})]
    );
    assert_eq!(
        rows(
            &db,
            "SELECT h.map_id,d.detail FROM history h JOIN history_detail d ON h.id=d.history_id",
            []
        )?,
        [json!({"map_id":1,"detail":"start"})]
    );
    assert_eq!(
        rows(
            &db,
            "SELECT id,version,suppress_mail FROM maintenance_windows",
            []
        )?,
        [json!({"id":42,"version":0,"suppress_mail":1})]
    );
    db.execute(
        "INSERT INTO maintenance_windows(map_id,node_id,since,until,reason,suppress_mail)
                VALUES(1,'a',200,300,'work',0)",
        [],
    )?;
    assert!(db.last_insert_rowid() > 1_i64 << 40);
    assert_eq!(
        rows(&db, "SELECT announced,elapsed FROM netwatch_outages", [])?,
        [json!({"announced":1,"elapsed":null})]
    );
    assert_eq!(
        rows(
            &db,
            "SELECT queued_at,attempts,retry_at FROM netwatch_outbox",
            []
        )?,
        [json!({"queued_at":null,"attempts":0,"retry_at":0.})]
    );
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        2
    );
    assert_eq!(
        db.query_row(
            "SELECT name FROM pragma_index_info('probe_statistics_expiry') WHERE seqno=0",
            [],
            |r| r.get::<_, String>(0)
        )?,
        "map_id"
    );
    let other = accounts::insert_map(&db, &Graph::default(), None)?;
    (Map { db: &db, id: other }).record(("a", "B", "192.0.2.7"), "down", 1500., 45., "")?;
    assert_eq!(
        rows(&db, "SELECT map_id FROM history ORDER BY map_id", [])?,
        [json!({"map_id":1}), json!({"map_id":other})]
    );
    assert!(rows(&db, "PRAGMA foreign_key_check", [])?.is_empty());
    Ok(())
}

#[test]
fn delivery_events_migrate_by_name_to_composite_key() -> Result<()> {
    for (columns, tail, expected) in [
        (
            "attempts INTEGER,delivered_at REAL",
            "3,150",
            json!({"attempts":3,"delivered_at":150.,"failure":null}),
        ),
        (
            "delivered_at REAL,failure TEXT",
            "NULL,'SMTPError'",
            json!({"attempts":0,"delivered_at":null,"failure":"SMTPError"}),
        ),
    ] {
        let mut db = legacy()?;
        db.execute_batch(&format!(
            "CREATE TABLE netwatch_delivery_events(message_id TEXT PRIMARY KEY,node_id TEXT,
               node_name TEXT,event TEXT,queued_at REAL,{columns});
             INSERT INTO netwatch_delivery_events VALUES ('msg','a','A','down',100,{tail});"
        ))?;
        initialize(&mut db, 1300.)?;
        assert_eq!(
            rows(
                &db,
                "SELECT attempts,delivered_at,failure FROM netwatch_delivery_events",
                []
            )?,
            [expected]
        );
        db.execute(
            "INSERT INTO netwatch_delivery_events(message_id,node_id,node_name,event,queued_at)
                    VALUES('msg','b','B','down',100)",
            [],
        )?;
    }
    Ok(())
}

#[test]
fn unrelated_future_and_failed_upgrades_leave_schema_and_rows_intact() -> Result<()> {
    let unknown = Connection::open_in_memory()?;
    unknown.execute_batch("CREATE TABLE state(value);INSERT INTO state VALUES(42);")?;
    let future = legacy()?;
    future.pragma_update(None, "user_version", 999)?;
    let broken = legacy()?;
    broken.execute("UPDATE probes SET status=NULL", [])?;
    for mut db in [unknown, future, broken] {
        let before = rows(&db, "SELECT name,sql FROM sqlite_schema ORDER BY name", [])?;
        let version = rows(&db, "PRAGMA user_version", [])?;
        assert!(initialize(&mut db, 1500.).is_err());
        assert_eq!(
            rows(&db, "SELECT name,sql FROM sqlite_schema ORDER BY name", [])?,
            before
        );
        assert_eq!(rows(&db, "PRAGMA user_version", [])?, version);
        if has_table(&db, "probes")? {
            assert_eq!(
                rows(&db, "SELECT detail FROM probes", [])?,
                [json!({"detail":"sample"})]
            );
        } else {
            assert_eq!(
                rows(&db, "SELECT value FROM state", [])?,
                [json!({"value":42})]
            );
        }
    }
    Ok(())
}
