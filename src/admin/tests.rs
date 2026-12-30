use super::*;
use accounts::{
    archive, check_quota, insert_map, list_maps, map_access, monitor_maps, paused_maps,
    set_disabled,
};

const NOW: f64 = 1200.;

fn base() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.execute_batch(include_str!("../schema.sql"))?;
    db.execute(
        "INSERT INTO topology VALUES(1,0,?)",
        [serde_json::to_string(&Graph::default())?],
    )?;
    db.pragma_update(None, "user_version", 1)?;
    Ok(db)
}

fn fixture() -> Result<(Connection, User, User)> {
    let mut db = base()?;
    accounts::init_at(&mut db, NOW)?;
    db.execute_batch("INSERT INTO users(id,username,password_hash,admin)
                      VALUES (1,'admin','fixture',1),(2,'owner','fixture',0),(3,'recipient','fixture',0)")?;
    Ok((
        db,
        User {
            id: 1,
            username: "admin".into(),
            admin: true,
        },
        User {
            id: 2,
            username: "owner".into(),
            admin: false,
        },
    ))
}

#[test]
fn legacy_accounts_preserve_sessions_and_backfill_personal_usage() -> Result<()> {
    let mut db = base()?;
    db.execute_batch(
        "CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT,password_hash TEXT,admin INTEGER);
        CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER,expires_at REAL);
        INSERT INTO users VALUES (1,'admin','fixture',1);
        INSERT INTO sessions VALUES ('fixture',1,44200);
        CREATE TABLE map_owners(map_id INTEGER PRIMARY KEY,owner_id INTEGER);
        INSERT INTO topology SELECT 2,revision,body FROM topology WHERE id=1;
        INSERT INTO map_owners VALUES (2,1);",
    )?;
    for _ in 0..2 {
        accounts::init_at(&mut db, NOW)?;
        let sessions = rows(
            &db,
            "SELECT created_at,last_seen_at,disabled FROM sessions s JOIN users u ON u.id=s.user_id",
            [],
        )?;
        assert_eq!(
            sessions,
            [json!({"created_at":1000.,"last_seen_at":1000.,"disabled":0})]
        );
        assert_eq!(
            rows(&db, "SELECT guard_local,targets FROM personal_usage", [])?,
            [json!({"guard_local":0,"targets":0})]
        );
        assert_eq!(
            db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
            2
        );
    }
    Ok(())
}

#[test]
fn inherited_access_and_audit_survive_idempotent_revocations() -> Result<()> {
    let (db, admin, owner) = fixture()?;
    let request = |path: &[&str], data: Value| {
        write(
            &db,
            &admin,
            ("PUT", path),
            data.to_string().as_bytes(),
            "a",
            NOW,
            |_| None,
        )
    };
    db.execute("INSERT INTO user_groups VALUES(5,'Editors')", [])?;
    let member = ["admin", "groups", "5", "members", "2"];
    let grants = ["admin", "maps", "1", "access"];
    request(&member, json!({"member":true}))?;
    request(
        &grants,
        json!({"kind":"user","principal_id":2,"access":"view"}),
    )?;
    request(
        &grants,
        json!({"kind":"group","principal_id":5,"access":"edit"}),
    )?;
    assert_eq!(map_access(&db, &owner, None)?.unwrap()["access"], 2);
    let response = request(
        &grants,
        json!({"kind":"user","principal_id":2,"access":null}),
    )?;
    assert_eq!(
        response,
        json!({"access":null,"effective_access":"edit","groups":[{"name":"Editors","access":2}]})
    );
    for _ in 0..2 {
        request(&member, json!({"member":false}))?;
    }
    assert!(map_access(&db, &owner, Some(1))?.is_none());
    let events = audit_entries(
        &db,
        &Query::parse("actor=admin&action=group_member_removed&security=true"),
    )?;
    assert_eq!(events["entries"].as_array().unwrap().len(), 1);
    assert_eq!(events["entries"][0]["subject_name"], "owner");
    assert_eq!(events["entries"][0]["related_name"], "Editors");
    assert_eq!(
        read(&db, &admin, &grants, &Query::parse(""), "a")?["grants"],
        json!([{"kind":"group","principal_id":5,"access":"edit"}])
    );
    Ok(())
}

#[test]
fn failed_transfer_rolls_back_ownership_sessions_and_audit() -> Result<()> {
    let (mut db, admin, owner) = fixture()?;
    let graph = Graph {
        name: "Private".into(),
        ..Default::default()
    };
    let id = insert_map(&db, &graph, Some(owner.id))?;
    for _ in 0..5 {
        insert_map(&db, &graph, Some(3))?;
    }
    db.execute(
        "INSERT INTO sessions VALUES ('fixture',2,?,0,0)",
        [NOW * 2.],
    )?;
    {
        let tx = db.transaction()?;
        assert!(set_disabled(&tx, &admin, 2, true, Some(3), NOW, |_| None).is_err());
    }
    assert!(
        db.prepare("SELECT 1 FROM sessions WHERE user_id=2")?
            .exists([])?
    );
    assert!(!db.prepare("SELECT 1 FROM admin_audit")?.exists([])?);
    assert!(map_access(&db, &owner, Some(id))?.is_some());
    assert!(map_access(&db, &admin, Some(id))?.is_none());
    assert!(!shared(&db, id)?);
    let listing = read(
        &db,
        &admin,
        &["admin", "probe-maps"],
        &Query::parse("after=1"),
        "a",
    )?;
    assert_eq!(
        listing["maps"][0],
        json!({"id":id,"name":null,"owner":"owner"})
    );
    archive(&db, &owner, id, true, NOW, |_| None)?;
    let tx = db.transaction()?;
    set_disabled(&tx, &admin, 2, true, Some(3), NOW, |_| None)?;
    tx.commit()?;
    assert!(!db.prepare("SELECT 1 FROM sessions")?.exists([])?);
    assert!(list_maps(&db, &owner)?.is_empty());
    assert_eq!(paused_maps(&db)?[&id], "archived");
    assert!(check_quota(&db, 3, Some(&graph), None).is_err());
    assert!(rows(&db, "PRAGMA foreign_key_check", [])?.is_empty());
    Ok(())
}

#[test]
fn pauses_split_history_and_quota_recovery_resumes_collection() -> Result<()> {
    let (db, admin, owner) = fixture()?;
    let graph = Graph::parse(
        br#"{"nodes":[{"id":"a","name":"A","x":1,"y":1,"addresses":["192.0.2.7"]}]}"#,
    )?;
    let id = insert_map(&db, &graph, Some(owner.id))?;
    let map = Map { db: &db, id };
    map.record(("a", "A", ""), "down", 100., 45., "")?;
    db.execute(
        "INSERT INTO probes VALUES (?,'192.0.2.7','down',100,NULL,'')",
        [id],
    )?;
    // The local clock has moved backwards, but this map already observed a slow round.
    archive(&db, &owner, id, true, 80., |mid| {
        (mid == id).then_some((170., 90.))
    })?;
    assert!(
        !db.prepare("SELECT 1 FROM probes WHERE map_id=?")?
            .exists([id])?
    );
    archive(&db, &owner, id, false, 500., |_| None)?;
    let entries = rows(
        &db,
        "SELECT status,started_at,ended_at FROM history ORDER BY id",
        [],
    )?;
    assert_eq!(
        entries,
        json!([
            {"status":"down","started_at":100.,"ended_at":170.},
            {"status":"paused","started_at":170.,"ended_at":500.},
            {"status":"unknown","started_at":500.,"ended_at":null}
        ])
        .as_array()
        .unwrap()
        .as_slice()
    );
    set_disabled(&db, &admin, 2, true, None, NOW, |_| None)?;
    assert_eq!(paused_maps(&db)?[&id], "owner");
    db.execute("UPDATE personal_usage SET targets=501 WHERE map_id=?", [id])?;
    set_disabled(&db, &admin, 2, true, Some(3), NOW + 1., |_| None)?;
    assert_eq!(paused_maps(&db)?[&id], "quota");
    assert!(monitor_maps(&db)?.is_empty());
    accounts::saved(map, &graph, NOW + 2., 45.)?;
    assert_eq!(monitor_maps(&db)?, [id]);
    assert_eq!(accounts::quota(&db, 3, None, None)?["targets"], 1);
    assert_eq!(
        rows(&db, "SELECT status FROM history WHERE ended_at IS NULL", [])?,
        [json!({"status":"unknown"})]
    );
    Ok(())
}

#[test]
fn copied_policy_is_canonical_and_revision_survives_audit_pruning() -> Result<()> {
    let (db, _, owner) = fixture()?;
    let graph = Graph::parse(
        br#"{"nodes":[{"id":"a","name":"A","x":1,"y":1,
        "addresses":["192.0.2.7","host.example","198.51.100.1"]}]}"#,
    )?;
    let proposal = || ProbePolicy {
        networks: json!(["::ffff:192.0.2.0/120", "192.0.2.0/24", "2001:db8::/32"]),
        revision: 0,
    };
    assert!(networks(&json!(["192.0.2.1/24"])).is_err());
    assert_eq!(
        network_values(networks(&json!([
            "192.0.2.0/255.255.255.0",
            "192.0.2.0/0.0.0.255"
        ]))?),
        json!(["192.0.2.0/24"])
    );
    assert!(networks(&json!(["192.0.2.0/255.0.255.0"])).is_err());
    assert!(parse::<ProbePolicy>(br#"[null, 0]"#).is_err());
    assert!(networks(&json!(["fe80::1%3"])).is_err());
    assert!(parse::<ProbePolicy>(br#"{"revision":0}"#).is_err());
    let initial = insert_map(&db, &graph, Some(owner.id))?;
    assert_eq!(policy(&db, Some(initial), "a")?["networks"], json!([]));
    let defaults = save_policy(&db, "admin", None, proposal(), "a", NOW)?;
    let private = insert_map(&db, &graph, Some(owner.id))?;
    assert_eq!(
        policy(&db, Some(private), "a")?["networks"],
        json!(["192.0.2.0/24", "2001:db8::/32"])
    );
    assert!(preview(&db, private, proposal()).is_err());
    let shared = insert_map(&db, &graph, None)?;
    assert_eq!(
        preview(&db, shared, proposal())?,
        json!({"revision":0,"disabled":1,"enabled":0,"allowed":1,"denied":1,"dns":1})
    );
    save_policy(&db, "admin", Some(shared), proposal(), "a", NOW)?;
    let unrestricted = ProbePolicy {
        networks: Value::Null,
        revision: defaults["revision"].as_i64().unwrap(),
    };
    save_policy(&db, "admin", None, unrestricted, "a", NOW)?;
    let next = insert_map(&db, &graph, Some(owner.id))?;
    assert_eq!(current(&db, Some(next))?, None);
    assert_ne!(current(&db, Some(private))?, None);
    accounts::prune(&db, NOW + 1.)?;
    assert!(save_policy(&db, "admin", None, proposal(), "a", NOW + 2.).is_err());
    assert!(preview(&db, shared, proposal()).is_err());
    assert_eq!(rows(&db, "SELECT id FROM admin_audit", [])?.len(), 2);
    Ok(())
}

#[test]
fn legacy_probe_defaults_are_decoded_before_copying_a_policy() -> Result<()> {
    let (db, _, owner) = fixture()?;
    let graph = Graph::default();
    db.execute(
        "INSERT INTO personal_probe_defaults VALUES(1,?)",
        [" null\n"],
    )?;
    let private = insert_map(&db, &graph, Some(owner.id))?;
    let policy = crate::monitor::Policy::load(Map {
        db: &db,
        id: private,
    })?;
    assert!(policy.unrestricted());
    assert!(!policy.permits("::ffff:127.0.0.1".parse()?));
    db.execute(
        "UPDATE personal_probe_defaults SET networks=?",
        [r#"["192.0.2.0/024","::ffff:192.0.2.0/120","2001:db8::/00064"]"#],
    )?;
    let private = insert_map(&db, &graph, Some(owner.id))?;
    let policy = crate::monitor::Policy::load(Map {
        db: &db,
        id: private,
    })?;
    assert!(policy.permits("2001:db8::33".parse()?));
    assert!(!policy.permits("192.0.3.1".parse()?));
    assert_eq!(
        network_values(current(&db, Some(private))?),
        json!(["192.0.2.0/24", "2001:db8::/64"]),
    );
    db.execute(
        "UPDATE personal_probe_defaults SET networks=?",
        [r#"["192.0.2.7/24"]"#],
    )?;
    assert!(insert_map(&db, &graph, Some(owner.id)).is_err());
    assert_eq!(list_maps(&db, &owner)?.len(), 2);
    // An explicit null is legal in the defaults only. A map with a present
    // but broken policy row must never silently become unrestricted.
    db.execute(
        "UPDATE map_probe_policy SET networks='null' WHERE map_id=?",
        [private],
    )?;
    assert!(current(&db, Some(private)).is_err());
    assert!(
        crate::monitor::Policy::load(Map {
            db: &db,
            id: private
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn account_forms_support_the_same_non_strict_fields_as_fastapi() -> Result<()> {
    let (db, admin, owner) = fixture()?;
    let request = |user, method, path: &[&str], data: Value| {
        write(
            &db,
            user,
            (method, path),
            data.to_string().as_bytes(),
            "a",
            NOW,
            |_| None,
        )
    };
    request(
        &admin,
        "POST",
        &["maps"],
        json!({"name":"Shared","personal":"OFF"}),
    )?;
    assert!(shared(&db, 2)?);
    let grant = ["admin", "maps", "2", "access"];
    request(
        &admin,
        "PUT",
        &grant,
        json!({"kind":"user","principal_id":"2","access":"edit"}),
    )?;
    assert_eq!(map_access(&db, &owner, Some(2))?.unwrap()["access"], 2);
    let policy = ["admin", "maps", "2", "probe-policy"];
    request(
        &admin,
        "PUT",
        &policy,
        json!({"networks":[],"revision":"0"}),
    )?;
    assert!(
        request(
            &admin,
            "PUT",
            &policy,
            json!({"networks":null,"revision":"0.1"})
        )
        .is_err()
    );
    request(
        &owner,
        "POST",
        &["maps"],
        json!({"name":"Private","personal":1}),
    )?;
    let archive = ["maps", "3", "archive"];
    assert!(request(&owner, "PUT", &archive, json!({"archived":2})).is_err());
    request(&owner, "PUT", &archive, json!({"archived":"yes"}))?;
    assert_eq!(paused_maps(&db)?[&3], "archived");
    request(
        &admin,
        "PUT",
        &["admin", "users", "2", "state"],
        json!({"disabled":"true","transfer_to":"3"}),
    )?;
    assert!(map_access(&db, &owner, Some(3))?.is_none());
    Ok(())
}
