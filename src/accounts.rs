//! SQLite transactions shared by account administration, topology writes and offline restores.
use crate::{
    api::{bad, fail, quota_error},
    auth::User,
    model::Graph,
    store::{Map, rows, topology_status},
};
use anyhow::{Result, ensure};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{collections::HashMap, net::IpAddr};

const PERSONAL_MAPS: i64 = 5;
const PERSONAL_TARGETS: i64 = 500;
const ARCHIVE_LIMIT: i64 = 20;
const STORAGE_MIB: i64 = 128;

pub fn init(db: &mut Connection) -> Result<()> {
    init_at(db, crate::wall())
}

pub(crate) fn init_at(db: &mut Connection, now: f64) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(include_str!("accounts.sql"))?;
    for (table, column, ty) in [
        ("sessions", "created_at", "REAL"),
        ("sessions", "last_seen_at", "REAL"),
        ("admin_audit", "source", "TEXT"),
        (
            "users",
            "disabled",
            "INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1))",
        ),
    ] {
        if !tx
            .prepare("SELECT 1 FROM pragma_table_info(?) WHERE name=?")?
            .exists((table, column))?
        {
            tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"), [])?;
            if table == "sessions" {
                tx.execute(
                    &format!("UPDATE sessions SET {column}=expires_at-43200"),
                    [],
                )?;
            }
        }
    }
    tx.prepare("SELECT id,username,password_hash,admin,disabled FROM users LIMIT 0")?;
    tx.prepare(
        "SELECT token_hash,user_id,expires_at,created_at,last_seen_at FROM sessions LIMIT 0",
    )?;
    let missing = tx.prepare(
        "SELECT o.map_id FROM map_owners o LEFT JOIN personal_usage p USING(map_id) WHERE p.map_id IS NULL"
    )?.query_map([], |r|r.get(0))?.collect::<rusqlite::Result<Vec<i64>>>()?;
    for id in missing {
        // Existing personal maps keep the old local address policy.
        update_usage(&tx, id, &(Map { db: &tx, id }).graph()?, false)?;
    }
    sync_pauses(&tx, None, now, |_| None)?;
    tx.pragma_update(None, "user_version", 2)?;
    tx.commit()?;
    Ok(())
}

#[derive(Default)]
pub struct Audit<'a> {
    pub map_id: Option<i64>,
    pub subject_id: Option<i64>,
    pub related_id: Option<i64>,
    pub revisions: Option<(i64, i64)>,
    pub denied: bool,
    pub source: Option<&'a str>,
}

pub fn audit(db: &Connection, actor: &str, now: f64, action: &str, event: Audit<'_>) -> Result<()> {
    let (from, to) = event.revisions.unzip();
    db.execute(
        "INSERT INTO admin_audit(actor,occurred_at,action,map_id,subject_id,related_id,from_revision,to_revision,outcome,source)
         VALUES (?,?,?,?,?,?,?,?,?,?)",
        params![actor,now,action,event.map_id,event.subject_id,event.related_id,from,to,
                if event.denied {"denied"} else {"applied"},event.source],
    )?;
    Ok(())
}

pub fn prune(db: &Connection, before: f64) -> Result<()> {
    // The latest audit ID is also the optimistic revision of a policy.
    db.execute(
        "DELETE FROM admin_audit WHERE id IN (SELECT id FROM admin_audit
         WHERE occurred_at<? AND id NOT IN (SELECT max(id) FROM admin_audit
             WHERE action IN ('probe_policy','default_probe_policy') GROUP BY action,map_id)
         ORDER BY occurred_at LIMIT 500)",
        [before],
    )?;
    Ok(())
}

fn access(db: &Connection, user: &User, id: Option<i64>, list: bool) -> Result<Vec<Value>> {
    // Personal ownership takes precedence over *all* grants, including administrator access.
    let name = if list {
        ", coalesce(p.name, json_extract(t.body,'$.name')) AS name"
    } else {
        ""
    };
    let only = if id.is_some() { "WHERE t.id=?3" } else { "" };
    let limit = if list { "" } else { "LIMIT 1" };
    let sql = format!(
        "WITH available AS (
         SELECT t.id, o.owner_id IS NOT NULL AS personal, a.map_id IS NOT NULL AS archived,
           CASE WHEN o.owner_id IS NOT NULL THEN (o.owner_id=?1)*2
                WHEN ?2 THEN 2 ELSE max(coalesce(u.access,0),coalesce((
                    SELECT max(g.access) FROM map_groups g JOIN group_members m USING(group_id)
                    WHERE g.map_id=t.id AND m.user_id=?1),0)) END AS access
           {name}
         FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id
         LEFT JOIN personal_usage p ON p.map_id=t.id LEFT JOIN map_archives a ON a.map_id=t.id
         LEFT JOIN map_users u ON u.map_id=t.id AND u.user_id=?1
         {only}
         ) SELECT * FROM available WHERE access>0 ORDER BY archived,id {limit}"
    );
    let mut result = match id {
        Some(id) => rows(db, &sql, (user.id, user.admin, id))?,
        None => rows(db, &sql, (user.id, user.admin))?,
    };
    for entry in &mut result {
        entry["personal"] = json!(entry["personal"] == 1);
        entry["archived"] = json!(entry["archived"] == 1);
        if list {
            entry["access"] = json!(if entry["access"] == 2 { "edit" } else { "view" });
        }
    }
    Ok(result)
}

pub fn map_access(db: &Connection, user: &User, id: Option<i64>) -> Result<Option<Value>> {
    Ok(access(db, user, id, false)?.pop())
}

pub fn list_maps(db: &Connection, user: &User) -> Result<Vec<Value>> {
    access(db, user, None, true)
}

pub fn update_usage(db: &Connection, id: i64, graph: &Graph, new: bool) -> Result<()> {
    db.execute("INSERT INTO personal_usage(map_id,targets,bytes,name,guard_local)
          SELECT id,?,length(CAST(body AS BLOB)) + (SELECT coalesce(sum(length(CAST(body AS BLOB))),0)
              FROM topology_backups WHERE map_id=?),?,? FROM topology WHERE id=?
          ON CONFLICT(map_id) DO UPDATE SET targets=excluded.targets,bytes=excluded.bytes,name=excluded.name",
          params![graph.targets().len(),id,graph.name,new,id])?;
    Ok(())
}

pub fn check_storage(db: &Connection, owner: i64, previous: i64) -> Result<()> {
    let (archived,bytes):(i64,i64)=db.query_row(
        "SELECT count(a.map_id), coalesce(sum(p.bytes),0)
         FROM map_owners o JOIN personal_usage p USING(map_id) LEFT JOIN map_archives a USING(map_id)
         WHERE o.owner_id=?", [owner], |r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!(
        archived <= ARCHIVE_LIMIT,
        quota_error("Допускается до {0} архивных карт", ARCHIVE_LIMIT)
    );
    ensure!(
        bytes <= previous.max(STORAGE_MIB * 1024 * 1024),
        quota_error("Объём личных карт и версий ограничен {0} МиБ", STORAGE_MIB)
    );
    Ok(())
}

pub fn quota(db: &Connection, owner: i64, graph: Option<&Graph>, id: Option<i64>) -> Result<Value> {
    let (count, before, previous):(i64,i64,i64)=db.query_row(
        "SELECT count(*), coalesce(sum(p.targets),0),coalesce(sum(CASE WHEN p.map_id=? THEN p.targets END),0)
         FROM map_owners o JOIN personal_usage p USING(map_id) LEFT JOIN map_archives a USING(map_id)
         WHERE o.owner_id=? AND a.map_id IS NULL",
        (id,owner),|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    let archived = id.is_some()
        && db
            .prepare_cached("SELECT 1 FROM map_archives WHERE map_id=?")?
            .exists([id])?;
    let planned = graph.map_or(0, |g| g.targets().len() as i64);
    let after = if archived {
        before
    } else {
        before - previous + planned
    };
    let usage = netmap_core::Quota {
        maps: count,
        map_limit: PERSONAL_MAPS,
        targets: before,
        target_limit: PERSONAL_TARGETS,
    };
    let mut result = json!(usage);
    result["after"] = json!(after);
    result["archived"] = json!(archived);
    result["map_targets"] = json!(planned);
    result["blocked"] = json!(!archived && usage.blocks_targets(after, id.is_some()));
    Ok(result)
}

pub fn check_quota(
    db: &Connection,
    owner: i64,
    graph: Option<&Graph>,
    id: Option<i64>,
) -> Result<()> {
    let usage = quota(db, owner, graph, id)?;
    if id.is_none() {
        ensure!(
            usage["maps"].as_i64().unwrap() + i64::from(graph.is_some()) <= PERSONAL_MAPS,
            quota_error(
                "Одному владельцу доступно до {0} активных личных карт",
                PERSONAL_MAPS
            )
        );
    }
    ensure!(
        usage["blocked"] == false,
        quota_error(
            "Личные карты владельца могут опрашивать до {0} целей",
            PERSONAL_TARGETS
        )
    );
    Ok(())
}

/// Insert in the caller's transaction. Restore inserts an archived map, so callers
/// decide whether active polling quota applies before using this function.
pub fn insert_map(db: &Connection, graph: &Graph, owner: Option<i64>) -> Result<i64> {
    let policy = if owner.is_some() {
        network_values(probe_policy(db, None)?)
    } else {
        Value::Null
    };
    db.execute(
        "INSERT INTO topology(revision,body) VALUES(0,?)",
        [serde_json::to_string(graph)?],
    )?;
    let id = db.last_insert_rowid();
    if let Some(owner) = owner {
        db.execute("INSERT INTO map_owners VALUES (?,?)", (id, owner))?;
        update_usage(db, id, graph, true)?;
        check_storage(db, owner, 0)?;
        if !policy.is_null() {
            db.execute(
                "INSERT INTO map_probe_policy VALUES (?,?)",
                (id, policy.to_string()),
            )?;
        }
    }
    Ok(id)
}

pub(crate) fn networks(raw: &Value) -> Result<Option<Vec<IpNet>>> {
    if raw.is_null() {
        return Ok(None);
    }
    let values = raw
        .as_array()
        .filter(|values| values.len() <= 100)
        .ok_or_else(bad)?;
    let mut result = Vec::new();
    for value in values {
        let s = value
            .as_str()
            .filter(|s| s.chars().count() <= 60)
            .ok_or_else(bad)?;
        let net =
            parse_network(s).map_err(|_| fail(422, "Укажите адреса или сети в формате CIDR"))?;
        if !result.contains(&net) {
            result.push(net)
        }
    }
    Ok(Some(result))
}

pub(crate) fn network_values(nets: Option<Vec<IpNet>>) -> Value {
    json!(nets.map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()))
}

pub(crate) fn probe_policy(db: &Connection, id: Option<i64>) -> Result<Option<Vec<IpNet>>> {
    let raw = if let Some(id) = id {
        db.query_row(
            "SELECT CASE WHEN p.map_id IS NOT NULL THEN coalesce(p.networks,'null') END
             FROM topology t LEFT JOIN map_probe_policy p ON p.map_id=t.id WHERE t.id=?",
            [id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .ok_or_else(|| fail(404, "Карта не найдена"))?
    } else {
        Some(
            db.query_row(
                "SELECT networks FROM personal_probe_defaults WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "[]".into()),
        )
    };
    let Some(raw) = raw else { return Ok(None) };
    let parsed = networks(&serde_json::from_str(&raw)?)?;
    // Only the default can store JSON null. An unrestricted map has no row at all.
    ensure!(
        id.is_none() || parsed.is_some(),
        "Некорректная политика опроса"
    );
    Ok(parsed)
}

fn parse_network(raw: &str) -> Result<IpNet> {
    let mut net = crate::model::ip_interface(raw.trim())?;
    ensure!(net == net.trunc(), "Некорректная сеть");
    if let IpAddr::V6(v6) = net.addr()
        && net.prefix_len() >= 96
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        net = IpNet::new(v4.into(), net.prefix_len() - 96)?;
    }
    Ok(net)
}

const PAUSES: [(&str, &str); 3] = [
    ("archived", "Карта в архиве"),
    ("owner", "Владелец отключён"),
    ("quota", "Превышена квота опроса"),
];

pub fn paused_maps(db: &Connection) -> Result<HashMap<i64, &'static str>> {
    let mut stmt = db.prepare_cached(
        "WITH excess AS (
            SELECT owner_id FROM map_owners JOIN personal_usage USING(map_id)
            LEFT JOIN map_archives a USING(map_id) WHERE a.map_id IS NULL
            GROUP BY owner_id HAVING COUNT(*)>? OR SUM(targets)>?
         ) SELECT o.map_id, a.map_id IS NOT NULL, u.disabled
         FROM map_owners o JOIN users u ON u.id=o.owner_id LEFT JOIN map_archives a USING(map_id)
         LEFT JOIN excess e ON e.owner_id=o.owner_id
         WHERE o.map_id<>1 AND (a.map_id IS NOT NULL OR u.disabled OR e.owner_id IS NOT NULL)",
    )?;
    let paused = stmt
        .query_map((PERSONAL_MAPS, PERSONAL_TARGETS), |r| {
            let reason = if r.get::<_, bool>(1)? {
                "archived"
            } else if r.get::<_, bool>(2)? {
                "owner"
            } else {
                "quota"
            };
            Ok((r.get(0)?, reason))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(paused)
}

pub fn monitor_maps(db: &Connection) -> Result<Vec<i64>> {
    let paused = paused_maps(db)?;
    let mut ids = db
        .prepare_cached("SELECT id FROM topology WHERE id<>1 ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    ids.retain(|id| !paused.contains_key(id));
    Ok(ids)
}

fn change_pause(map: Map, current: Option<&str>, now: f64, gap: f64) -> Result<()> {
    let reason = current
        .and_then(|key| PAUSES.iter().find(|p| p.0 == key))
        .map_or("", |p| p.1);
    let graph = if current.is_none() {
        map.graph()?
    } else {
        Graph::default()
    };
    let nodes = graph.index();
    for row in rows(
        map.db,
        "SELECT node_id,node_name,target,last_at,detail FROM history
            WHERE map_id=? AND ended_at IS NULL AND status<>'unmonitored'",
        [map.id],
    )? {
        let detail = row["detail"].as_str().unwrap();
        let key = row["node_id"].as_str().unwrap();
        let target = row["target"].as_str().unwrap();
        let state = if current.is_some() {
            if detail == reason {
                continue;
            }
            "paused"
        } else {
            if !PAUSES.iter().any(|p| p.1 == detail) {
                continue;
            }
            topology_status(nodes.get(key), target, None).unwrap_or("unknown")
        };
        map.record(
            (key, row["node_name"].as_str().unwrap(), target),
            state,
            now.max(row["last_at"].as_f64().unwrap()),
            gap,
            reason,
        )?;
    }
    Ok(())
}

fn recorded_pauses(db: &Connection) -> Result<HashMap<i64, &'static str>> {
    let mut previous = HashMap::new();
    for row in rows(
        db,
        "SELECT DISTINCT map_id,detail FROM history WHERE ended_at IS NULL
                          AND status='paused' AND map_id<>1",
        [],
    )? {
        if let Some(&(reason, _)) = PAUSES.iter().find(|p| row["detail"] == p.1) {
            previous.insert(row["map_id"].as_i64().unwrap(), reason);
        }
    }
    Ok(previous)
}

fn sync_pauses(
    db: &Connection,
    before: Option<&HashMap<i64, &str>>,
    now: f64,
    mut observation: impl FnMut(i64) -> Option<(f64, f64)>,
) -> Result<()> {
    let recorded;
    let before = if let Some(before) = before {
        before
    } else {
        recorded = recorded_pauses(db)?;
        &recorded
    };
    let after = paused_maps(db)?;
    for &id in before
        .keys()
        .chain(after.keys().filter(|id| !before.contains_key(*id)))
    {
        if before.get(&id) == after.get(&id) {
            continue;
        }
        // A slow round or a clock rollback can extend the live collector's freshness window.
        let (stamp, gap) = if let Some(pair) = observation(id) {
            pair
        } else {
            let gap = db.query_row(
                "SELECT coalesce(json_extract(body,'$.settings.interval'),15)*3 FROM topology WHERE id=?",
                [id], |r| r.get(0),
            )?;
            (now, gap)
        };
        change_pause(Map { db, id }, after.get(&id).copied(), stamp, gap)?;
        db.execute("DELETE FROM probes WHERE map_id=?", [id])?;
    }
    Ok(())
}

/// Refresh accounting inside the same transaction as the topology update.
pub fn saved(map: Map, graph: &Graph, now: f64, gap: f64) -> Result<()> {
    let Map { db, id } = map;
    let Some(owner) = db
        .query_row(
            "SELECT owner_id FROM map_owners WHERE map_id=?",
            [id],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
    else {
        return Ok(());
    };
    let previous:i64=db.query_row(
        "SELECT coalesce(sum(bytes),0) FROM personal_usage JOIN map_owners USING(map_id) WHERE owner_id=?",
        [owner],|r|r.get(0))?;
    let before = paused_maps(db)?;
    if let Some(&reason) = before.get(&id) {
        change_pause(map, Some(reason), now, gap)?;
    }
    check_quota(db, owner, Some(graph), Some(id))?;
    update_usage(db, id, graph, true)?;
    check_storage(db, owner, previous)?;
    sync_pauses(db, Some(&before), now, |mid| {
        (id == mid).then_some((now, gap))
    })
}

pub fn archive(
    db: &Connection,
    user: &User,
    id: i64,
    archived: bool,
    now: f64,
    observation: impl FnMut(i64) -> Option<(f64, f64)>,
) -> Result<()> {
    let current = db
        .query_row(
            "SELECT a.map_id IS NOT NULL FROM map_owners o LEFT JOIN map_archives a USING(map_id)
         WHERE o.map_id=? AND o.owner_id=?",
            (id, user.id),
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .ok_or_else(|| fail(404, "Карта не найдена"))?;
    if current == archived {
        return Ok(());
    }
    let before = paused_maps(db)?;
    let action = if archived {
        db.execute("INSERT INTO map_archives VALUES (?)", [id])?;
        check_storage(db, user.id, 0)?;
        "archive_private_map"
    } else {
        db.execute("DELETE FROM map_archives WHERE map_id=?", [id])?;
        check_quota(db, user.id, None, None)?;
        "restore_private_map"
    };
    sync_pauses(db, Some(&before), now, observation)?;
    audit(
        db,
        &user.username,
        now,
        action,
        Audit {
            map_id: Some(id),
            ..Default::default()
        },
    )
}

pub fn set_disabled(
    db: &Connection,
    actor: &User,
    id: i64,
    disabled: bool,
    transfer: Option<i64>,
    now: f64,
    observation: impl FnMut(i64) -> Option<(f64, f64)>,
) -> Result<()> {
    let admin = db
        .query_row("SELECT admin FROM users WHERE id=?", [id], |r| {
            r.get::<_, bool>(0)
        })
        .optional()?
        .ok_or_else(|| fail(404, "Аккаунт не найден"))?;
    ensure!(!admin, fail(409, "Аккаунт администратора нельзя отключить"));
    let before = paused_maps(db)?;
    if let Some(recipient) = transfer {
        ensure!(
            disabled
                && recipient != id
                && db
                    .prepare("SELECT 1 FROM users WHERE id=? AND disabled=0")?
                    .exists([recipient])?,
            fail(409, "Выберите другого активного владельца")
        );
        let has_active = |user_id| {
            db.prepare_cached(
                "SELECT 1 FROM map_owners LEFT JOIN map_archives a USING(map_id)
                            WHERE owner_id=? AND a.map_id IS NULL",
            )?
            .exists([user_id])
        };
        // A legacy over-quota set may move intact to an owner with no other active maps.
        let merged = has_active(recipient)? && has_active(id)?;
        let maps = db
            .prepare("UPDATE map_owners SET owner_id=? WHERE owner_id=? RETURNING map_id")?
            .query_map((recipient, id), |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        if merged {
            check_quota(db, recipient, None, None)?;
        }
        check_storage(db, recipient, 0)?;
        for map_id in maps {
            audit(
                db,
                &actor.username,
                now,
                "transfer_private_map",
                Audit {
                    map_id: Some(map_id),
                    subject_id: Some(recipient),
                    related_id: Some(id),
                    ..Default::default()
                },
            )?;
        }
    }
    db.execute("UPDATE users SET disabled=? WHERE id=?", (disabled, id))?;
    if disabled {
        db.execute("DELETE FROM sessions WHERE user_id=?", [id])?;
    }
    sync_pauses(db, Some(&before), now, observation)?;
    audit(
        db,
        &actor.username,
        now,
        if disabled {
            "disable_user"
        } else {
            "enable_user"
        },
        Audit {
            subject_id: Some(id),
            ..Default::default()
        },
    )
}
