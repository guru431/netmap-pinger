//! Map ownership, sharing, account administration and probe policy endpoints.
use crate::{
    App,
    accounts::{self, Audit, audit},
    api::{Query, bad, conflict, fail},
    auth::{self, User},
    model::{self, Graph},
    store::{Map, rows},
};
use anyhow::{Result, ensure};
use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

#[cfg(test)]
mod tests;

pub fn handles(method: &str, path: &str) -> bool {
    matches!(path, "/api/maps")
        || path.starts_with("/api/maps/")
        || (path.starts_with("/api/admin/")
            && !(method == "POST" && (path == "/api/admin/users" || path.ends_with("/revoke"))))
}

pub async fn route(
    app: &App,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    q: &Query,
    data: &[u8],
) -> Result<Response> {
    let (method, path, headers, q, data) = (
        method.to_owned(),
        path.to_owned(),
        headers.clone(),
        q.clone(),
        data.to_owned(),
    );
    let generation = app.generation.clone();
    let wake = app.wake.clone();
    app.work(move |c| {
        ensure!(c.accounts, fail(404, "Учётные записи не включены"));
        let now = (c.clock)();
        let db = &mut c.store.db;
        // Recheck the session after reading the body, while holding the writer lock.
        let user = auth::user(db, &headers, now)?;
        let segments: Vec<_> = path
            .strip_prefix("/api/")
            .unwrap_or("")
            .split('/')
            .collect();
        if segments.first() == Some(&"admin") {
            ensure!(user.admin, fail(403, "Требуются права администратора"));
        }
        if method == "GET" {
            return Ok(Json(read(db, &user, &segments, &q, &generation)?).into_response());
        }
        if path.contains("probe-policy")
            && let Some(v) = headers.get("x-netmap-generation")
        {
            ensure!(v == generation.as_ref(), conflict());
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = write(
            &tx,
            &user,
            (&method, &segments),
            &data,
            &generation,
            now,
            |id| {
                let runtime = c.maps.get_mut(&id)?;
                let observed = runtime.now(now);
                Some((observed, runtime.monitor.stale(&runtime.graph.settings)))
            },
        )?;
        tx.commit()?;
        if matches!(
            segments.as_slice(),
            ["maps"]
                | ["maps", _, "archive"]
                | ["admin", "users", _, "state"]
                | ["admin", "maps", _, "probe-policy"]
        ) {
            c.sync_maps()?;
            wake.notify_one();
        }
        let status = if matches!(segments.as_slice(), ["maps"] | ["admin", "groups"]) {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        Ok((status, Json(result)).into_response())
    })
    .await
}

fn id(value: &str) -> Result<i64> {
    value.parse().ok().filter(|v| *v > 0).ok_or_else(bad)
}

fn shared(db: &Connection, id: i64) -> Result<bool> {
    Ok(db
        .prepare(
            "SELECT t.id FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id
          WHERE t.id=? AND o.owner_id IS NULL",
        )?
        .exists([id])?)
}

fn read(db: &Connection, user: &User, path: &[&str], q: &Query, generation: &str) -> Result<Value> {
    Ok(match path {
        ["maps"] => {
            let mut quota = accounts::quota(db, user.id, None, None)?;
            let archived = db
                .prepare(
                    "SELECT p.map_id,p.targets FROM personal_usage p
                    JOIN map_owners USING(map_id) JOIN map_archives USING(map_id) WHERE owner_id=?",
                )?
                .query_map([user.id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<BTreeMap<i64, i64>>>()?;
            quota["archived_targets"] = json!(archived);
            json!({"quota":quota,"maps":accounts::list_maps(db,user)?})
        }
        ["admin", "directory"] => json!({
            "users":rows(db,"SELECT id,username,admin,disabled FROM users ORDER BY username",[])?,
            "groups":rows(db,"SELECT id,name FROM user_groups ORDER BY name",[])?,
            "members":rows(db,"SELECT group_id,user_id FROM group_members",[])?
        }),
        ["admin", "audit"] => audit_entries(db, q)?,
        ["admin", "maps", map, "access"] => {
            let mid = id(map)?;
            ensure!(shared(db, mid)?, fail(404, "Карта не найдена"));
            let grants=rows(db,
                "SELECT 'user' AS kind,user_id AS principal_id,CASE access WHEN 1 THEN 'view' ELSE 'edit' END AS access
                 FROM map_users WHERE map_id=?1
                 UNION ALL SELECT 'group',group_id,CASE access WHEN 1 THEN 'view' ELSE 'edit' END FROM map_groups WHERE map_id=?1
                 ORDER BY kind,principal_id",[mid])?;
            json!({"grants":grants})
        }
        ["admin", "personal-probe-policy"] => policy(db, None, generation)?,
        ["admin", "maps", map, "probe-policy"] => policy(db, Some(id(map)?), generation)?,
        ["admin", "probe-maps"] => {
            let after: i64 = q.number("after", 0)?;
            ensure!(after >= 0, bad());
            let maps=rows(db,"SELECT t.id, u.username AS owner,
                CASE WHEN o.owner_id IS NULL THEN json_extract(t.body,'$.name') END AS name
                FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id LEFT JOIN users u ON u.id=o.owner_id
                WHERE t.id>? ORDER BY t.id LIMIT 200", [after])?;
            json!({"maps":maps})
        }
        _ => return Err(fail(404, "Не найдено")),
    })
}

fn audit_entries(db: &Connection, q: &Query) -> Result<Value> {
    let before = q.get("before").map(id).transpose()?;
    let map = q.get("map_id").map(id).transpose()?;
    let entries=rows(db,
        "WITH events AS (
            SELECT *,CASE WHEN subject_id IS NOT NULL THEN
                  CASE WHEN action GLOB 'grant_group_*' OR action='create_group' THEN 'group' ELSE 'user' END END AS subject_kind,
                  CASE WHEN related_id IS NOT NULL THEN
                  CASE WHEN action GLOB 'group_member_*' THEN 'group' ELSE 'user' END END AS related_kind
            FROM admin_audit WHERE (?1 IS NULL OR id<?1) AND (?2 IS NULL OR action=?2)
                AND (?3 IS NULL OR actor=?3) AND (?4 IS NULL OR map_id=?4) AND (NOT ?5 OR action<>'edit_map')
            ORDER BY id DESC LIMIT 100
         ) SELECT e.*,CASE WHEN subject_kind='group' THEN g.name ELSE u.username END AS subject_name,
                   CASE WHEN related_kind='group' THEN rg.name ELSE r.username END AS related_name
         FROM events e LEFT JOIN users u ON u.id=e.subject_id LEFT JOIN user_groups g ON g.id=e.subject_id
            LEFT JOIN users r ON r.id=e.related_id LEFT JOIN user_groups rg ON rg.id=e.related_id
         ORDER BY e.id DESC",
        params![before,q.get("action"),q.get("actor"),map,q.flag("security")?])?;
    Ok(json!({"entries":entries}))
}

fn parse<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    model::parse_object(data).map_err(|_| bad())
}

fn name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty() && !raw.bytes().any(|b| b < 32), bad());
    model::text(trimmed, 200, false).map_err(|_| bad())?;
    Ok(trimmed.into())
}

fn principal_error(error: rusqlite::Error) -> anyhow::Error {
    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ConstraintViolation) {
        fail(404, "Пользователь или группа не найдены")
    } else {
        error.into()
    }
}

fn write(
    db: &Connection,
    user: &User,
    route: (&str, &[&str]),
    data: &[u8],
    generation: &str,
    now: f64,
    observation: impl FnMut(i64) -> Option<(f64, f64)>,
) -> Result<Value> {
    let actor = &user.username;
    Ok(match route {
        ("POST", ["maps"]) => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct NewMap {
                name: String,
                #[serde(default = "personal")]
                personal: bool,
            }
            fn personal() -> bool {
                true
            }
            let body: NewMap = parse(data)?;
            ensure!(
                body.personal || user.admin,
                fail(403, "Требуются права администратора")
            );
            let graph = Graph {
                name: name(&body.name)?,
                ..Default::default()
            };
            if body.personal {
                accounts::check_quota(db, user.id, Some(&graph), None)?;
            }
            let mid = accounts::insert_map(db, &graph, body.personal.then_some(user.id))?;
            audit(
                db,
                actor,
                now,
                "create_map",
                Audit {
                    map_id: Some(mid),
                    ..Default::default()
                },
            )?;
            json!({"id":mid})
        }
        ("PUT", ["maps", map, "archive"]) => {
            #[derive(Deserialize)]
            struct Archive {
                archived: bool,
            }
            let body: Archive = parse(data)?;
            accounts::archive(db, user, id(map)?, body.archived, now, observation)?;
            json!({"archived":body.archived})
        }
        ("POST", ["admin", "groups"]) => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Group {
                name: String,
            }
            let group: Group = parse(data)?;
            let changed = db.execute(
                "INSERT INTO user_groups(name) VALUES (?) ON CONFLICT(name) DO NOTHING",
                [name(&group.name)?],
            )?;
            ensure!(changed == 1, fail(409, "Такая группа уже существует"));
            let gid = db.last_insert_rowid();
            audit(
                db,
                actor,
                now,
                "create_group",
                Audit {
                    subject_id: Some(gid),
                    ..Default::default()
                },
            )?;
            json!({"id":gid})
        }
        ("PUT", ["admin", "users", uid, "state"]) => {
            #[derive(Deserialize)]
            struct State {
                disabled: bool,
                transfer_to: Option<i64>,
            }
            let body: State = parse(data)?;
            ensure!(body.transfer_to.is_none_or(|v| v > 0), bad());
            accounts::set_disabled(
                db,
                user,
                id(uid)?,
                body.disabled,
                body.transfer_to,
                now,
                observation,
            )?;
            json!({"disabled":body.disabled})
        }
        ("PUT", ["admin", "groups", group, "members", uid]) => {
            #[derive(Deserialize)]
            struct Membership {
                member: bool,
            }
            let body: Membership = parse(data)?;
            let (gid, uid) = (id(group)?, id(uid)?);
            let (sql, action) = if body.member {
                (
                    "INSERT OR IGNORE INTO group_members VALUES (?,?)",
                    "group_member_added",
                )
            } else {
                (
                    "DELETE FROM group_members WHERE group_id=? AND user_id=?",
                    "group_member_removed",
                )
            };
            if db.execute(sql, (gid, uid)).map_err(principal_error)? > 0 {
                audit(
                    db,
                    actor,
                    now,
                    action,
                    Audit {
                        subject_id: Some(uid),
                        related_id: Some(gid),
                        ..Default::default()
                    },
                )?;
            }
            json!({"member":body.member})
        }
        ("PUT", ["admin", "maps", map, "access"]) => grant(db, actor, id(map)?, parse(data)?, now)?,
        ("PUT", ["admin", "personal-probe-policy"]) => {
            save_policy(db, actor, None, parse(data)?, generation, now)?
        }
        ("PUT", ["admin", "maps", map, "probe-policy"]) => {
            save_policy(db, actor, Some(id(map)?), parse(data)?, generation, now)?
        }
        ("POST", ["admin", "maps", map, "probe-policy", "preview"]) => {
            preview(db, id(map)?, parse(data)?)?
        }
        _ => return Err(fail(404, "Не найдено")),
    })
}

#[derive(Deserialize)]
struct Grant {
    kind: String,
    principal_id: i64,
    access: Value,
}

fn grant(db: &Connection, actor: &str, mid: i64, body: Grant, now: f64) -> Result<Value> {
    ensure!(shared(db, mid)?, fail(404, "Карта не найдена"));
    let pid = body.principal_id;
    ensure!(pid > 0, bad());
    let (table, column) = match body.kind.as_str() {
        "user" => ("map_users", "user_id"),
        "group" => ("map_groups", "group_id"),
        _ => return Err(bad()),
    };
    let (access, level) = match &body.access {
        Value::Null => (None, "revoke"),
        value if value == "view" => (Some(1), "view"),
        value if value == "edit" => (Some(2), "edit"),
        _ => return Err(bad()),
    };
    let changed = if let Some(value) = access {
        db.execute(
            &format!(
                "INSERT INTO {table} VALUES (?,?,?)
              ON CONFLICT(map_id,{column}) DO UPDATE SET access=excluded.access
              WHERE access<>excluded.access"
            ),
            (mid, pid, value),
        )
        .map_err(principal_error)?
    } else {
        db.execute(
            &format!("DELETE FROM {table} WHERE map_id=? AND {column}=?"),
            (mid, pid),
        )?
    };
    if changed > 0 {
        audit(
            db,
            actor,
            now,
            &format!("grant_{}_{level}", body.kind),
            Audit {
                map_id: Some(mid),
                subject_id: Some(pid),
                ..Default::default()
            },
        )?;
    }
    let mut result = json!({"access":body.access});
    if body.kind == "user" && access.is_none() {
        let user = db
            .query_row(
                "SELECT username,admin FROM users WHERE id=? AND disabled=0",
                [pid],
                |r| {
                    Ok(User {
                        id: pid,
                        username: r.get(0)?,
                        admin: r.get(1)?,
                    })
                },
            )
            .optional()?;
        let effective = match user {
            Some(user) => accounts::map_access(db, &user, Some(mid))?,
            None => None,
        };
        result["effective_access"] =
            json!(effective.as_ref().map(|entry| if entry["access"] == 2 {
                "edit"
            } else {
                "view"
            }));
        result["groups"] = if effective.is_some() {
            json!(rows(
                db,
                "SELECT u.name,g.access FROM map_groups g JOIN group_members m USING (group_id)
                         JOIN user_groups u ON u.id=g.group_id WHERE g.map_id=? AND m.user_id=?
                         ORDER BY u.name,u.id",
                (mid, pid)
            )?)
        } else {
            json!([])
        };
    }
    Ok(result)
}

#[derive(Deserialize)]
struct ProbePolicy {
    networks: Value,
    revision: i64,
}

fn networks(raw: &Value) -> Result<Option<Vec<IpNet>>> {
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
        let net = accounts::parse_network(s)
            .map_err(|_| fail(422, "Укажите адреса или сети в формате CIDR"))?;
        if !result.contains(&net) {
            result.push(net)
        }
    }
    Ok(Some(result))
}

fn network_values(nets: Option<Vec<IpNet>>) -> Value {
    json!(nets.map(|v| v.iter().map(ToString::to_string).collect::<Vec<_>>()))
}

pub(crate) fn current(db: &Connection, id: Option<i64>) -> Result<Option<Vec<IpNet>>> {
    let raw = if let Some(id) = id {
        db.query_row("SELECT p.networks FROM topology t LEFT JOIN map_probe_policy p ON p.map_id=t.id WHERE t.id=?",
            [id],|r|r.get::<_,Option<String>>(0)).optional()?.ok_or_else(||fail(404,"Карта не найдена"))?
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
    match raw {
        None => Ok(None),
        Some(raw) => networks(&serde_json::from_str(&raw)?),
    }
}

fn action(id: Option<i64>) -> &'static str {
    if id.is_none() {
        "default_probe_policy"
    } else {
        "probe_policy"
    }
}

fn revision(db: &Connection, id: Option<i64>) -> Result<i64> {
    Ok(db.query_row(
        "SELECT coalesce(max(id),0) FROM admin_audit WHERE action=? AND map_id IS ?",
        (action(id), id),
        |r| r.get(0),
    )?)
}

fn policy(db: &Connection, id: Option<i64>, generation: &str) -> Result<Value> {
    let values = network_values(current(db, id)?);
    Ok(json!({"networks":values,"revision":revision(db,id)?,"generation":generation}))
}

fn verify_policy(db: &Connection, id: Option<i64>, body: &ProbePolicy) -> Result<()> {
    ensure!(body.revision >= 0, bad());
    ensure!(
        body.revision == revision(db, id)?,
        fail(
            409,
            "Политика опроса изменилась. Проверьте актуальные сети."
        )
    );
    Ok(())
}

fn save_policy(
    db: &Connection,
    actor: &str,
    id: Option<i64>,
    body: ProbePolicy,
    generation: &str,
    now: f64,
) -> Result<Value> {
    if let Some(mid) = id {
        ensure!(
            db.prepare("SELECT 1 FROM topology WHERE id=?")?
                .exists([mid])?,
            fail(404, "Карта не найдена")
        );
    }
    let values = network_values(networks(&body.networks)?);
    verify_policy(db, id, &body)?;
    if let Some(mid) = id {
        if values.is_null() {
            db.execute("DELETE FROM map_probe_policy WHERE map_id=?", [mid])?;
        } else {
            db.execute(
                "INSERT INTO map_probe_policy VALUES(?,?)
                 ON CONFLICT(map_id) DO UPDATE SET networks=excluded.networks",
                (mid, values.to_string()),
            )?;
        }
    } else {
        db.execute(
            "INSERT INTO personal_probe_defaults VALUES(1,?)
            ON CONFLICT(id) DO UPDATE SET networks=excluded.networks",
            [values.to_string()],
        )?;
    }
    audit(
        db,
        actor,
        now,
        action(id),
        Audit {
            map_id: id,
            ..Default::default()
        },
    )?;
    Ok(json!({"networks":values,"revision":db.last_insert_rowid(),"generation":generation}))
}

fn preview(db: &Connection, id: i64, body: ProbePolicy) -> Result<Value> {
    ensure!(
        shared(db, id)?,
        fail(404, "Предпросмотр доступен только для общих карт")
    );
    verify_policy(db, Some(id), &body)?;
    let next = networks(&body.networks)?;
    let prior = current(db, Some(id))?;
    let graph = (Map { db, id }).graph()?;
    let (mut allowed, mut denied, mut enabled, mut disabled, mut dns) = (0, 0, 0, 0, 0);
    for target in graph.targets() {
        let Ok(ip) = target.parse::<IpAddr>() else {
            dns += 1;
            continue;
        };
        let permits = |nets: &Option<Vec<IpNet>>| {
            nets.as_ref()
                .is_none_or(|nets| nets.iter().any(|net| net.contains(&ip.to_canonical())))
        };
        let yes = permits(&next);
        if yes {
            allowed += 1
        } else {
            denied += 1
        }
        if yes != permits(&prior) {
            if yes { enabled += 1 } else { disabled += 1 }
        }
    }
    Ok(
        json!({"enabled":enabled,"disabled":disabled,"allowed":allowed,"denied":denied,"dns":dns,"revision":body.revision}),
    )
}
