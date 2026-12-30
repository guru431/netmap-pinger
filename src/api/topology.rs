//! Large request bodies have passed access checks before upload. Decode and
//! normalize them on the blocking pool, then recheck the pinned map under lock.
use super::{
    Access, App, Core, Graph, MAX_BODY, Query, Scope, attachment, bad, conflict, fail, parse,
};
use crate::{accounts, friendly, model};
use anyhow::{Result, ensure};
use axum::{
    Json,
    body::Bytes,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::net::IpAddr;

pub(super) fn request(
    app: &App,
    access: Access,
    method: &str,
    path: &str,
    q: &Query,
    body: Bytes,
) -> Result<Response> {
    let authorize = |core: &mut Core| {
        if method != "GET" {
            ensure!(
                !app.guarded()?,
                fail(503, "Идёт проверка новой версии. Повторите позже.")
            );
        }
        access.resolve(core, method, path)
    };
    match path {
        "/api/map/addresses" => {
            let values: Vec<String> = serde_json::from_slice(&body).map_err(|_| bad())?;
            ensure!(
                values.len() <= 5000 && values.iter().all(|v| v.chars().count() <= 512),
                bad()
            );
            let keys = app.with_core(|core| {
                let id = authorize(core)?.id;
                Ok(core.maps[&id].graph.mapped_keys())
            })?;
            let items: Vec<_> = values
                .iter()
                .map(|v| match model::address(v) {
                    Ok(a) => json!({"target":keys.get(&a).unwrap_or(&a)}),
                    Err(e) => json!({"error":e.to_string()}),
                })
                .collect();
            Ok(Json(json!({"rows":items})).into_response())
        }
        "/api/map" | "/api/map/preview" => {
            let graph = Graph::parse(&body);
            drop(body);
            let result = app.with_core(|core| {
                let scope = authorize(core)?;
                let proposed = match graph {
                    Ok(g) => g,
                    Err(err) => {
                        let detail = model::validation_detail(&err).ok_or_else(bad)?;
                        return Ok((StatusCode::UNPROCESSABLE_ENTITY, json!({"detail":detail})));
                    }
                };
                replace(
                    core,
                    app,
                    scope,
                    proposed,
                    q.nonnegative("import_revision")?,
                    method == "POST",
                )
            })?;
            Ok((result.0, Json(result.1)).into_response())
        }
        "/api/export" | "/api/export/diagram" => {
            let layout = (method == "POST").then(|| parse(&body)).transpose()?;
            let (id, graph, now) = app.with_core(|core| {
                let scope = authorize(core)?;
                let mut graph = core.maps[&scope.id].graph.clone();
                if !scope.netwatch() {
                    graph.settings.netwatch_recipient.clear();
                }
                Ok((scope.id, graph, core.now(scope.id)))
            })?;
            let date = chrono::DateTime::from_timestamp(now.floor() as i64, 0)
                .ok_or_else(bad)?
                .with_timezone(&app.zone)
                .date_naive();
            let name = format!("netmap-{id}-r{}-{date}", graph.revision);
            if layout.is_some() || q.get("format") == Some("friendly") {
                return Ok(attachment(
                    &format!("{name}.map"),
                    "application/octet-stream",
                    friendly::export(&graph, layout)?,
                ));
            }
            ensure!(q.get("format").is_none_or(|s| s == "json"), bad());
            Ok(attachment(
                &format!("{name}.json"),
                "application/json",
                serde_json::to_vec(&graph)?,
            ))
        }
        _ => Err(super::missing()),
    }
}

fn replace(
    core: &mut Core,
    app: &App,
    scope: Scope,
    mut proposed: Graph,
    import: Option<i64>,
    preview: bool,
) -> Result<(StatusCode, Value)> {
    let id = scope.id;
    let now = core.now(id);
    let map = core.map(id);
    let runtime = &core.maps[&id];
    let current = &runtime.graph;
    let stale = runtime.monitor.stale(&current.settings);
    proposed.revision = import.unwrap_or(proposed.revision);
    ensure!(proposed.revision == current.revision, conflict());
    proposed.retain_keys(&current.mapped_keys());
    scope.preserve(&mut proposed, current);
    // Measure the exact size after normalization, including any extra revision digit.
    let next = current
        .revision
        .checked_add(1)
        .filter(|&n| n < i64::MAX)
        .ok_or_else(conflict)?;
    proposed.revision = next;
    let size = serde_json::to_vec(&proposed)?.len();
    proposed.revision = current.revision;
    ensure!(
        size <= MAX_BODY
            || serde_json::to_vec(&proposed)?.len() < serde_json::to_vec(current)?.len(),
        fail(413, "После нормализации карта превышает допустимый размер")
    );
    let prior = current.targets();
    for t in proposed
        .nodes
        .iter()
        .filter(|n| n.enabled)
        .flat_map(|n| &n.addresses)
    {
        if !prior.contains(t.as_str())
            && let Ok(ip) = t.parse::<IpAddr>()
            && !(runtime.policy.permits(ip) || (scope.personal && runtime.policy.blocked()))
        {
            return Ok((
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"detail":{"message":"Адрес {0} запрещён политикой опроса","params":[t]}}),
            ));
        }
    }
    let response = if preview {
        let effects = map.transition(current, &proposed, now, stale, false)?;
        let mut result = model::preview(current, &proposed, effects);
        if scope.personal {
            result["quota"] = accounts::quota(map.db, scope.actor(), Some(&proposed), Some(id))?;
        }
        result
    } else if import.is_some() && current == &proposed {
        scope.payload(current)
    } else {
        proposed.revision = next;
        map.save_as(
            current,
            &proposed,
            now,
            stale,
            import.is_some(),
            scope.user.as_ref(),
        )?;
        let runtime = core.maps.get_mut(&id).unwrap();
        runtime.update_graph(proposed);
        if id == 1 {
            app.mail_wake.notify_one();
        }
        let out = scope.payload(&runtime.graph);
        if core.paused.get(&id) == Some(&"quota") {
            core.sync_maps()?;
            app.wake.notify_one();
        }
        out
    };
    Ok((StatusCode::OK, response))
}
