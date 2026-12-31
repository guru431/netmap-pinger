use crate::{
    App, Core,
    access::{Access, Scope},
    accounts, admin, auth, history,
    model::{self, Graph, MAX_BODY},
    statistics,
    store::{Map, rows},
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fmt, net::IpAddr, time::Duration};

mod files;
mod topology;

#[derive(Debug)]
struct Problem(u16, String, Option<&'static str>);
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for Problem {}
pub fn fail(code: u16, detail: &str) -> anyhow::Error {
    Problem(code, detail.into(), None).into()
}
pub fn status(err: &anyhow::Error) -> Option<u16> {
    err.downcast_ref::<Problem>().map(|p| p.0)
}
#[derive(Debug)]
struct Quota(String, i64);
impl fmt::Display for Quota {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Quota {}
pub fn quota_error(message: &str, limit: i64) -> anyhow::Error {
    Quota(message.into(), limit).into()
}
pub fn bad() -> anyhow::Error {
    fail(422, "Проверьте значения полей")
}
pub fn conflict() -> anyhow::Error {
    Problem(
        409,
        "Карта изменилась. Проверьте текущую топологию.".into(),
        Some("revision-conflict"),
    )
    .into()
}
pub fn unavailable() -> anyhow::Error {
    Problem(404, "Карта не найдена".into(), Some("map-unavailable")).into()
}
fn mail_forbidden() -> anyhow::Error {
    fail(
        403,
        "Влияние на рассылку задаёт администратор исходной карты",
    )
}
fn missing() -> anyhow::Error {
    fail(404, "Не найдено")
}
fn error(err: anyhow::Error) -> Response {
    if let Some(q) = err.downcast_ref::<Quota>() {
        (
            StatusCode::CONFLICT,
            Json(json!({"detail":{"message":q.0,"params":[q.1]}})),
        )
            .into_response()
    } else if let Some(p) = err.downcast_ref::<Problem>() {
        let mut r = (
            StatusCode::from_u16(p.0).unwrap(),
            Json(json!({"detail":p.1})),
        )
            .into_response();
        if let Some(tag) = p.2 {
            r.headers_mut()
                .insert("x-netmap-error", tag.parse().unwrap());
        }
        r
    } else {
        eprintln!("Netmap: {err:#}");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"detail":"Ошибка сервера"})),
        )
            .into_response()
    }
}

#[derive(Clone)]
pub struct Query(Vec<(String, String)>);
impl Query {
    pub fn parse(raw: &str) -> Self {
        Self(
            form_urlencoded::parse(raw.as_bytes())
                .into_owned()
                .collect(),
        )
    }
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|x| x.0 == key)
            .map(|x| x.1.as_str())
    }
    pub fn all(&self, key: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|x| x.0 == key)
            .map(|x| x.1.as_str())
            .collect()
    }
    pub fn timestamp(&self, key: &str, default: f64) -> Result<f64> {
        self.get(key).map_or(Ok(default), |s| {
            // Period validation distinguishes non-finite times from bad syntax.
            s.trim()
                .parse()
                .ok()
                .or_else(|| model::coerce::decimal_number(s))
                .ok_or_else(bad)
        })
    }
    pub fn count(&self, key: &str, default: usize) -> Result<usize> {
        self.nonnegative(key)?
            .map_or(Ok(default), |n| usize::try_from(n).map_err(|_| bad()))
    }
    fn nonnegative(&self, key: &str) -> Result<Option<i64>> {
        self.get(key)
            .map(|s| {
                model::coerce::whole_number(s)
                    .filter(|v| *v >= 0)
                    .ok_or_else(bad)
            })
            .transpose()
    }
    pub fn lengths(&self, limits: &[(&str, usize)]) -> Result<()> {
        ensure!(
            limits
                .iter()
                .all(|&(key, max)| self.get(key).is_none_or(|v| v.chars().count() <= max)),
            bad()
        );
        Ok(())
    }
    pub fn flag(&self, key: &str) -> Result<bool> {
        self.get(key)
            .map_or(Ok(false), |s| model::coerce::flag(s).ok_or_else(bad))
    }
}
pub fn router(app: App) -> Router {
    Router::new().fallback(handle).with_state(app)
}
async fn handle(State(app): State<App>, req: Request) -> Response {
    let cache = if req.uri().path().starts_with("/static/") {
        "no-cache"
    } else {
        "no-store"
    };
    let mut res = dispatch(app, req).await.unwrap_or_else(error);
    for (key, value) in [
        ("cache-control", cache),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        res.headers_mut().insert(key, value.parse().unwrap());
    }
    res
}
pub(crate) fn boundary(headers: &mut HeaderMap, write: bool, app: &App, path: &str) -> Result<()> {
    let hosts = &app.hosts;
    let forwarded = headers.remove("x-forwarded-for");
    headers.remove("x-forwarded-prefix");
    let protocol = headers.remove("x-forwarded-proto");
    let scheme = if app.proxy {
        if !matches!(path, "/api/health" | "/api/metrics" | "/") {
            ensure!(
                protocol.is_some_and(|s| s == "https"),
                fail(403, "Требуется HTTPS")
            );
        }
        headers.insert("x-forwarded-proto", "https".parse()?);
        if !app.root_path.is_empty() {
            headers.insert("x-forwarded-prefix", app.root_path.parse()?);
        }
        if let Some(ip) = forwarded
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|p| p.trim().parse::<IpAddr>().ok())
        {
            headers.insert("x-forwarded-for", ip.to_string().parse()?);
        }
        ensure!(
            path != "/api/metrics" || forwarded.is_none(),
            fail(403, "Метрики доступны только локально")
        );
        "https"
    } else {
        "http"
    };
    for key in [
        "host",
        "origin",
        "sec-fetch-site",
        "x-netmap-request",
        "x-netmap-generation",
    ] {
        ensure!(
            headers.get_all(key).iter().count() <= 1,
            fail(400, "Повтор заголовка")
        );
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let authority = host
        .parse::<axum::http::uri::Authority>()
        .map_err(|_| fail(400, "Некорректный Host"))?;
    ensure!(
        !host.contains('@')
            && hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(authority.host())),
        fail(400, "Некорректный Host")
    );
    if write {
        ensure!(
            headers.get("x-netmap-request").is_some_and(|s| s == "1")
                && headers
                    .get("sec-fetch-site")
                    .is_none_or(|s| s != "cross-site")
                && headers
                    .get(header::ORIGIN)
                    .is_none_or(|s| s == format!("{scheme}://{host}").as_str()),
            fail(403, "Изменения разрешены только из этой веб-карты")
        );
        ensure!(
            !app.guarded()?,
            fail(503, "Идёт проверка новой версии. Повторите позже.")
        );
        if let Some(value) = headers.get("x-netmap-generation") {
            ensure!(value == app.generation.as_ref(), conflict())
        }
    }
    Ok(())
}
pub fn json_body(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = types.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    types.next().is_none()
        && mime.strip_prefix("application/").is_some_and(|kind| {
            kind == "json" || (kind.ends_with("+json") && !kind.contains(['/', ',', ' ', '\t']))
        })
}

async fn dispatch(app: App, req: Request) -> Result<Response> {
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    let method = parts.method;
    let write = !matches!(method.as_str(), "GET" | "HEAD");
    if !path.starts_with("/api/") {
        boundary(&mut parts.headers, write, &app, &path)?;
        return files::asset(&path, &method, &parts.headers);
    }
    let q = Query::parse(parts.uri.query().unwrap_or(""));
    let map_body = matches!(
        path.as_str(),
        "/api/map"
            | "/api/map/preview"
            | "/api/map/addresses"
            | "/api/map/target-check"
            | "/api/diagnostics"
            | "/api/export/diagram"
    );
    let limit = match path.as_str() {
        "/api/map" | "/api/map/preview" | "/api/export/diagram" => MAX_BODY,
        "/api/map/addresses" => 512 * 1024,
        path if path.contains("/probe-policy") || path.ends_with("personal-probe-policy") => 8192,
        _ => 4096,
    };
    let length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let preflight = async {
        boundary(&mut parts.headers, write, &app, &path)?;
        // TCP forwarding headers were discarded at the boundary. Use the actual peer
        // for transport checks, rate limits and the audit, including early denials.
        if !app.proxy
            && let Some(peer) = parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        {
            parts
                .headers
                .insert("x-forwarded-for", peer.0.ip().to_string().parse()?);
        }
        let requested = q
            .get("map_id")
            .map(|raw| {
                model::coerce::whole_number(raw)
                    .filter(|&v| v > 0 && !(map_body && raw.contains('.')))
                    .ok_or_else(|| fail(422, "Некорректный ID карты"))
            })
            .transpose()?;
        let mut access = Access {
            headers: parts.headers.clone(),
            requested,
        };
        if auth::handles(method.as_str(), &path) {
            auth::preflight(&app, &path, &access).await?;
        } else if write {
            let (check, verb, target) = (access.clone(), method.clone(), path.clone());
            let id = app
                .work(move |c| Ok(check.resolve(c, verb.as_str(), &target)?.id))
                .await?;
            // If the default map changes during upload, never apply the body to a different one.
            access.requested = Some(id);
            ensure!(
                length.is_none_or(|n| n <= limit as u64),
                fail(413, "Размер запроса превышает допустимый объём")
            );
            if map_body
                || admin::handles(method.as_str(), &path)
                || matches!(path.as_str(), "/api/maintenance" | "/api/netwatch/skip")
                || (method == "PUT"
                    && path.starts_with("/api/maintenance/")
                    && path.ends_with("/mail"))
            {
                ensure!(json_body(&parts.headers), bad());
            }
        }
        Ok(access)
    }
    .await;
    let access = match preflight {
        Ok(access) => access,
        Err(err) => {
            // A TCP close with unread data can reset the connection before the browser sees a 409.
            // Discard small requests without decoding them. Never wait for a bulk import.
            if write && length.is_some_and(|len| len <= 8192) {
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), to_bytes(body, 8192)).await;
            }
            return Err(err);
        }
    };
    if method == "GET" && path == "/api/watch" {
        return files::watch(&app, access, &parts.headers).await;
    }
    if path == "/api/history" && q.flag("download")? {
        ensure!(
            parts
                .headers
                .get("sec-fetch-site")
                .is_none_or(|v| v != "cross-site"),
            fail(403, "Загрузите историю из веб-карты")
        );
    }
    let data = if write {
        let bytes = tokio::time::timeout(Duration::from_secs(30), to_bytes(body, limit))
            .await
            .map_err(|_| fail(408, "Превышено время запроса"))?
            .map_err(|_| fail(413, "Размер запроса превышает допустимый объём"))?;
        // The installer can set the marker while a client is still uploading a map.
        ensure!(
            !app.guarded()?,
            fail(503, "Идёт проверка новой версии. Повторите позже.")
        );
        bytes
    } else {
        Bytes::new()
    };
    if auth::handles(method.as_str(), &path) {
        return auth::route(&app, method.as_str(), &path, &parts.headers, &data).await;
    }
    if admin::handles(method.as_str(), &path) {
        return admin::route(&app, method.as_str(), &path, &parts.headers, &q, &data).await;
    }
    if matches!(
        (method.as_str(), path.as_str()),
        ("PUT", "/api/map")
            | (
                "POST",
                "/api/map/preview" | "/api/map/addresses" | "/api/export/diagram"
            )
            | ("GET", "/api/export")
    ) {
        return tokio::task::spawn_blocking(move || {
            topology::request(&app, access, method.as_str(), &path, &q, data)
        })
        .await?;
    }
    if method == "POST" && path == "/api/diagnostics" {
        return crate::diagnostics::diagnostic(app, access, &data).await;
    }
    if method == "POST" && path == "/api/netwatch/test" {
        let revision = q.nonnegative("revision")?;
        return Ok(Json(crate::netwatch::test(&app, access, revision).await?).into_response());
    }
    if method == "POST" && path == "/api/map/target-check" {
        #[derive(Deserialize)]
        struct Target {
            target: String,
        }
        let input: Target = parse(&data)?;
        ensure!((1..=253).contains(&input.target.chars().count()), bad());
        let name = model::address(&input.target).map_err(|e| fail(422, &e.to_string()))?;
        let check = access.clone();
        let (scope, policy, timeout) = app
            .work(move |c| {
                let scope = check.resolve(c, "POST", "/api/map/target-check")?;
                let state = &c.maps[&scope.id];
                Ok((
                    scope,
                    state.policy.clone(),
                    state.graph.settings.timeout.min(5.),
                ))
            })
            .await?;
        let status = if policy.blocked() {
            "denied"
        } else if policy.unrestricted() && !scope.personal {
            "unrestricted"
        } else {
            let _slot = app.diagnostics.check(scope.actor())?;
            let ip = app.cache.lookup(&name, timeout, app.dns.clone()).await;
            app.work(move |c| {
                let scope = access.resolve(c, "POST", "/api/map/target-check")?;
                let policy = &c.maps[&scope.id].policy;
                Ok(match ip {
                    _ if policy.blocked() => "denied",
                    Some(ip) if policy.permits(ip) => "allowed",
                    Some(_) => "denied",
                    None => "unresolved",
                })
            })
            .await?
        };
        return Ok(Json(json!({"status":status})).into_response());
    }
    if method == "GET"
        && matches!(
            path.as_str(),
            "/api/history"
                | "/api/history/sites"
                | "/api/history/objects"
                | "/api/statistics"
                | "/api/statistics/compare"
        )
    {
        let slot = app
            .history
            .clone()
            .try_acquire_owned()
            .map_err(|_| fail(429, "Слишком много запросов истории. Повторите позже."))?;
        let zone = app.zone.name();
        if path == "/api/history" && q.flag("download")? {
            let body = history::stream(move |sink| {
                let _slot = slot;
                snapshot(
                    &app,
                    &access,
                    &path,
                    |now| history::Filters::new(&q, now, false),
                    |map, now, gap, filters| map.download(filters, now, gap, zone, sink),
                )
            })
            .await?;
            return Ok(attachment("netmap-history.json", "application/json", body));
        }
        return tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let result = match path.as_str() {
                "/api/statistics" | "/api/statistics/compare" => snapshot(
                    &app,
                    &access,
                    &path,
                    |_| statistics::Filters::new(&q, path.ends_with("/compare")),
                    |map, now, _, filters| map.statistics(&map.graph()?, filters, now),
                ),
                "/api/history/objects" => snapshot(
                    &app,
                    &access,
                    &path,
                    |_| history::Search::new(&q),
                    |map, now, _, search| map.search(search, now),
                ),
                _ => snapshot(
                    &app,
                    &access,
                    &path,
                    |now| history::Filters::new(&q, now, path.ends_with("/sites")),
                    |map, now, gap, filters| map.history(filters, now, gap),
                ),
            }?;
            Ok(Json(result).into_response())
        })
        .await?;
    }
    app.clone()
        .work(move |c| {
            let scope = access.resolve(c, method.as_str(), &path)?;
            c.route(&app, &scope, method.as_str(), &path, &q, data)
        })
        .await
}
fn snapshot<F, T>(
    app: &App,
    access: &Access,
    path: &str,
    validate: impl FnOnce(f64) -> Result<F>,
    read: impl FnOnce(Map, f64, f64, F) -> Result<T>,
) -> Result<T> {
    let (id, now, filters, gap, db) = app.with_core(|core| {
        let id = access.resolve(core, "GET", path)?.id;
        let now = core.now(id);
        // Validate after authorization but before pinning the WAL or copying
        // a potentially large in-memory database.
        let filters = validate(now)?;
        let state = &core.maps[&id];
        let gap = state.monitor.stale(&state.graph.settings);
        let db = core.store.report_reader(id, state.graph.revision)?;
        core.check_writer()?;
        Ok((id, now, filters, gap, db))
    })?;
    let map = Map { db: &db, id };
    // Edits can create history after the last collector tick. When the wall
    // clock moves back, keep those rows inside the report's half-open period.
    let now = map
        .latest()?
        .filter(|&t| t >= now)
        .map_or(now, f64::next_up);
    read(map, now, gap, filters)
}
fn resource_id(key: &str, absent: fn() -> anyhow::Error) -> Result<i64> {
    let id = model::coerce::whole_number(key).ok_or_else(|| {
        let digits = key.trim().trim_start_matches(['-', '+']);
        if digits.len() >= 19 && digits.bytes().all(|b| b.is_ascii_digit()) {
            absent()
        } else {
            bad()
        }
    })?;
    ensure!(id > 0, absent());
    Ok(id)
}

fn parse<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    model::parse_object(data).map_err(|_| bad())
}
fn attachment(name: &str, mime: &str, data: impl Into<Body>) -> Response {
    (
        [
            (header::CONTENT_TYPE, mime.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        data.into(),
    )
        .into_response()
}

impl Core {
    fn route(
        &mut self,
        app: &App,
        scope: &Scope,
        method: &str,
        path: &str,
        q: &Query,
        data: Bytes,
    ) -> Result<Response> {
        let id = scope.id;
        if id == 0 {
            let mut out = json!({"graph":null,"netwatch_ready":false});
            scope.state(app, self, &mut out);
            return Ok(Json(out).into_response());
        }
        let now = self.now(id);
        let db = &self.store.db;
        let runtime = &self.maps[&id];
        let g = &runtime.graph;
        let map = self.map(id);
        let generation = app.generation.as_ref();
        let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
        let result = match (method, parts.as_slice()) {
            ("GET", ["api", "state"]) => {
                q.lengths(&[
                    ("generation", 100),
                    ("selected_node", 100),
                    ("state_version", 64),
                ])?;
                let revision = q.nonnegative("revision")?;
                let known = q.get("generation") == Some(generation) && revision == Some(g.revision);
                let mut out = self.state(
                    id,
                    now,
                    known,
                    q.get("state_version"),
                    q.get("selected_node"),
                    (scope.actor(), scope.level),
                )?;
                scope.state(app, self, &mut out);
                out
            }
            ("GET", ["api", "health"]) => {
                let mut info = runtime.monitor.health(&g.settings, now);
                if self.accounts {
                    info.as_object_mut().unwrap().retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "alive" | "ready" | "status" | "last_completed" | "last_progress"
                        )
                    });
                } else {
                    info["mail_status"] = json!(self.mail.status);
                }
                let status = if info["ready"] == true {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return Ok((status, Json(info)).into_response());
            }
            ("GET", ["api", "operations"]) => {
                let maps = if let Some(user) = &scope.user {
                    let mut visible = Vec::new();
                    for entry in accounts::list_maps(db, user)? {
                        let key = entry["id"].as_i64().ok_or_else(bad)?;
                        let collector = if let Some(reason) = self.paused.get(&key) {
                            json!({"status":"stopped","paused_reason":reason})
                        } else {
                            let m = self.maps.get_mut(&key).ok_or_else(missing)?;
                            let at = if key == id {
                                now
                            } else {
                                m.now((self.clock)())
                            };
                            m.monitor.health(&m.graph.settings, at)
                        };
                        visible.push(json!({"id":key,"name":entry["name"],"personal":entry["personal"],"collector":collector}));
                    }
                    visible
                } else {
                    vec![
                        json!({"id":1,"name":g.name,"collector":runtime.monitor.health(&g.settings,now)}),
                    ]
                };
                let (mail, storage) = if scope.netwatch() {
                    (self.mail_info(now)?, self.sizes())
                } else {
                    (Value::Null, Value::Null)
                };
                json!({"maps":maps,"mail":mail,"storage":storage})
            }
            ("GET", ["api", "metrics"])
                if std::env::var("NETMAP_METRICS").as_deref() == Ok("1") =>
            {
                let info = runtime.monitor.health(&g.settings, now);
                let mut text = String::new();
                let mut gauge = |k: &str, v: f64| {
                    text.push_str(&format!("# TYPE netmap_{k} gauge\nnetmap_{k} {v}\n"))
                };
                for k in [
                    "targets",
                    "completed",
                    "ping_error",
                    "exceeds_interval",
                    "clock_error",
                ] {
                    gauge(
                        k,
                        info[k]
                            .as_f64()
                            .unwrap_or_else(|| u8::from(info[k] == true) as f64),
                    );
                }
                gauge(
                    "round_seconds",
                    info["duration"].as_f64().unwrap_or_default(),
                );
                for k in ["database", "wal"] {
                    gauge(
                        &format!("{k}_bytes"),
                        self.sizes()[k].as_f64().unwrap_or_default(),
                    );
                }
                let (queued, oldest) = self.queue_size(now)?;
                gauge("outbox_queued", queued as f64);
                gauge("outbox_oldest_seconds", oldest.unwrap_or_default());
                text.push_str("# TYPE netmap_nodes gauge\n");
                let state = self.state(id, now, true, None, None, (0, 2))?;
                for (k, v) in state["counts"].as_object().unwrap() {
                    text.push_str(&format!("netmap_nodes{{status=\"{k}\"}} {v}\n"));
                }
                text.push_str("# EOF\n");
                return Ok((
                    [(
                        header::CONTENT_TYPE,
                        "application/openmetrics-text; version=1.0.0; charset=utf-8",
                    )],
                    text,
                )
                    .into_response());
            }
            ("POST", ["api", "poll"]) => {
                ensure!(
                    runtime.monitor.running,
                    fail(409, "Опрос карты приостановлен")
                );
                let runtime = self.maps.get_mut(&id).unwrap();
                let n = runtime.monitor.round_number + 1;
                runtime.monitor.requested.insert(n);
                runtime.wake.notify_one();
                json!({"scheduled":true,"round_number":n})
            }
            ("GET", ["api", "map", "versions"]) => {
                json!({"versions":rows(db,"SELECT id,revision,created_at,CASE WHEN json_valid(body) THEN json_extract(body,'$.name') END AS name FROM topology_backups WHERE map_id=? ORDER BY id DESC",[map.id])?})
            }
            ("GET", ["api", "map", "versions", key]) => {
                let absent = || fail(404, "Версия карты не найдена");
                let id = resource_id(key, absent)?;
                let body: String = db
                    .query_row(
                        "SELECT CAST(body AS TEXT) FROM topology_backups WHERE map_id=? AND id=?",
                        (map.id, id),
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(absent)?;
                let mut previous = Graph::stored(body.as_bytes())
                    .map_err(|_| fail(422, "Не удалось прочитать сохранённую версию карты"))?;
                previous.revision = g.revision;
                previous.settings = g.settings.clone();
                let nodes = g.index();
                for n in &mut previous.nodes {
                    if let Some(current) = nodes.get(n.id.as_str()) {
                        n.netwatch = current.netwatch;
                    }
                }
                scope.preserve(&mut previous, g);
                scope.payload(&previous)
            }
            ("GET", ["api", "maintenance"]) => {
                let a = q.timestamp("since", f64::NAN)?;
                let b = q.timestamp("until", f64::NAN)?;
                ensure!(
                    a.is_finite() && b.is_finite() && a < b,
                    fail(422, "Начало периода должно быть раньше конца")
                );
                let mut items=rows(db,"SELECT id,node_id,site,since,until,reason,suppress_mail,version FROM maintenance_windows WHERE map_id=? AND
                    ((since<? AND until>?) OR (? AND since>=?)) ORDER BY since,id LIMIT 1000",(map.id,b,a,q.flag("upcoming")?,now))?;
                let nodes = g.index();
                for w in &mut items {
                    w["node_name"] = json!(
                        w["node_id"]
                            .as_str()
                            .and_then(|k| nodes.get(k))
                            .map(|n| &n.name)
                    );
                }
                json!({"items":items,"generation":generation,"server_time":now})
            }
            ("POST", ["api", "maintenance"]) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Window {
                    node_id: Option<String>,
                    site: Option<String>,
                    #[serde(deserialize_with = "model::coerce::float")]
                    since: f64,
                    #[serde(deserialize_with = "model::coerce::float")]
                    until: f64,
                    reason: String,
                    #[serde(default, deserialize_with = "model::coerce::boolean")]
                    suppress_mail: bool,
                }
                let w: Window = parse(&data)?;
                for value in [&w.node_id, &w.site].into_iter().flatten() {
                    model::text(value, 100, false).map_err(|_| bad())?;
                }
                let node = w.node_id.filter(|v| !v.is_empty());
                let site = w.site.filter(|v| !v.is_empty());
                ensure!(node.is_some()!=site.is_some() && g.nodes.iter().any(|n|node.as_ref()==Some(&n.id)||site.as_ref()==Some(&n.site)),
                        fail(422, "Выберите узел или площадку"));
                let timestamps = -62135596800.0..=253402214400.0;
                ensure!(
                    timestamps.contains(&w.since) && timestamps.contains(&w.until),
                    bad()
                );
                ensure!(
                    w.since < w.until,
                    fail(422, "Начало периода должно быть раньше конца")
                );
                ensure!(
                    !w.reason.trim().is_empty(),
                    fail(422, "Укажите причину плановых работ")
                );
                model::text(&w.reason, 500, false).map_err(|_| bad())?;
                ensure!(!w.suppress_mail || scope.netwatch(), mail_forbidden());
                let tx = rusqlite::Transaction::new_unchecked(
                    db,
                    rusqlite::TransactionBehavior::Immediate,
                )?;
                ensure!(
                    tx.query_row(
                        "SELECT count(*) FROM maintenance_windows WHERE map_id=?",
                        [map.id],
                        |r| r.get::<_, usize>(0)
                    )? < 1000,
                    fail(409, "Достигнут лимит окон работ на карте")
                );
                tx.execute("INSERT INTO maintenance_windows(map_id,node_id,site,since,until,reason,suppress_mail) VALUES(?,?,?,?,?,?,?)",
                    params![map.id,node,site,w.since,w.until,w.reason.trim(),w.suppress_mail])?;
                let id = tx.last_insert_rowid();
                tx.commit()?;
                return Ok((StatusCode::CREATED, Json(json!({"id":id}))).into_response());
            }
            ("DELETE", ["api", "maintenance", key])
            | ("PUT", ["api", "maintenance", key, "mail"]) => {
                #[derive(Deserialize)]
                struct Mail {
                    #[serde(deserialize_with = "model::coerce::boolean")]
                    suppress_mail: bool,
                    #[serde(default, deserialize_with = "model::coerce::optional_integer")]
                    version: Option<i64>,
                }
                let mail: Option<Mail> = if method == "PUT" {
                    ensure!(scope.netwatch(), mail_forbidden());
                    Some(parse(&data)?)
                } else {
                    None
                };
                let version = if let Some(m) = &mail {
                    m.version
                } else {
                    q.nonnegative("version")?
                };
                ensure!(version.is_none_or(|v| v >= 0), bad());
                let absent = || fail(404, "Окно работ не найдено");
                let id = resource_id(key, absent)?;
                let tx = rusqlite::Transaction::new_unchecked(
                    db,
                    rusqlite::TransactionBehavior::Immediate,
                )?;
                let (prev,muted): (i64,bool) = tx
                    .query_row(
                        "SELECT version,suppress_mail FROM maintenance_windows WHERE map_id=? AND id=?",
                        (map.id, id),
                        |r| Ok((r.get(0)?,r.get(1)?)),
                    )
                    .optional()?
                    .ok_or_else(absent)?;
                ensure!(
                    version.is_none_or(|v| v == prev),
                    fail(409, "Окно работ изменилось. Обновите список.")
                );
                if let Some(m) = mail {
                    tx.execute("UPDATE maintenance_windows SET suppress_mail=?,version=version+1 WHERE map_id=? AND id=?",(m.suppress_mail,map.id,id))?;
                    tx.commit()?;
                    json!({"suppress_mail":m.suppress_mail})
                } else {
                    ensure!(!muted || scope.netwatch(), mail_forbidden());
                    tx.execute(
                        "DELETE FROM maintenance_windows WHERE map_id=? AND id=?",
                        (map.id, id),
                    )?;
                    tx.commit()?;
                    return Ok(StatusCode::NO_CONTENT.into_response());
                }
            }
            ("POST", ["api", "netwatch", "skip"]) => {
                #[derive(Deserialize)]
                struct Skip {
                    message_id: String,
                }
                let body: Skip = parse(&data)?;
                ensure!(body.message_id.chars().count() <= 255, bad());
                self.skip(&body.message_id)?;
                app.mail_wake.notify_one();
                json!({"skipped":true})
            }
            _ => return Err(missing()),
        };
        Ok(Json(result).into_response())
    }

    fn sizes(&self) -> Value {
        json!({"database":self.store.file_size(""),"wal":self.store.file_size("-wal")})
    }
}
