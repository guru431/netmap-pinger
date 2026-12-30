use crate::{
    App, Core, friendly,
    model::{self, Graph, MAX_BODY},
    monitor::resolve,
    store::{Map, Store, rows},
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use include_dir::{Dir, include_dir};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fmt, net::IpAddr, str::FromStr, time::Duration};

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
fn missing() -> anyhow::Error {
    fail(404, "Не найдено")
}
fn error(err: anyhow::Error) -> Response {
    if let Some(p) = err.downcast_ref::<Problem>() {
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
    pub fn number<T: FromStr>(&self, key: &str, default: T) -> Result<T> {
        self.get(key)
            .map_or(Ok(default), |s| s.parse().map_err(|_| bad()))
    }
    pub fn flag(&self, key: &str) -> Result<bool> {
        match self.get(key) {
            None | Some("false" | "0") => Ok(false),
            Some("true" | "1") => Ok(true),
            _ => Err(bad()),
        }
    }
}
static STATIC: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/netmap/static");

fn asset(path: &str) -> Result<Response> {
    let name = if path == "/" {
        "index.html"
    } else {
        path.strip_prefix("/static/").ok_or_else(missing)?
    };
    let mime = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("webmanifest") => "application/manifest+json",
        _ => return Err(missing()),
    };
    let data = STATIC.get_file(name).ok_or_else(missing)?.contents();
    Ok(([(header::CONTENT_TYPE, mime)], data).into_response())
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
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        res.headers_mut().insert(key, value.parse().unwrap());
    }
    res
}
fn boundary(headers: &HeaderMap, write: bool, hosts: &[String]) -> Result<()> {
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
                    .is_none_or(|s| s == format!("http://{host}").as_str()),
            fail(403, "Изменения разрешены только из этой веб-карты")
        );
    }
    Ok(())
}
fn authorize(app: &App, headers: &HeaderMap, q: &Query, write: bool) -> Result<()> {
    boundary(headers, write, &app.hosts)?;
    let id = q.number("map_id", 1i64)?;
    ensure!(id > 0, bad());
    if id != 1 {
        return Err(Problem(404, "Карта не найдена".into(), Some("map-unavailable")).into());
    }
    if write {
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
async fn dispatch(app: App, req: Request) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_owned();
    let method = parts.method;
    let write = !matches!(method.as_str(), "GET" | "HEAD");
    let q = Query::parse(parts.uri.query().unwrap_or(""));
    if let Err(err) = authorize(&app, &parts.headers, &q, write) {
        // A TCP close with unread data can reset the connection before the browser sees a 409.
        // Discard small requests without decoding them. Never wait for a bulk import.
        if write
            && parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|len| len <= 8192)
        {
            let _ = tokio::time::timeout(Duration::from_millis(500), to_bytes(body, 8192)).await;
        }
        return Err(err);
    }
    if !write && !path.starts_with("/api/") {
        return asset(&path);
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
    let limit = match path.as_str() {
        "/api/map" | "/api/map/preview" | "/api/export/diagram" => MAX_BODY,
        "/api/map/addresses" => 512 * 1024,
        _ => 4096,
    };
    let data = if write {
        tokio::time::timeout(Duration::from_secs(30), to_bytes(body, limit))
            .await
            .map_err(|_| fail(408, "Превышено время запроса"))?
            .map_err(|_| fail(413, "Размер запроса превышает допустимый объём"))?
    } else {
        Bytes::new()
    };
    if method == "POST" && path == "/api/diagnostics" {
        return crate::diagnostics::diagnostic(app, &data).await;
    }
    if method == "POST" && path == "/api/netwatch/test" {
        let revision = q
            .get("revision")
            .map(|v| v.parse::<i64>())
            .transpose()
            .map_err(|_| bad())?;
        return Ok(Json(crate::netwatch::test(&app, revision).await?).into_response());
    }
    if method == "POST" && path == "/api/map/target-check" {
        #[derive(Deserialize)]
        struct Target {
            target: String,
        }
        let input: Target = parse(&data)?;
        let name = model::address(&input.target).map_err(|_| bad())?;
        let (policy, timeout) = app
            .work(|c| Ok((c.policy.clone(), c.graph.settings.timeout.min(5.))))
            .await?;
        let status = if policy.blocked() {
            "denied"
        } else if policy.unrestricted() {
            "unrestricted"
        } else {
            let _slot = app
                .diagnostics
                .try_acquire()
                .map_err(|_| fail(429, "Проверка адреса уже выполняется"))?;
            match resolve(&name, timeout, app.dns.clone()).await {
                Some(ip) if policy.permits(ip) => "allowed",
                Some(_) => "denied",
                None => "unresolved",
            }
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
        return tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let mut core = app
                .core
                .lock()
                .map_err(|_| anyhow::anyhow!("Database unavailable"))?;
            core.check_writer()?;
            let now = core.now().next_up();
            let gap = core.monitor.stale(&core.graph.settings);
            let zone = app.zone.name();
            let Some(file) = core.store.db.path().filter(|s| !s.is_empty()) else {
                return report(core.map(), &path, &q, now, gap, zone);
            };
            // Pin a WAL snapshot before releasing the writer. Long reports must not stall polling.
            let mut db = rusqlite::Connection::open_with_flags(
                file,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            Store::register(&db)?;
            let tx = db.transaction()?;
            let revision: i64 =
                tx.query_row("SELECT revision FROM topology WHERE id=1", [], |r| r.get(0))?;
            ensure!(revision == core.graph.revision, conflict());
            core.check_writer()?;
            drop(core);
            report(Map { db: &tx, id: 1 }, &path, &q, now, gap, zone)
        })
        .await?;
    }
    app.clone()
        .work(move |c| c.route(&app, method.as_str(), &path, &q, data))
        .await
}
fn report(map: Map, path: &str, q: &Query, now: f64, stale: f64, zone: &str) -> Result<Response> {
    let result = match path {
        "/api/statistics" | "/api/statistics/compare" => {
            map.statistics(&map.graph()?, q, now, path.ends_with("/compare"))?
        }
        "/api/history/objects" => map.search(q, now)?,
        "/api/history" | "/api/history/sites" => {
            let result =
                map.history(q, &map.graph()?, now, stale, path.ends_with("/sites"), zone)?;
            if path == "/api/history" && q.flag("download")? {
                return Ok(attachment(
                    "netmap-history.json",
                    "application/json",
                    serde_json::to_vec(&result)?,
                ));
            }
            result
        }
        _ => return Err(missing()),
    };
    Ok(Json(result).into_response())
}
fn parse<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|_| bad())
}
fn attachment(name: &str, mime: &str, data: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, mime.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        Body::from(data),
    )
        .into_response()
}

impl Core {
    fn route(
        &mut self,
        app: &App,
        method: &str,
        path: &str,
        q: &Query,
        data: Bytes,
    ) -> Result<Response> {
        let now = self.now();
        let db = &self.store.db;
        let g = &self.graph;
        let map = self.map();
        let stale = self.monitor.stale(&g.settings);
        let generation = app.generation.as_ref();
        let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
        let result = match (method, parts.as_slice()) {
            ("GET", ["api", "state"]) => {
                let known = q.get("generation") == Some(generation)
                    && q.number("revision", -1i64)? == g.revision;
                let selected = q.get("selected_node");
                let mut out = self.state(
                    now,
                    known,
                    if selected.is_some() {
                        None
                    } else {
                        q.get("state_version")
                    },
                )?;
                if let Some(node) =
                    selected.and_then(|id| g.nodes.iter().find(|n| n.id == id && n.watched()))
                {
                    out["nodes"][&node.id]["netwatch"] = map.watch_state(
                        node,
                        now,
                        stale,
                        g.settings.netwatch_minutes,
                        self.mail.enabled && !g.settings.netwatch_recipient.is_empty(),
                    )?;
                }
                out["generation"] = json!(generation);
                out["timezone"] = json!(app.zone.name());
                out
            }
            ("GET", ["api", "health"]) => {
                let mut info = self.monitor.health(&g.settings);
                info["mail_status"] = json!(self.mail.status);
                let status = if info["ready"] == true {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return Ok((status, Json(info)).into_response());
            }
            ("GET", ["api", "operations"]) => {
                json!({"maps":[{"id":1,"name":g.name,"collector":self.monitor.health(&g.settings)}],
                    "mail":self.mail_info(now)?,"storage":self.sizes()})
            }
            ("GET", ["api", "metrics"])
                if std::env::var("NETMAP_METRICS").as_deref() == Ok("1") =>
            {
                let info = self.monitor.health(&g.settings);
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
                let state = self.state(now, true, None)?;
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
                ensure!(self.monitor.running, fail(409, "Опрос карты приостановлен"));
                let n = self.monitor.round_number + 1;
                self.monitor.requested = Some(n);
                app.wake.notify_one();
                json!({"scheduled":true,"round_number":n})
            }
            ("POST", ["api", "map", "addresses"]) => {
                let values: Vec<String> = parse(&data)?;
                ensure!(
                    values.len() <= 5000 && values.iter().all(|v| v.chars().count() <= 512),
                    bad()
                );
                let items: Vec<_> = values
                    .iter()
                    .map(|v| match model::address(v) {
                        Ok(a) => json!({"target":a}),
                        Err(e) => json!({"error":e.to_string()}),
                    })
                    .collect();
                json!({"rows":items})
            }
            ("POST", ["api", "map", "preview"]) | ("PUT", ["api", "map"]) => {
                let mut proposed = Graph::parse(&data).map_err(|_| bad())?;
                let import = q.get("import_revision").is_some();
                proposed.revision = q.number("import_revision", proposed.revision)?;
                ensure!(proposed.revision == g.revision, conflict());
                let prior = g.targets();
                for &t in proposed.targets().difference(&prior) {
                    if let Ok(ip) = t.parse::<IpAddr>() {
                        ensure!(
                            self.policy.permits(ip),
                            fail(422, "Адрес запрещён политикой опроса")
                        );
                    }
                }
                let mut updated = proposed.clone();
                updated.revision += 1;
                ensure!(
                    serde_json::to_vec(&updated)?.len() <= MAX_BODY
                        || serde_json::to_vec(&proposed)?.len() < serde_json::to_vec(g)?.len(),
                    fail(413, "После нормализации карта превышает допустимый размер")
                );
                if method == "POST" {
                    model::preview(
                        g,
                        &proposed,
                        map.transition(g, &proposed, now, stale, false)?,
                    )
                } else if import && g == &proposed {
                    json!(g)
                } else {
                    map.save(g, &updated, now, stale, import)?;
                    self.graph = updated;
                    app.wake.notify_one();
                    app.mail_wake.notify_one();
                    json!(self.graph)
                }
            }
            ("GET", ["api", "map", "versions"]) => {
                json!({"versions":rows(db,"SELECT id,revision,created_at,json_extract(body,'$.name') AS name FROM topology_backups WHERE map_id=? ORDER BY id DESC",[map.id])?})
            }
            ("GET", ["api", "map", "versions", key]) => {
                let id: i64 = key.parse().map_err(|_| bad())?;
                let body: String = db
                    .query_row(
                        "SELECT body FROM topology_backups WHERE map_id=? AND id=?",
                        (map.id, id),
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(missing)?;
                let mut previous = Graph::parse(body.as_bytes()).map_err(|_| bad())?;
                previous.revision = g.revision;
                previous.settings = g.settings.clone();
                let nodes = g.index();
                for n in &mut previous.nodes {
                    if let Some(current) = nodes.get(n.id.as_str()) {
                        n.netwatch = current.netwatch;
                    }
                }
                json!(previous)
            }
            ("GET", ["api", "export"]) | ("POST", ["api", "export", "diagram"]) => {
                let date = chrono::DateTime::from_timestamp(now as i64, 0)
                    .ok_or_else(bad)?
                    .with_timezone(&app.zone)
                    .date_naive();
                let name = format!("netmap-1-r{}-{date}", g.revision);
                if method == "POST" || q.get("format") == Some("friendly") {
                    let layout = if method == "POST" {
                        Some(parse(&data)?)
                    } else {
                        None
                    };
                    return Ok(attachment(
                        &format!("{name}.map"),
                        "application/octet-stream",
                        friendly::export(g, layout)?,
                    ));
                }
                ensure!(q.get("format").is_none_or(|s| s == "json"), bad());
                return Ok(attachment(
                    &format!("{name}.json"),
                    "application/json",
                    serde_json::to_vec(g)?,
                ));
            }
            ("GET", ["api", "maintenance"]) => {
                let a = q.number("since", f64::NAN)?;
                let b = q.number("until", f64::NAN)?;
                ensure!(a.is_finite() && b.is_finite() && a < b, bad());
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
                    since: f64,
                    until: f64,
                    reason: String,
                    #[serde(default)]
                    suppress_mail: bool,
                }
                let w: Window = parse(&data)?;
                let node = w.node_id.filter(|v| !v.is_empty());
                let site = w.site.filter(|v| !v.is_empty());
                ensure!(node.is_some()!=site.is_some() && g.nodes.iter().any(|n|node.as_ref()==Some(&n.id)||site.as_ref()==Some(&n.site)),bad());
                ensure!(
                    w.since >= -62135596800.
                        && w.until <= 253402214400.
                        && w.since < w.until
                        && !w.reason.trim().is_empty(),
                    bad()
                );
                model::text(&w.reason, 500, false).map_err(|_| bad())?;
                ensure!(
                    db.query_row(
                        "SELECT count(*) FROM maintenance_windows WHERE map_id=?",
                        [map.id],
                        |r| r.get::<_, usize>(0)
                    )? < 1000,
                    fail(409, "Достигнут лимит окон работ на карте")
                );
                db.execute("INSERT INTO maintenance_windows(map_id,node_id,site,since,until,reason,suppress_mail) VALUES(?,?,?,?,?,?,?)",
                    params![map.id,node,site,w.since,w.until,w.reason.trim(),w.suppress_mail])?;
                return Ok((
                    StatusCode::CREATED,
                    Json(json!({"id":db.last_insert_rowid()})),
                )
                    .into_response());
            }
            ("DELETE", ["api", "maintenance", key])
            | ("PUT", ["api", "maintenance", key, "mail"]) => {
                #[derive(Deserialize)]
                struct Mail {
                    suppress_mail: bool,
                    version: Option<i64>,
                }
                let id: i64 = key.parse().map_err(|_| bad())?;
                let mail: Option<Mail> = if method == "PUT" {
                    Some(parse(&data)?)
                } else {
                    None
                };
                let version = if let Some(m) = &mail {
                    m.version
                } else {
                    q.get("version")
                        .map(|v| v.parse::<i64>())
                        .transpose()
                        .map_err(|_| bad())?
                };
                let prev: i64 = db
                    .query_row(
                        "SELECT version FROM maintenance_windows WHERE map_id=? AND id=?",
                        (map.id, id),
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(missing)?;
                ensure!(
                    version.is_none_or(|v| v == prev),
                    fail(409, "Окно работ изменилось. Обновите список.")
                );
                if let Some(m) = mail {
                    db.execute("UPDATE maintenance_windows SET suppress_mail=?,version=version+1 WHERE map_id=? AND id=?",(m.suppress_mail,map.id,id))?;
                    json!({"suppress_mail":m.suppress_mail})
                } else {
                    db.execute(
                        "DELETE FROM maintenance_windows WHERE map_id=? AND id=?",
                        (map.id, id),
                    )?;
                    return Ok(StatusCode::NO_CONTENT.into_response());
                }
            }
            ("POST", ["api", "netwatch", "skip"]) => {
                #[derive(Deserialize)]
                struct Skip {
                    message_id: String,
                }
                let body: Skip = parse(&data)?;
                ensure!(body.message_id.len() <= 255, bad());
                self.skip(&body.message_id)?;
                app.mail_wake.notify_one();
                json!({"skipped":true})
            }
            _ => return Err(missing()),
        };
        Ok(Json(result).into_response())
    }

    fn sizes(&self) -> Value {
        let size = |suffix: &str| {
            self.store
                .db
                .path()
                .and_then(|path| std::fs::metadata(format!("{path}{suffix}")).ok())
                .map_or(0, |m| m.len())
        };
        json!({"database":size(""),"wal":size("-wal")})
    }
}
