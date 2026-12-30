//! CLI provisioning, authentication and session storage compatible with netmap.accounts.
#[path = "password.rs"]
mod password;

use crate::{
    App,
    access::Access,
    accounts::{self, Audit, audit},
    api::{bad, fail, json_body, status},
    store::{self, Store},
};
use anyhow::{Result, ensure};
use axum::{
    Json,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use password::token_digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::Semaphore;

const SESSION_AGE: u32 = 12 * 60 * 60;

#[derive(clap::Args)]
pub struct Cli {
    /// Create the first Netmap administrator, then exit.
    #[arg(long, conflicts_with_all = ["backup", "import_friendly", "fd"])]
    create_admin: bool,
    /// Initial administrator login (default admin).
    #[arg(long, requires = "create_admin")]
    username: Option<String>,
    /// Import the selected user's bcrypt entry instead of prompting for a password.
    #[arg(long, requires = "create_admin")]
    from_htpasswd: Option<PathBuf>,
}

impl Cli {
    pub fn run(&self, db: &Path) -> Result<bool> {
        if !self.create_admin {
            return Ok(false);
        }
        let name = self.username.as_deref().unwrap_or("admin");
        ensure!(password::valid(name), "Некорректный логин");
        ensure!(
            db != Path::new(":memory:"),
            "Для создания администратора нужен файл базы"
        );
        let exists = db.try_exists()?;
        if exists {
            let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            ensure!(
                !store::has_table(&conn, "users")?
                    || !conn
                        .prepare("SELECT 1 FROM users WHERE admin=1")?
                        .exists([])?,
                "Администратор уже создан"
            );
        }
        let hash = if let Some(path) = &self.from_htpasswd {
            password::import(path, name)?
        } else {
            let entered = rpassword::prompt_password("Пароль: ")?;
            password::check(&entered, true)?;
            ensure!(
                entered == rpassword::prompt_password("Повторите пароль: ")?,
                "Пароли не совпадают"
            );
            password::hash(&entered)?
        };
        let username = name.to_ascii_lowercase();
        let create = |path: &Path| -> Result<()> {
            let mut store = Store::open(path)?;
            accounts::init(&mut store.db)?;
            ensure!(
                store.db.execute(
                    "INSERT INTO users(username,password_hash,admin)
                 SELECT ?,?,1 WHERE NOT EXISTS (SELECT 1 FROM users WHERE admin=1)",
                    params![username, hash],
                )? == 1,
                "Администратор уже создан"
            );
            Ok(())
        };
        if exists {
            create(db)?;
        } else {
            store::publish(db, create)?;
        }
        println!("Администратор {username} создан.");
        Ok(true)
    }
}

#[derive(Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub admin: bool,
}

// The request boundary removes client-supplied forwarding headers on TCP
// and sets these values only for the private HTTPS proxy.
fn secure(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .is_some_and(|v| v == "https")
}

fn transport(headers: &HeaderMap) -> Result<()> {
    let local = headers.get("x-forwarded-for").is_none_or(|v| {
        v.to_str()
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.to_canonical().is_loopback())
    });
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<axum::http::uri::Authority>().ok());
    ensure!(
        secure(headers)
            || local
                && host.is_some_and(|h| {
                    h.host().eq_ignore_ascii_case("localhost")
                        || matches!(h.host(), "127.0.0.1" | "[::1]")
                }),
        fail(403, "Вход доступен по HTTPS или с локального компьютера")
    );
    Ok(())
}

fn source(headers: &HeaderMap) -> String {
    let ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    match ip {
        Some(IpAddr::V6(v6)) => ipnet::Ipv6Net::new(v6, 64).unwrap().trunc().to_string(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        None => "local".into(),
    }
}

fn prefix(headers: &HeaderMap) -> &str {
    headers
        .get("x-forwarded-prefix")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .trim_end_matches('/')
}

fn cookie_name(headers: &HeaderMap) -> &'static str {
    if !secure(headers) {
        "netmap_session"
    } else if prefix(headers).is_empty() {
        "__Host-netmap_session"
    } else {
        "__Secure-netmap_session"
    }
}

fn cookie_hash(headers: &HeaderMap) -> Option<String> {
    let expected = cookie_name(headers);
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .filter_map(|(name, token)| (name == expected).then_some(token));
    let token = matches.next()?;
    (token.len() == 43 && matches.next().is_none()).then(|| token_digest(token))
}

fn with_cookie(headers: &HeaderMap, token: &str, body: serde_json::Value) -> Result<Response> {
    let name = cookie_name(headers);
    let path = prefix(headers);
    let secure = if secure(headers) { "; Secure" } else { "" };
    let age = if token.is_empty() { 0 } else { SESSION_AGE };
    let cookie =
        format!("{name}={token}; Path={path}/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}");
    let mut response = Json(body).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie.parse()?);
    Ok(response)
}

fn session(db: &Connection, hash: Option<&str>, now: f64) -> Result<Option<User>> {
    let Some(hash) = hash else { return Ok(None) };
    let record = db.query_row(
        "SELECT u.id,u.username,u.admin,s.last_seen_at FROM users u JOIN sessions s ON s.user_id=u.id
         WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0",
        params![hash, now],
        |row| Ok((User {id:row.get(0)?, username:row.get(1)?, admin:row.get(2)?}, row.get::<_, f64>(3)?)),
    ).optional()?;
    let Some((user, seen)) = record else {
        return Ok(None);
    };
    if now - seen >= 600. {
        db.execute(
            "UPDATE sessions SET last_seen_at=? WHERE token_hash=?",
            params![now, hash],
        )?;
    }
    Ok(Some(user))
}

pub fn user(db: &Connection, headers: &HeaderMap, now: f64) -> Result<User> {
    transport(headers)?;
    session(db, cookie_hash(headers).as_deref(), now)?
        .ok_or_else(|| fail(401, "Войдите в Netmap Pinger"))
}

pub fn admin(db: &Connection, headers: &HeaderMap, now: f64) -> Result<User> {
    let actor = user(db, headers, now)?;
    ensure!(actor.admin, fail(403, "Требуются права администратора"));
    Ok(actor)
}

fn start_session(db: &Connection, id: i64, password_hash: &str, now: f64) -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    let token = URL_SAFE_NO_PAD.encode(bytes);
    db.execute("DELETE FROM sessions WHERE expires_at<=?", [now])?;
    ensure!(
        db.execute(
            "INSERT INTO sessions(token_hash,user_id,expires_at,created_at,last_seen_at)
         SELECT ?,id,?,?,? FROM users WHERE id=? AND password_hash=? AND disabled=0",
            params![
                token_digest(&token),
                now + f64::from(SESSION_AGE),
                now,
                now,
                id,
                password_hash
            ],
        )? == 1,
        fail(401, "Неверный логин или пароль")
    );
    // Insertion order survives wall-clock corrections.
    db.execute(
        "DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE user_id=? ORDER BY rowid DESC LIMIT -1 OFFSET 20)",
        [id],
    )?;
    Ok(token)
}

type Key = (String, String);

#[derive(Default)]
struct Attempts {
    until: u64,
    failures: HashMap<Key, usize>,
    order: VecDeque<Key>,
    pending: HashMap<Key, usize>,
    successes: HashMap<String, usize>,
    reported: HashSet<(String, &'static str, String)>,
}

fn too_many() -> anyhow::Error {
    fail(429, "Слишком много попыток. Повторите через минуту.")
}

impl Attempts {
    fn refresh(&mut self, now: u64) {
        if now >= self.until {
            self.until = now + 60;
            self.failures.clear();
            self.order.clear();
            self.successes.clear();
            self.reported.clear();
        }
    }

    fn count(&self, key: &Key) -> usize {
        self.failures.get(key).copied().unwrap_or(0) + self.pending.get(key).copied().unwrap_or(0)
    }

    fn reserve(
        &mut self,
        now: u64,
        source: &str,
        username: &str,
        limits: [usize; 3],
    ) -> Result<[Key; 3]> {
        self.refresh(now);
        let keys = [
            (source.into(), String::new()),
            (String::new(), username.into()),
            (source.into(), username.into()),
        ];
        ensure!(
            self.successes.get(username).copied().unwrap_or(0) < 30
                && keys
                    .iter()
                    .zip(limits)
                    .all(|(k, limit)| self.count(k) < limit),
            too_many()
        );
        for key in &keys {
            *self.pending.entry(key.clone()).or_default() += 1;
        }
        Ok(keys)
    }

    fn finish(&mut self, now: u64, keys: [Key; 3], success: bool) {
        self.refresh(now);
        if success {
            *self.successes.entry(keys[1].1.clone()).or_default() += 1;
        }
        for key in keys {
            let pending = self.pending.get_mut(&key).unwrap();
            *pending -= 1;
            if *pending == 0 {
                self.pending.remove(&key);
            }
            if !success {
                // Counter in the Python server evicts the oldest distinct key.
                if !self.failures.contains_key(&key) {
                    if self.order.len() == 4096 {
                        self.failures.remove(&self.order.pop_front().unwrap());
                    }
                    self.order.push_back(key.clone());
                }
                *self.failures.entry(key).or_default() += 1;
            }
        }
    }
}

struct Workers {
    start: Instant,
    attempts: Mutex<Attempts>,
    limits: [usize; 3],
    slots: Semaphore,
    capacity: Arc<Semaphore>,
}

impl Workers {
    fn new(workers: usize, queue: usize, limits: [usize; 3]) -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            attempts: Mutex::default(),
            limits,
            slots: Semaphore::new(workers),
            capacity: Arc::new(Semaphore::new(workers + queue)),
        })
    }

    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        attempt: Option<(&str, &str)>,
        job: impl FnOnce() -> Result<Option<T>> + Send + 'static,
    ) -> Result<Option<T>> {
        let permit = self.capacity.clone().try_acquire_owned().map_err(|_| {
            fail(
                429,
                "Слишком много одновременных запросов. Повторите позже.",
            )
        })?;
        let keys = attempt
            .map(|(source, name)| {
                self.attempts.lock().unwrap().reserve(
                    self.start.elapsed().as_secs(),
                    source,
                    name,
                    self.limits,
                )
            })
            .transpose()?;
        let pool = self.clone();
        // Keep both limits and reservations even if the HTTP client disconnects.
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = pool.slots.acquire().await?;
            let result = tokio::task::spawn_blocking(job).await;
            if let Some(keys) = keys {
                pool.attempts.lock().unwrap().finish(
                    pool.start.elapsed().as_secs(),
                    keys,
                    matches!(result, Ok(Ok(Some(_)))),
                );
            }
            result?
        })
        .await?
    }
}

pub struct Auth {
    enabled: bool,
    login: Arc<Workers>,
    password: Arc<Workers>,
    legacy: Option<password::Legacy>,
}

impl Auth {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            login: Workers::new(2, 12, [60, 50, 5]),
            password: Workers::new(1, 3, [30, 5, 5]),
            legacy: if enabled {
                None
            } else {
                password::Legacy::from_env()
            },
        }
    }

    pub fn password_change(&self) -> bool {
        self.legacy.is_some()
    }

    fn first_denial(&self, source: &str, action: &'static str, username: &str) -> bool {
        let mut attempts = self.login.attempts.lock().unwrap();
        attempts.refresh(self.login.start.elapsed().as_secs());
        let key = if action == "rate_limit" { "" } else { username };
        attempts.reported.len() < 4096
            && attempts
                .reported
                .insert((source.into(), action, key.into()))
    }
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    fn parse(data: &[u8]) -> Result<Self> {
        let mut body: Self = crate::model::parse_object(data).map_err(|_| bad())?;
        ensure!(password::valid(&body.username), bad());
        body.username.make_ascii_lowercase();
        Ok(body)
    }
}

#[derive(Deserialize)]
struct Change {
    current: String,
    replacement: String,
}

fn check_source(pool: &Workers, source: &str) -> Result<()> {
    let mut attempts = pool.attempts.lock().unwrap();
    attempts.refresh(pool.start.elapsed().as_secs());
    ensure!(
        attempts.count(&(source.into(), String::new())) < pool.limits[0],
        too_many()
    );
    Ok(())
}

async fn login(
    app: &App,
    headers: &HeaderMap,
    data: &[u8],
    actor: &mut String,
) -> Result<Response> {
    let client = source(headers);
    check_source(&app.auth.login, &client)?;
    let body = Credentials::parse(data)?;
    *actor = body.username.clone();
    password::check(&body.password, false)?;
    let record = app
        .work(move |c| {
            Ok(c.store
                .db
                .query_row(
                    "SELECT id,password_hash FROM users WHERE username=? AND disabled=0",
                    [body.username],
                    |r| {
                        let hash = r.get_ref(1)?.as_str().unwrap_or_default();
                        Ok((r.get::<_, i64>(0)?, hash.to_owned()))
                    },
                )
                .optional()?)
        })
        .await?;
    let (id, hash) = app
        .auth
        .login
        .run(Some((&client, actor)), move || {
            let stored = record.as_ref().map(|(_, hash)| hash.as_str());
            Ok(if password::verify(&body.password, stored) {
                record
            } else {
                None
            })
        })
        .await?
        .ok_or_else(|| fail(401, "Неверный логин или пароль"))?;
    let old = cookie_hash(headers);
    let username = actor.clone();
    let token = app
        .work(move |c| {
            let now = (c.clock)();
            let tx = c.store.db.transaction()?;
            let token = start_session(&tx, id, &hash, now)?;
            if let Some(old) = old {
                tx.execute("DELETE FROM sessions WHERE token_hash=?", [old])?;
            }
            audit(
                &tx,
                &username,
                now,
                "login",
                Audit {
                    source: Some(&client),
                    ..Audit::default()
                },
            )?;
            tx.commit()?;
            Ok(token)
        })
        .await?;
    with_cookie(headers, &token, json!({"signed_in":true}))
}

async fn logout(app: &App, headers: &HeaderMap) -> Result<Response> {
    if let Some(hash) = cookie_hash(headers) {
        let client = source(headers);
        app.work(move |c| {
            let now = (c.clock)();
            let tx = c.store.db.transaction()?;
            if let Some(actor) = session(&tx, Some(&hash), now)? {
                audit(
                    &tx,
                    &actor.username,
                    now,
                    "logout",
                    Audit {
                        source: Some(&client),
                        ..Audit::default()
                    },
                )?;
            }
            tx.execute("DELETE FROM sessions WHERE token_hash=?", [hash])?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
    with_cookie(headers, "", json!({"signed_out":true}))
}

async fn change_password(
    app: &App,
    headers: &HeaderMap,
    data: &[u8],
    actor: &mut String,
) -> Result<Response> {
    let session_headers = headers.clone();
    let (account, hash) = app
        .work(move |c| {
            let db = &c.store.db;
            let account = user(db, &session_headers, (c.clock)())?;
            let hash = db.query_row(
                "SELECT password_hash FROM users WHERE id=?",
                [account.id],
                |r| Ok(r.get_ref(0)?.as_str().unwrap_or_default().to_owned()),
            )?;
            Ok((account, hash))
        })
        .await?;
    *actor = account.username.clone();
    let body: Change = crate::model::parse_object(data).map_err(|_| bad())?;
    password::check(&body.current, false)?;
    password::check(&body.replacement, true)?;
    ensure!(body.current != body.replacement, fail(400, password::SAME));
    let client = source(headers);
    let (previous, replacement) = app
        .auth
        .password
        .run(Some((&client, actor)), move || {
            if password::verify(&body.current, Some(&hash)) {
                Ok(Some((hash, password::hash(&body.replacement)?)))
            } else {
                Ok(None)
            }
        })
        .await?
        .ok_or_else(|| fail(400, "Текущий пароль неверен"))?;
    let session_headers = headers.clone();
    app.work(move |c| {
        let now = (c.clock)();
        let tx = c.store.db.transaction()?;
        let current = user(&tx, &session_headers, now)?;
        ensure!(current.id==account.id && tx.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND password_hash=? AND disabled=0",
            params![replacement, account.id, previous],
        )? == 1, fail(409,"Пароль уже изменён. Войдите снова."));
        tx.execute("DELETE FROM sessions WHERE user_id=?", [account.id])?;
        audit(
            &tx,
            &account.username,
            now,
            "password",
            Audit {
                source: Some(&client),
                ..Audit::default()
            },
        )?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    with_cookie(headers, "", json!({"changed":true}))
}

async fn create_user(app: &App, headers: &HeaderMap, data: &[u8]) -> Result<Response> {
    let h = headers.clone();
    app.work(move |c| admin(&c.store.db, &h, (c.clock)()))
        .await?;
    let body = Credentials::parse(data)?;
    password::check(&body.password, true)?;
    let hash = app
        .auth
        .password
        .run(None, move || Ok(Some(password::hash(&body.password)?)))
        .await?
        .unwrap();
    let h = headers.clone();
    let id = app.work(move |c|{
        let now = (c.clock)();
        let tx = c.store.db.transaction()?;
        // A password change or a revocation may have invalidated the session while hashing.
        let actor = admin(&tx,&h,now)?;
        ensure!(tx.execute(
            "INSERT INTO users(username,password_hash,admin) VALUES(?,?,0) ON CONFLICT(username) DO NOTHING",
            params![body.username,hash],
        )? == 1, fail(409,"Такой логин уже существует"));
        let id = tx.last_insert_rowid();
        audit(&tx,&actor.username,now,"create_user",Audit {subject_id:Some(id), ..Audit::default()})?;
        tx.commit()?;
        Ok(id)
    }).await?;
    Ok((StatusCode::CREATED, Json(json!({"id":id}))).into_response())
}

async fn revoke(app: &App, headers: &HeaderMap, target: Option<&str>) -> Result<Response> {
    let target = target.map(str::to_owned);
    let h = headers.clone();
    app.work(move |c| {
        let now = (c.clock)();
        let tx = c.store.db.transaction()?;
        let (actor, id, keep) = if let Some(id) = target {
            let actor = admin(&tx, &h, now)?;
            let id = crate::model::coerce::whole_number(&id)
                .filter(|v| *v > 0)
                .ok_or_else(bad)?;
            (actor, id, String::new())
        } else {
            let actor = user(&tx, &h, now)?;
            let id = actor.id;
            (actor, id, cookie_hash(&h).unwrap())
        };
        tx.execute(
            "DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
            params![id, keep],
        )?;
        audit(
            &tx,
            &actor.username,
            now,
            "revoke_sessions",
            Audit {
                subject_id: Some(id),
                ..Audit::default()
            },
        )?;
        tx.commit()?;
        Ok(Json(json!({"revoked":true})).into_response())
    })
    .await
}

fn legacy_form<'a>(auth: &'a Auth, headers: &HeaderMap) -> Result<&'a password::Legacy> {
    let legacy = auth
        .legacy
        .as_ref()
        .ok_or_else(|| fail(404, "Смена пароля недоступна"))?;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    ensure!(
        secure(headers)
            && headers
                .get(header::ORIGIN)
                .is_some_and(|v| v == format!("https://{host}").as_str()),
        fail(
            403,
            "Смена пароля доступна только из настроек Netmap по HTTPS"
        )
    );
    ensure!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json")),
        fail(415, "Откройте форму смены пароля в настройках Netmap")
    );
    Ok(legacy)
}

async fn legacy_password(app: &App, headers: &HeaderMap, data: &[u8]) -> Result<Response> {
    let legacy = legacy_form(&app.auth, headers)?;
    let body: Change =
        crate::model::parse_object(data).map_err(|_| fail(400, password::INVALID))?;
    password::check(&body.current, false)?;
    password::check(&body.replacement, false)?;
    ensure!(
        body.replacement.chars().count() >= 12 && body.current != body.replacement,
        fail(400, password::SAME)
    );
    let changed = legacy
        .change(&body.current, &body.replacement)
        .await
        .map_err(|e| {
            if status(&e).is_some() {
                e
            } else {
                fail(503, "Не удалось сохранить пароль. Повторите попытку позже")
            }
        })?;
    ensure!(changed, fail(400, "Текущий пароль неверен"));
    Ok(Json(json!({"changed":true})).into_response())
}

fn revoke_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/admin/users/")?
        .strip_suffix("/revoke")
        .filter(|s| !s.contains('/'))
}

pub fn handles(method: &str, path: &str) -> bool {
    method == "POST"
        && (matches!(
            path,
            "/api/login"
                | "/api/logout"
                | "/api/account/password"
                | "/api/account/revoke"
                | "/api/admin/users"
                | "/api/password"
        ) || revoke_target(path).is_some())
}

/// Match PrivateValidationRoute before reading a password or acquiring a worker.
/// A session or an attempt budget can change during upload, so the handler checks again.
pub async fn preflight(app: &App, path: &str, access: &Access) -> Result<()> {
    let check = access.clone();
    let target = path.to_owned();
    let auth = app.auth.clone();
    let result = app
        .work(move |c| {
            check.resolve(c, "POST", &target)?;
            let headers = &check.headers;
            if target == "/api/password" {
                legacy_form(&auth, headers)?;
                return Ok(());
            }
            ensure!(auth.enabled, fail(404, "Учётные записи не включены"));
            transport(headers)?;
            if target == "/api/login" {
                check_source(&auth.login, &source(headers))?;
            }
            if matches!(
                target.as_str(),
                "/api/login" | "/api/account/password" | "/api/admin/users"
            ) {
                ensure!(json_body(headers), bad());
            }
            Ok(())
        })
        .await;
    audited(app, path, &access.headers, "-", result).await
}

pub async fn route(
    app: &App,
    method: &str,
    path: &str,
    headers: &HeaderMap,
    data: &[u8],
) -> Result<Response> {
    ensure!(handles(method, path), fail(404, "Не найдено"));
    if path == "/api/password" {
        return legacy_password(app, headers, data).await;
    }
    ensure!(app.auth.enabled, fail(404, "Учётные записи не включены"));
    transport(headers)?;
    let mut actor = "-".to_owned();
    let result = match path {
        "/api/login" => login(app, headers, data, &mut actor).await,
        "/api/account/password" => change_password(app, headers, data, &mut actor).await,
        "/api/logout" => return logout(app, headers).await,
        "/api/admin/users" => return create_user(app, headers, data).await,
        _ => return revoke(app, headers, revoke_target(path)).await,
    };
    audited(app, path, headers, &actor, result).await
}

async fn audited<T>(
    app: &App,
    path: &str,
    headers: &HeaderMap,
    actor: &str,
    result: Result<T>,
) -> Result<T> {
    if matches!(path, "/api/login" | "/api/account/password")
        && let Err(e) = &result
        && let Some(code @ (400 | 401 | 429)) = status(e)
    {
        let action = if code == 429 {
            "rate_limit"
        } else if path == "/api/login" {
            "login"
        } else {
            "password"
        };
        let client = source(headers);
        if app.auth.first_denial(&client, action, actor) {
            let actor = actor.to_owned();
            app.work(move |c| {
                audit(
                    &c.store.db,
                    &actor,
                    (c.clock)(),
                    action,
                    Audit {
                        denied: true,
                        source: Some(&client),
                        ..Audit::default()
                    },
                )
            })
            .await?;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PASSWORD: &str = "synthetic-user";
    const HASH: &str = "10$000102030405060708090a0b0c0d0e0feb3bf4596fb1cadf901952987b5cc5c542514894ce6803e616afb74ef9ac8da4";

    fn application() -> Result<App> {
        let path = Path::new(":memory:");
        let mut store = Store::open(path)?;
        accounts::init(&mut store.db)?;
        store.db.execute(
            "INSERT INTO users(username,password_hash,admin) VALUES('admin',?,1),('guest',?,0)",
            [HASH, HASH],
        )?;
        let app = App::new(store, path, false, chrono_tz::UTC, None)?;
        app.core.lock().unwrap().clock = || 1200.;
        Ok(app)
    }

    fn before_login() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "example.invalid".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-for", "2001:db8:0:1::7".parse().unwrap());
        headers
    }

    async fn signed_in(app: &App, name: &str) -> Result<HeaderMap> {
        let mut h = before_login();
        let data = json!({"username":name, "password":PASSWORD});
        let response = route(app, "POST", "/api/login", &h, data.to_string().as_bytes()).await?;
        let cookie = response.headers()[header::SET_COOKIE].to_str()?;
        assert!(cookie.starts_with("__Host-netmap_session="));
        assert!(cookie.contains("Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure"));
        h.insert(header::COOKIE, cookie.split(';').next().unwrap().parse()?);
        Ok(h)
    }

    #[tokio::test]
    async fn private_routes_audit_and_reject_before_reading_credentials() -> Result<()> {
        use axum::{body::Body, extract::ConnectInfo, http::Request};
        use tower::ServiceExt;
        let app = application()?;
        let client = "127.0.0.1";
        {
            let mut attempts = app.auth.login.attempts.lock().unwrap();
            attempts.until = u64::MAX;
            attempts.pending.insert((client.into(), String::new()), 60);
        }
        let router = crate::api::router(app.clone());
        for (endpoint, expected) in [
            ("login", 429),
            ("account/password", 401),
            ("admin/users", 401),
            ("password", 404),
        ] {
            for _ in 0..2 {
                let request = Request::post(format!("/api/{endpoint}"))
                    .extension(ConnectInfo(
                        "127.0.0.1:8080".parse::<std::net::SocketAddr>()?,
                    ))
                    .header(header::HOST, "localhost")
                    .header("x-netmap-request", "1")
                    .header("x-forwarded-for", "192.0.2.1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from_stream(futures_util::stream::poll_fn::<
                        std::io::Result<String>,
                        _,
                    >(|_| {
                        panic!("credential body should not be read")
                    })))?;
                let response = router.clone().oneshot(request).await?;
                assert_eq!(response.status().as_u16(), expected);
            }
        }
        let c = app.core.lock().unwrap();
        let entries = store::rows(
            &c.store.db,
            "SELECT actor,action,source FROM admin_audit WHERE outcome='denied' ORDER BY id",
            [],
        )?;
        assert_eq!(
            entries,
            [
                json!({"actor":"-", "action":"rate_limit", "source":client}),
                json!({"actor":"-", "action":"password", "source":client}),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn malformed_password_record_does_not_break_active_session() -> Result<()> {
        let app = application()?;
        let guest = signed_in(&app, "guest").await?;
        app.core
            .lock()
            .unwrap()
            .store
            .db
            .execute("UPDATE users SET password_hash=x'ff' WHERE id=2", [])?;
        let body = br#"{"current":"synthetic-user","replacement":"new-synthetic-user"}"#;
        let err = route(&app, "POST", "/api/account/password", &guest, body)
            .await
            .unwrap_err();
        assert_eq!(status(&err), Some(400));
        assert_eq!(
            user(&app.core.lock().unwrap().store.db, &guest, 1200.)?.id,
            2
        );
        Ok(())
    }

    #[tokio::test]
    async fn revoked_grant_during_upload_cannot_redirect_an_edit_to_a_different_map() -> Result<()>
    {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let mut app = application()?;
        app.proxy = true;
        app.hosts = Arc::new(vec!["example.invalid".into()]);
        let mut headers = signed_in(&app, "guest").await?;
        headers.insert("origin", "https://example.invalid".parse()?);
        headers.insert("x-netmap-request", "1".parse()?);
        headers.insert(header::CONTENT_TYPE, "application/json".parse()?);
        {
            let mut c = app.core.lock().unwrap();
            let db = &c.store.db;
            accounts::insert_map(db, &crate::model::Graph::default(), None)?;
            db.execute_batch("INSERT INTO map_users VALUES(1,2,2),(2,2,2)")?;
            c.sync_maps()?;
        }
        let router = crate::api::router(app.clone());
        let mut request =
            Request::put("/api/map").body(Body::from_stream(futures_util::stream::once({
                let app = app.clone();
                async move {
                    // This future runs only after the server authorizes and begins to read the upload.
                    app.work(|c| {
                        c.store
                            .db
                            .execute("DELETE FROM map_users WHERE map_id=1", [])?;
                        Ok(())
                    })
                    .await?;
                    Ok::<_, anyhow::Error>(r#"{"name":"Private edit"}"#)
                }
            })))?;
        *request.headers_mut() = headers.clone();
        let response = router.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()["x-netmap-error"], "map-unavailable");
        let mut denied = Request::put("/api/map?map_id=1").body(Body::from_stream(
            futures_util::stream::poll_fn::<std::io::Result<String>, _>(|_| {
                panic!("an unauthorized bulk upload must not be read")
            }),
        ))?;
        *denied.headers_mut() = headers;
        assert_eq!(
            router.oneshot(denied).await?.status(),
            StatusCode::NOT_FOUND
        );
        let c = app.core.lock().unwrap();
        for id in [1, 2] {
            assert_eq!(c.map(id).graph()?.revision, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn protected_sessions_revoke_logout_and_denial_audit() -> Result<()> {
        let app = application()?;
        let first = signed_in(&app, "ADMIN").await?;
        let second = signed_in(&app, "admin").await?;
        let guest = signed_in(&app, "Guest").await?;
        let err = route(&app, "POST", "/api/admin/users", &guest, b"{")
            .await
            .unwrap_err();
        assert_eq!(status(&err), Some(403));
        let err = route(
            &app,
            "POST",
            "/api/account/password",
            &HeaderMap::from_iter([(header::HOST, "localhost".parse()?)]),
            b"{",
        )
        .await
        .unwrap_err();
        assert_eq!(status(&err), Some(401));
        route(&app, "POST", "/api/account/revoke", &second, b"").await?;
        route(&app, "POST", "/api/admin/users/2/revoke", &second, b"").await?;
        {
            let c = app.core.lock().unwrap();
            let db = &c.store.db;
            assert!(user(db, &first, 1200.).is_err());
            assert!(user(db, &guest, 1200.).is_err());
            assert!(user(db, &second, 1200.)?.admin);
            let source: String = db.query_row(
                "SELECT source FROM admin_audit WHERE action='login' AND actor='guest'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(source, "2001:db8:0:1::/64");
        }
        let clear = route(&app, "POST", "/api/logout", &second, b"").await?;
        assert!(
            clear.headers()[header::SET_COOKIE]
                .to_str()?
                .contains("Max-Age=0")
        );
        let wrong = br#"{"username":"guest","password":"no"}"#;
        for expected in [401, 401, 401, 401, 401, 429, 429] {
            let err = route(&app, "POST", "/api/login", &before_login(), wrong)
                .await
                .unwrap_err();
            assert_eq!(status(&err), Some(expected));
        }
        let c = app.core.lock().unwrap();
        let db = &c.store.db;
        assert!(user(db, &second, 1200.).is_err());
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM admin_audit WHERE actor='guest' AND outcome='denied'",
                [],
                |r| r.get::<_, usize>(0)
            )?,
            2
        );
        Ok(())
    }

    #[test]
    fn session_age_backward_clock_and_disabled_account() -> Result<()> {
        let app = application()?;
        let c = app.core.lock().unwrap();
        let db = &c.store.db;
        let mut tokens = Vec::new();
        for n in 0..21 {
            tokens.push(token_digest(&start_session(
                db,
                1,
                HASH,
                1200. - f64::from(n),
            )?));
        }
        assert!(session(db, Some(&tokens[0]), 1200.)?.is_none());
        assert!(session(db, Some(&tokens[1]), 1200.)?.is_some());
        assert!(session(db, Some(&tokens[20]), 1800.)?.is_some());
        assert_eq!(
            db.query_row("SELECT max(last_seen_at) FROM sessions", [], |r| r
                .get::<_, f64>(0))?,
            1800.
        );
        assert!(session(db, Some(&tokens[20]), 1180. + f64::from(SESSION_AGE))?.is_none());
        db.execute("UPDATE users SET disabled=1 WHERE id=1", [])?;
        assert!(session(db, Some(&tokens[20]), 1800.)?.is_none());
        assert!(start_session(db, 1, HASH, 1800.).is_err());
        Ok(())
    }

    #[test]
    fn pending_budget_survives_reset_and_success_has_its_own_limit() -> Result<()> {
        let mut attempts = Attempts::default();
        let limits = [60, 50, 5];
        let pending: Vec<_> = (0..5)
            .map(|_| attempts.reserve(1, "a", "user", limits).unwrap())
            .collect();
        assert!(attempts.reserve(61, "a", "user", limits).is_err());
        for keys in pending {
            attempts.finish(62, keys, false);
        }
        assert!(attempts.reserve(63, "a", "user", limits).is_err());
        for _ in 0..30 {
            let keys = attempts.reserve(121, "a", "user", limits)?;
            attempts.finish(121, keys, true);
        }
        assert!(attempts.reserve(121, "a", "user", limits).is_err());
        assert!(attempts.reserve(121, "a", "another", limits).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn disconnect_keeps_password_slot_and_pending_attempt_until_worker_finishes() -> Result<()>
    {
        use tokio::sync::oneshot;

        let workers = Workers::new(1, 1, [30, 5, 1]);
        let attempt = Some(("192.0.2.1", "admin"));
        let (entered, started) = oneshot::channel();
        let (release, blocker) = oneshot::channel();
        let background = workers.clone();
        let pending = tokio::spawn(async move {
            background
                .run(attempt, move || {
                    entered.send(()).unwrap();
                    blocker.blocking_recv()?;
                    Ok(None::<()>)
                })
                .await
        });
        started.await?;
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        assert_eq!(workers.capacity.available_permits(), 1);
        assert_eq!(workers.slots.available_permits(), 0);
        let denied = workers.run(attempt, || Ok(Some(()))).await.unwrap_err();
        assert_eq!(status(&denied), Some(429));
        release.send(()).unwrap();
        let _all = workers.capacity.acquire_many(2).await?;
        let attempts = workers.attempts.lock().unwrap();
        assert!(attempts.pending.is_empty());
        assert_eq!(attempts.failures[&("192.0.2.1".into(), "admin".into())], 1);
        Ok(())
    }

    #[test]
    fn bounded_attempt_window_retires_oldest_failures_in_order() -> Result<()> {
        let mut attempts = Attempts::default();
        let limits = [60, 50, 5];
        for i in 0..=1365 {
            let key = i.to_string();
            let keys = attempts.reserve(1, &key, &key, limits)?;
            attempts.finish(1, keys, false);
        }
        assert_eq!(attempts.failures.len(), 4096);
        assert_eq!(attempts.count(&("0".into(), "".into())), 0);
        assert_eq!(attempts.count(&("".into(), "0".into())), 0);
        assert_eq!(attempts.count(&("0".into(), "0".into())), 1);
        attempts.refresh(61);
        assert!(attempts.failures.is_empty());
        Ok(())
    }

    #[test]
    fn bootstrap_does_not_replace_an_existing_admin() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("bootstrap.sqlite");
        let password = dir.path().join("passwords");
        let cli = Cli {
            create_admin: true,
            username: None,
            from_htpasswd: Some(password.clone()),
        };
        fs::write(&password, "admin:invalid")?;
        assert!(cli.run(&db).is_err() && !db.exists());
        fs::write(
            &password,
            "admin:$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86",
        )?;
        assert!(cli.run(&db)?);
        assert!(cli.run(&db).is_err());
        assert!(
            Store::open(&db)?
                .db
                .prepare("SELECT 1 FROM users WHERE username='admin' AND admin=1")?
                .exists([])?
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "full password hashing"]
    async fn password_rotation_expires_current_and_other_sessions() -> Result<()> {
        let app = application()?;
        let first = signed_in(&app, "admin").await?;
        let second = signed_in(&app, "admin").await?;
        let body = br#"{"current":"synthetic-user","replacement":"new-synthetic-user"}"#;
        route(&app, "POST", "/api/account/password", &first, body).await?;
        {
            let c = app.core.lock().unwrap();
            for headers in [&first, &second] {
                assert!(user(&c.store.db, headers, 1200.).is_err());
            }
        }
        let mut h = before_login();
        h.insert("x-forwarded-prefix", "/map".parse()?);
        let data = br#"{"username":"admin","password":"new-synthetic-user"}"#;
        let response = route(&app, "POST", "/api/login", &h, data).await?;
        let cookie = response.headers()[header::SET_COOKIE].to_str()?;
        assert!(cookie.starts_with("__Secure-netmap_session=") && cookie.contains("Path=/map/;"));
        Ok(())
    }
}
