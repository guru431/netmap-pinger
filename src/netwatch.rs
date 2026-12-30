//! Durable FIFO notifications. Only the worker touches SMTP, never a SQLite transaction.
pub mod smtp_send;
use crate::{
    App, Core,
    api::{conflict, fail},
    model::Node,
    store::{Map, rows},
};
use anyhow::{Context, Result, ensure};
use lettre::{
    Message,
    message::{Mailbox, header::ContentType},
    transport::smtp::{
        self,
        authentication::{Credentials, DEFAULT_MECHANISMS},
        client::{AsyncSmtpConnection, TlsParameters},
        extension::ClientId,
    },
};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, path::Path, sync::Arc, time::Duration};
use tokio::{
    sync::Notify,
    time::{Instant, timeout, timeout_at},
};

const SMTP_DEADLINE: Duration = Duration::from_secs(25);
const MAIL_BATCH: usize = 10;
const RETRY_SECONDS: u64 = 60;

pub struct Mailer {
    host: String,
    port: u16,
    secure: Option<(TlsParameters, Credentials)>,
    starttls: bool,
    test: tokio::sync::Mutex<Option<AsyncSmtpConnection>>,
    sender: Mailbox,
}
#[derive(serde::Deserialize)]
struct SmtpSettings {
    host: String,
    sender: String,
    port: u16,
    password: String,
    user: Option<String>,
    #[serde(default)]
    local: bool,
    #[serde(default = "starttls")]
    tls: String,
}

fn starttls() -> String {
    "starttls".into()
}
struct Outgoing {
    id: String,
    recipient: String,
    subject: String,
    body: String,
    attempts: u32,
}

fn message_id() -> Result<String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(format!(
        "<{:032x}@netmap.invalid>",
        u128::from_le_bytes(random)
    ))
}
impl Mailer {
    pub fn from_env() -> Result<Option<Arc<Self>>> {
        let var = |name: &str| env::var(name).unwrap_or_default();
        let host = var("NETMAP_SMTP_HOST");
        let sender = var("NETMAP_SMTP_SENDER");
        let local = var("NETMAP_SMTP_LOCAL") == "1";
        let tls = env::var("NETMAP_SMTP_TLS").unwrap_or_else(|_| starttls());
        let default = if local {
            25
        } else if tls == "ssl" {
            465
        } else {
            587
        };
        let port = env::var("NETMAP_SMTP_PORT").map_or(Ok(default), |s| s.parse::<u16>())?;
        let mut password = var("NETMAP_SMTP_PASSWORD");
        if !local
            && !host.is_empty()
            && password.is_empty()
            && let Some(dir) = env::var_os("CREDENTIALS_DIRECTORY")
        {
            password = std::fs::read_to_string(Path::new(&dir).join("smtp_password"))?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
        }
        let settings = SmtpSettings {
            host,
            sender,
            local,
            tls,
            port,
            password,
            user: env::var("NETMAP_SMTP_USER").ok(),
        };
        if settings.host.is_empty() && !local {
            ensure!(
                port > 0 && matches!(settings.tls.as_str(), "ssl" | "starttls"),
                "NETMAP_SMTP_PORT or NETMAP_SMTP_TLS"
            );
            return Ok(None);
        }
        Ok(Some(Arc::new(Self::new(settings)?)))
    }

    fn new(settings: SmtpSettings) -> Result<Self> {
        let SmtpSettings {
            mut host,
            sender,
            port,
            password,
            user,
            local,
            tls,
        } = settings;
        ensure!(port > 0, "NETMAP_SMTP_PORT");
        ensure!(
            matches!(tls.as_str(), "ssl" | "starttls"),
            "NETMAP_SMTP_TLS"
        );
        let secure = if local {
            ensure!(
                matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost"),
                "Локальный SMTP требует loopback"
            );
            if host == "localhost" {
                host = "127.0.0.1".into();
            }
            None
        } else {
            ensure!(
                !host.is_empty() && !password.is_empty(),
                "Не заданы NETMAP_SMTP_HOST или NETMAP_SMTP_PASSWORD"
            );
            let credentials = Credentials::new(
                user.filter(|s| !s.is_empty())
                    .unwrap_or_else(|| sender.clone()),
                password,
            );
            Some((TlsParameters::new(host.clone())?, credentials))
        };
        Ok(Self {
            host,
            port,
            secure,
            starttls: tls == "starttls",
            test: Default::default(),
            sender: sender.parse().context("NETMAP_SMTP_SENDER")?,
        })
    }

    async fn connect(&self) -> Result<AsyncSmtpConnection, smtp::Error> {
        let hello = ClientId::default();
        let implicit = self
            .secure
            .as_ref()
            .filter(|_| !self.starttls)
            .map(|(tls, _)| tls.clone());
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            (self.host.as_str(), self.port),
            Some(Duration::from_secs(10)),
            &hello,
            implicit,
            None,
        )
        .await?;
        if let Some((tls, credentials)) = &self.secure {
            if self.starttls {
                connection.starttls(tls.clone(), &hello).await?;
            }
            connection.auth(DEFAULT_MECHANISMS, credentials).await?;
        }
        Ok(connection)
    }

    async fn send(&self, session: &mut Option<AsyncSmtpConnection>, m: Outgoing) -> Delivery {
        let build = || -> Result<Message> {
            ensure!(
                !m.id.contains(['\n', '\r']) && !m.subject.contains(['\n', '\r']),
                "Invalid message"
            );
            Ok(Message::builder()
                .from(self.sender.clone())
                .to(m.recipient.parse()?)
                .message_id(Some(m.id))
                .subject(&m.subject)
                .header(ContentType::TEXT_PLAIN)
                .body(m.body)?)
        };
        let Ok(message) = build() else {
            return Delivery::Rejected;
        };
        // A batch owns its connection. A cancellation or failure discards it immediately.
        let send = async {
            let mut conn = match session.take() {
                Some(conn) => conn,
                None => self.connect().await?,
            };
            conn.send(message.envelope(), &message.formatted()).await?;
            Ok::<_, smtp::Error>(conn)
        };
        match send.await {
            Ok(conn) => {
                *session = Some(conn);
                Delivery::Accepted
            }
            Err(error) if error.is_timeout() => Delivery::TimedOut,
            Err(error) => Delivery::SmtpError(error.status().map(u16::from)),
        }
    }

    async fn test_message(&self, message: Outgoing) -> Delivery {
        let mut session = self.test.lock().await;
        if let Some(mut conn) = session.take()
            && conn.test_connected().await
        {
            *session = Some(conn);
        }
        self.send(&mut session, message).await
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Delivery {
    Accepted,
    Rejected,
    TimedOut,
    SmtpError(Option<u16>),
}

impl Delivery {
    // SMTP text can contain addresses or server details. Only retain the category and code.
    fn failure(self) -> Option<String> {
        match self {
            Self::Accepted => None,
            Self::TimedOut => Some("TimeoutError".into()),
            Self::SmtpError(Some(code)) => Some(format!("SMTPError {code}")),
            _ => Some("SMTPError".into()),
        }
    }

    fn retry(self, attempts: u32) -> bool {
        attempts < 9
            && matches!(self, Self::TimedOut | Self::SmtpError(_))
            && !matches!(self, Self::SmtpError(Some(552 | 554)))
    }
}

struct Receipt {
    id: String,
    attempts: u32,
    outcome: Delivery,
}

// Keep accepted IDs even if a later send fails. The entire batch has one deadline.
async fn send_batch<F: Future<Output = Delivery>>(
    messages: Vec<Outgoing>,
    guarded: impl Fn() -> bool,
    send: impl Fn(Outgoing) -> F,
) -> Vec<Receipt> {
    let deadline = Instant::now() + SMTP_DEADLINE;
    let mut receipts = Vec::with_capacity(messages.len());
    for msg in messages {
        if guarded() {
            break;
        }
        let id = msg.id.clone();
        let attempts = msg.attempts;
        let outcome = timeout_at(deadline, send(msg))
            .await
            .unwrap_or(Delivery::TimedOut);
        receipts.push(Receipt {
            id,
            attempts,
            outcome,
        });
        if outcome != Delivery::Accepted {
            break;
        }
    }
    receipts
}

pub struct MailState {
    pub status: &'static str,
    pub enabled: bool,
    pub zone: chrono_tz::Tz,
    inflight: bool,
    last_error: Option<String>,
}
impl MailState {
    pub fn new(enabled: bool, zone: chrono_tz::Tz) -> Self {
        Self {
            enabled,
            zone,
            status: if enabled { "idle" } else { "disabled" },
            inflight: false,
            last_error: None,
        }
    }
}
pub type Groups = BTreeMap<(String, bool), Vec<String>>;

impl Map<'_> {
    fn suppress_until(self, n: &Node, now: f64) -> Result<Option<f64>> {
        let mut end = now;
        let mut stmt=self.db.prepare_cached("SELECT since,until FROM maintenance_windows
            WHERE map_id=? AND until>? AND suppress_mail=1 AND (node_id=? OR site=?) ORDER BY since")?;
        let mut windows = stmt.query((self.id, now, &n.id, &n.site))?;
        while let Some(w) = windows.next()? {
            if w.get::<_, f64>(0)? > end {
                break;
            }
            end = end.max(w.get(1)?);
        }
        Ok((end > now).then_some(end))
    }
    pub fn watch_state(
        self,
        n: &Node,
        now: f64,
        gap: f64,
        threshold: u32,
        ready: bool,
    ) -> Result<Value> {
        let episode=self.db.query_row("SELECT started_at,elapsed,announced FROM netwatch_outages WHERE node_id=? AND (announced=1 OR last_down_at>=?)",(&n.id,now-gap),
            |r|Ok((r.get::<_,f64>(0)?,r.get::<_,Option<f64>>(1)?.unwrap_or_default(),r.get::<_,bool>(2)?))).optional()?;
        let event=rows(self.db,"SELECT event,delivered_at,attempts,failure,message_id IN (SELECT message_id FROM netwatch_outbox) AS pending FROM netwatch_delivery_events
            WHERE node_id=? ORDER BY queued_at DESC,rowid DESC LIMIT 1",[&n.id])?.pop();
        Ok(
            json!({"ready":ready,"started_at":episode.map(|v|v.0),"delivery":event,"suppressed_until":self.suppress_until(n,now)?,
            "remaining":episode.filter(|v|ready && !v.2).map(|v|(threshold as f64*60.-v.1).max(0.))}),
        )
    }
}

pub struct Round<'a> {
    pub map: Map<'a>,
    pub gap: f64,
    pub threshold: Option<u32>,
    pub zone: chrono_tz::Tz,
    pub groups: Groups,
}
impl Round<'_> {
    pub fn observe(
        &mut self,
        n: &Node,
        status: &str,
        ts: f64,
        monotonic_delta: Option<f64>,
        clock_error: bool,
    ) -> Result<()> {
        let db = self.map.db;
        let episode=db.prepare_cached("SELECT started_at,last_down_at,announced,coalesce(elapsed,last_down_at-started_at) FROM netwatch_outages WHERE node_id=?")?
            .query_row([&n.id],|r|Ok((r.get::<_,f64>(0)?,r.get::<_,f64>(1)?,r.get::<_,bool>(2)?,r.get::<_,f64>(3)?))).optional()?;
        if episode.is_some_and(|e| ts <= e.1) {
            return Ok(());
        }
        let (mut start, last, mut announced, mut elapsed) = episode.unwrap_or((ts, ts, false, 0.));
        if status != "down" {
            if episode.is_none() || (announced && !matches!(status, "up" | "partial")) {
                return Ok(());
            }
            if announced {
                self.enqueue(n, start, ts, None)?
            }
            db.execute("DELETE FROM netwatch_outages WHERE node_id=?", [&n.id])?;
            return Ok(());
        }
        if !announced {
            let delta = monotonic_delta
                .filter(|_| episode.is_some())
                .unwrap_or(ts - last);
            if ts - last > self.gap
                || !(0. ..=self.gap).contains(&delta)
                || (clock_error && monotonic_delta.is_none())
            {
                start = ts;
                elapsed = 0.
            } else {
                elapsed += delta;
            }
            if let Some(minutes) = self.threshold
                && elapsed >= minutes as f64 * 60.
                && self.map.suppress_until(n, ts)?.is_none()
            {
                self.enqueue(n, start, ts, Some(minutes))?;
                announced = true;
            }
        }
        db.execute("INSERT INTO netwatch_outages(node_id,started_at,last_down_at,announced,elapsed) VALUES(?,?,?,?,?)
            ON CONFLICT(node_id) DO UPDATE SET started_at=excluded.started_at,last_down_at=excluded.last_down_at,
              announced=excluded.announced,elapsed=excluded.elapsed",(&n.id,start,ts,announced,elapsed))?;
        Ok(())
    }
    fn enqueue(&mut self, n: &Node, start: f64, ts: f64, threshold: Option<u32>) -> Result<()> {
        let display = |ts: f64| -> Result<String> {
            Ok(chrono::DateTime::from_timestamp(ts as i64, 0)
                .context("Неизвестная дата")?
                .with_timezone(&self.zone)
                .format("%d.%m.%Y %H:%M:%S %Z")
                .to_string())
        };
        let name = n.name.split_whitespace().collect::<Vec<_>>().join(" ");
        let name = if name.is_empty() { &n.id } else { &name };
        let event = threshold.map_or("снова доступен".into(), |m| {
            format!("недоступен {m} мин.")
        });
        let body = format!(
            "Узел: {name}\nОсновной адрес: {}\nПервый замер без ответа: {}\nСобытие: {}\n",
            n.addresses[0],
            display(start)?,
            display(ts)?
        );
        let id = message_id()?;
        self.map.db.execute(
            "INSERT INTO netwatch_outbox(message_id,subject,body,queued_at) VALUES(?,?,?,?)",
            (&id, format!("Netwatch · {name} · {event}"), body, ts),
        )?;
        self.map.db.execute("INSERT INTO netwatch_delivery_events(message_id,node_id,node_name,event,queued_at) VALUES(?,?,?,?,?)",
            (&id,&n.id,name,if threshold.is_none(){"recovery"}else{"outage"},ts))?;
        if !n.site.is_empty() {
            self.groups
                .entry((n.site.clone(), threshold.is_none()))
                .or_default()
                .push(id)
        }
        Ok(())
    }
    pub fn group(self) -> Result<()> {
        let db = self.map.db;
        for ((site, recovered), ids) in self.groups {
            if ids.len() < 3 {
                continue;
            }
            let title = if recovered {
                "восстановление"
            } else {
                "обрыв"
            };
            let subject = format!("Netwatch · {site} · {title} · {}", ids.len());
            let mut bodies = vec![];
            for id in &ids {
                bodies.push(db.query_row(
                    "SELECT body FROM netwatch_outbox WHERE message_id=?",
                    [id],
                    |r| r.get::<_, String>(0),
                )?);
            }
            db.execute(
                "UPDATE netwatch_outbox SET subject=?,body=? WHERE message_id=?",
                (subject, bodies.join("\n"), &ids[0]),
            )?;
            for id in &ids[1..] {
                db.execute(
                    "UPDATE netwatch_delivery_events SET message_id=? WHERE message_id=?",
                    (&ids[0], id),
                )?;
                db.execute("DELETE FROM netwatch_outbox WHERE message_id=?", [id])?;
            }
        }
        Ok(())
    }
}

fn head(db: &Connection) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT message_id FROM netwatch_outbox ORDER BY id LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?)
}
fn remove(db: &Connection, id: &str, reason: &str) -> Result<()> {
    db.execute(
        "UPDATE netwatch_delivery_events SET failure=? WHERE message_id=?",
        (reason, id),
    )?;
    db.execute("DELETE FROM netwatch_outbox WHERE message_id=?", [id])?;
    Ok(())
}
impl Core {
    pub fn queue_size(&self, now: f64) -> rusqlite::Result<(usize, Option<f64>)> {
        self.store.db.query_row(
            "SELECT count(*),(SELECT queued_at FROM netwatch_outbox ORDER BY id LIMIT 1) FROM netwatch_outbox",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, Option<f64>>(1)?.map(|t| (now - t).max(0.)),
                ))
            },
        )
    }
    pub fn mail_info(&self, now: f64) -> Result<Value> {
        use rusqlite::ErrorCode::{DatabaseBusy, DatabaseLocked, Unknown};
        let db = &self.store.db;
        let last: Option<f64> = db
            .query_row(
                "SELECT last_delivered FROM netwatch_delivery WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let (queued, oldest) = match self.queue_size(now) {
            Ok(size) => size,
            Err(error)
                if matches!(
                    error.sqlite_error_code(),
                    Some(DatabaseBusy | DatabaseLocked | Unknown)
                ) || matches!(
                    error,
                    rusqlite::Error::InvalidColumnType(..) | rusqlite::Error::SqlInputError { .. }
                ) =>
            {
                // Only an isolated queue failure gets a partial operations response.
                // Propagate database-wide failures and never invent an empty queue.
                db.query_row("SELECT revision FROM topology WHERE id=1", [], |row| {
                    row.get::<_, i64>(0)
                })?;
                return Ok(
                    json!({"status":"database_error","queued":null,"oldest_age":null,
                    "last_delivered":last,"head":null,"events":[],"events_total":null}),
                );
            }
            Err(error) => return Err(error.into()),
        };
        let events=rows(db,"SELECT node_id,node_name,event,queued_at,attempts,delivered_at,failure FROM netwatch_delivery_events
            WHERE queued_at>=?1 OR delivered_at>=?1 OR message_id IN (SELECT message_id FROM netwatch_outbox) ORDER BY queued_at DESC,rowid DESC LIMIT 100",[now-30.*86400.])?;
        let count:i64=db.query_row("SELECT count(*) FROM netwatch_delivery_events WHERE queued_at>=?1 OR delivered_at>=?1 OR message_id IN (SELECT message_id FROM netwatch_outbox)",[now-30.*86400.],|r|r.get(0))?;
        let mut info = json!({"status":self.mail.status,"last_delivered":last,"head":head(db)?,"queued":queued,"oldest_age":oldest,"events":events,"events_total":count});
        if let Some(reason) = &self.mail.last_error {
            info["last_error"] = json!(reason);
        }
        Ok(info)
    }
    pub fn skip(&self, id: &str) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        ensure!(
            !self.mail.inflight && head(&tx)?.as_deref() == Some(id),
            fail(409, "Очередь уже изменилась или отправка выполняется")
        );
        remove(&tx, id, "skipped")?;
        tx.commit()?;
        Ok(())
    }
    fn pending(&mut self) -> Result<(Vec<Outgoing>, Duration)> {
        let recipient = &self.maps[&1].graph.settings.netwatch_recipient;
        let now = (self.clock)();
        let idle = Duration::from_secs(RETRY_SECONDS);
        let mut stmt = self.store.db.prepare_cached(
            "SELECT message_id,subject,body,attempts,retry_at FROM netwatch_outbox ORDER BY id LIMIT ?",
        )?;
        let mut rows = stmt.query([MAIL_BATCH])?;
        let mut batch = Vec::new();
        while let Some(row) = rows.next()? {
            let retry_at = row.get::<_, f64>(4)?;
            if retry_at > now {
                if batch.is_empty() {
                    self.mail.status = "smtp_error";
                    // A restart or a queue notification may leave less than a minute.
                    let delay = (retry_at - now).min(idle.as_secs_f64());
                    return Ok((batch, Duration::from_secs_f64(delay)));
                }
                break;
            }
            if recipient.is_empty() {
                self.mail.status = "waiting_for_recipient";
                return Ok((batch, idle));
            }
            batch.push(Outgoing {
                id: row.get(0)?,
                recipient: recipient.clone(),
                subject: row.get(1)?,
                body: row.get(2)?,
                attempts: row.get(3)?,
            });
        }
        self.mail.inflight = !batch.is_empty();
        self.mail.status = if self.mail.inflight {
            "sending"
        } else {
            "idle"
        };
        Ok((batch, idle))
    }

    fn acknowledge(&mut self, receipts: &[Receipt], now: f64) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        let mut failure = None;
        let mut accepted = false;
        for receipt in receipts {
            let id = &receipt.id;
            let reason = receipt.outcome.failure();
            tx.execute(
                "UPDATE netwatch_delivery_events SET attempts=attempts+1 WHERE message_id=?",
                [id],
            )?;
            if let Some(reason) = reason {
                if receipt.outcome.retry(receipt.attempts) {
                    let delay = (RETRY_SECONDS << receipt.attempts).min(3600);
                    tx.execute(
                        "UPDATE netwatch_outbox SET attempts=attempts+1,retry_at=? WHERE message_id=?",
                        (now + delay as f64, id),
                    )?;
                } else {
                    remove(&tx, id, &reason)?;
                }
                failure = Some(reason);
            } else {
                tx.execute("DELETE FROM netwatch_outbox WHERE message_id=?", [id])?;
                tx.execute(
                    "UPDATE netwatch_delivery_events SET delivered_at=? WHERE message_id=?",
                    (now, id),
                )?;
                accepted = true;
            }
        }
        if accepted {
            tx.execute(
                "INSERT OR REPLACE INTO netwatch_delivery VALUES(1,?)",
                [now],
            )?;
        }
        tx.commit()?;
        self.mail.inflight = false;
        if let Some(reason) = failure {
            eprintln!("Netwatch SMTP delivery failed ({reason})");
            self.mail.last_error = Some(reason);
            self.mail.status = "smtp_error";
        } else {
            self.mail.status = "idle";
        }
        Ok(())
    }
}

pub async fn test(
    app: &App,
    access: crate::access::Access,
    revision: Option<i64>,
) -> Result<Value> {
    let recipient = app
        .work(move |c| {
            access.resolve(c, "POST", "/api/netwatch/test")?;
            let g = &c.maps[&1].graph;
            ensure!(revision.is_none_or(|r| r == g.revision), conflict());
            Ok(g.settings.netwatch_recipient.clone())
        })
        .await?;
    let mailer = app
        .mailer
        .clone()
        .ok_or_else(|| fail(409, "Настройте SMTP"))?;
    ensure!(
        !recipient.is_empty(),
        fail(409, "Сохраните адрес получателя")
    );
    let slot = app
        .test_mail
        .clone()
        .try_acquire_owned()
        .map_err(|_| fail(429, "Пробное письмо уже отправляется"))?;
    let message = Outgoing {
        id: message_id()?,
        recipient: recipient.clone(),
        subject: "Netwatch · Пробное письмо".into(),
        body: "Проверка настроек Netwatch.".into(),
        attempts: 0,
    };
    ensure!(!app.guarded()?, fail(503, "Проверка новой версии"));
    // Dropping the HTTP request cannot release the slot while SMTP still owns the message.
    let sent = tokio::spawn(async move {
        let _slot = slot;
        timeout(SMTP_DEADLINE, mailer.test_message(message))
            .await
            .unwrap_or(Delivery::TimedOut)
    })
    .await?;
    if let Some(reason) = sent.failure() {
        eprintln!("Netwatch test delivery failed ({reason})");
        return Err(fail(
            503,
            "Не удалось отправить пробное письмо. Проверьте журнал сервиса",
        ));
    }
    Ok(if revision.is_some() {
        json!({"sent":true,"recipient":recipient})
    } else {
        json!({"sent":true})
    })
}

pub async fn worker(app: App, mailer: Arc<Mailer>, stop: Arc<Notify>) {
    let mut pending_ack: Option<(Arc<[Receipt]>, f64)> = None;
    let mut stopping = None;
    loop {
        if let Some((receipts, sent_at)) = pending_ack.clone() {
            let committed = app
                .work(move |c| {
                    c.acknowledge(&receipts, sent_at)
                        .inspect_err(|_| c.mail.status = "database_error")
                })
                .await;
            if committed.is_err() {
                eprintln!("Netwatch acknowledgement pending");
                // Retain receipts across SQLite failures. During shutdown give a locked DB
                // the remaining part of the 30 s grace period after the 25 s SMTP deadline.
                if let Some(deadline) = stopping {
                    if Instant::now() >= deadline {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                } else {
                    tokio::select! {
                        _=stop.notified()=> stopping = Some(Instant::now() + Duration::from_secs(5)),
                        _=tokio::time::sleep(Duration::from_secs(RETRY_SECONDS))=>{}
                    }
                }
                continue;
            }
            pending_ack = None;
            if stopping.is_some() {
                break;
            }
        }
        let guarded = || !matches!(app.guarded(), Ok(false));
        let can_send = !guarded();
        let delay = tokio::select! {
            biased;
            _=stop.notified()=>break,
            next=app.work(|c| {
                c.pending().map(|(batch,delay)| (batch,delay,c.clock)).inspect_err(|_| c.mail.status = "database_error")
            }), if can_send=>match next {
                Ok((messages, _, clock)) if !messages.is_empty()=>{
                    let session = tokio::sync::Mutex::new(None);
                    let receipts = send_batch(messages, guarded, |msg| async {
                        let mut connection = session.lock().await;
                        mailer.send(&mut connection, msg).await
                    }).await;
                    pending_ack = Some((receipts.into(), clock()));
                    if let Some(mut conn) = session.into_inner() {
                        let _ = timeout(Duration::from_secs(1), conn.quit()).await;
                    }
                    continue;
                }
                Ok((_, delay, _))=>delay,
                Err(_)=>{
                    eprintln!("Netwatch queue unavailable");
                    Duration::from_secs(RETRY_SECONDS)
                }
            },
            _=tokio::time::sleep(Duration::from_secs(2)),if !can_send=>continue,
        };
        tokio::select! {
            _=stop.notified()=>break,
            _=app.mail_wake.notified()=>{},
            _=tokio::time::sleep(delay)=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail_fixture() -> Result<Core> {
        let store = crate::Store::open(Path::new(":memory:"))?;
        let mut c = Core::new(store, false, MailState::new(true, chrono_tz::UTC))?;
        c.clock = || 1000.;
        c.maps.get_mut(&1).unwrap().graph=crate::Graph::parse(serde_json::to_string(&json!({
            "settings":{"netwatch_recipient":"fixture@example.invalid"},
            "nodes":(1..=3).map(|id|json!({"id":id.to_string(),"name":"Fixture","site":"Lab","x":0,"y":0,"addresses":[format!("192.0.2.{id}")]})).collect::<Vec<_>>()
        }))?.as_bytes())?;
        Ok(c)
    }

    #[tokio::test]
    async fn partial_batch_ack_retries_sqlite_and_never_resends_the_accepted_prefix() -> Result<()>
    {
        let mut c = mail_fixture()?;
        for i in 0..12 {
            let id = format!("fixture-{i}");
            c.store.db.execute("INSERT INTO netwatch_outbox(message_id,subject,body,queued_at) VALUES(?,'test','test',?)", (&id,900-i))?;
            c.store.db.execute("INSERT INTO netwatch_delivery_events(message_id,node_id,node_name,event,queued_at) VALUES(?,'n','fixture','outage',?)", (&id,900-i))?;
        }
        let (batch, _) = c.pending()?;
        assert_eq!(batch.len(), 10);
        assert_eq!(c.queue_size(1000.)?, (12, Some(100.)));
        let receipts = send_batch(
            batch,
            || false,
            async |msg| match msg.id.as_str() {
                "fixture-0" => Delivery::Accepted,
                "fixture-1" => Delivery::SmtpError(Some(554)),
                _ => panic!("a failed message must end its batch"),
            },
        )
        .await;
        c.store.db.execute_batch("CREATE TRIGGER broken BEFORE DELETE ON netwatch_outbox BEGIN SELECT RAISE(ABORT,'test'); END;")?;
        assert!(c.acknowledge(&receipts, 1000.).is_err());
        assert!(c.skip("fixture-0").is_err());
        assert_eq!(c.mail_info(1000.)?["queued"], 12);
        c.store.db.execute_batch("DROP TRIGGER broken")?;
        c.acknowledge(&receipts, 1000.)?;
        let info = c.mail_info(1000.)?;
        assert_eq!(info["head"], "fixture-2");
        assert_eq!(info["last_error"], "SMTPError 554");
        assert_eq!(info["events"][0]["delivered_at"], 1000.);
        assert_eq!(info["events"][0]["attempts"], 1);
        assert_eq!(info["events"][1]["failure"], "SMTPError 554");
        assert_eq!(info["events"][2]["attempts"], 0);

        // A release can be staged between messages. The unsent suffix stays untouched.
        let guard = std::cell::Cell::new(false);
        let receipts = send_batch(
            c.pending()?.0,
            || guard.get(),
            async |msg| {
                assert_eq!(msg.id, "fixture-2");
                guard.set(true);
                Delivery::Accepted
            },
        )
        .await;
        c.acknowledge(&receipts, 1001.)?;
        assert_eq!(head(&c.store.db)?.unwrap(), "fixture-3");
        let receipts = send_batch(c.pending()?.0, || false, async |_| Delivery::TimedOut).await;
        c.acknowledge(&receipts, 1002.)?;
        let info = c.mail_info(1002.)?;
        assert_eq!(info["events"][3]["attempts"], 1);
        assert_eq!(info["last_error"], "TimeoutError");
        assert_eq!(info["events"][4]["attempts"], 0);
        assert!(c.pending()?.0.is_empty());
        c.clock = || 1060.25;
        let (early, delay) = c.pending()?;
        assert!(early.is_empty());
        assert_eq!(delay, Duration::from_millis(1750));
        c.clock = || 1062.;
        c.maps
            .get_mut(&1)
            .unwrap()
            .graph
            .settings
            .netwatch_recipient = "other@example.invalid".into();
        let (batch, _) = c.pending()?;
        assert_eq!(batch[0].id, "fixture-3");
        assert_eq!(batch[0].recipient, "other@example.invalid");
        Ok(())
    }

    #[test]
    fn outage_threshold_uses_elapsed_probe_time_and_restarts_after_a_gap() -> Result<()> {
        let store = crate::Store::open(Path::new(":memory:"))?;
        let map = Map {
            db: &store.db,
            id: 1,
        };
        let node: Node = serde_json::from_value(
            json!({"id":"lab","name":"Fixture","x":0,"y":0,"addresses":["192.0.2.1"]}),
        )?;
        let mut r = Round {
            map,
            gap: 100.,
            threshold: Some(1),
            zone: chrono_tz::UTC,
            groups: Groups::new(),
        };
        r.observe(&node, "down", 1000., None, false)?;
        r.observe(&node, "down", 1080., Some(5.), false)?;
        assert_eq!(
            map.watch_state(&node, 1080., 100., 1, true)?["remaining"],
            55.
        );
        r.observe(&node, "down", 1085., Some(130.), false)?;
        assert_eq!(
            map.watch_state(&node, 1085., 100., 1, true)?["started_at"],
            1085.
        );
        r.observe(&node, "down", 1145., Some(60.), false)?;
        assert!(head(&store.db)?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn maintenance_grouping_retry_and_recovery() -> Result<()> {
        let mut c = mail_fixture()?;
        c.store.db.execute("INSERT INTO maintenance_windows(map_id,site,since,until,reason,suppress_mail) VALUES(1,'Lab',900,970,'work',1)",[])?;
        let run = |c: &Core, status: &str, ts: f64| -> Result<()> {
            let tx = c.store.db.unchecked_transaction()?;
            let mut r = Round {
                map: c.map(1),
                gap: 100.,
                threshold: Some(1),
                zone: chrono_tz::UTC,
                groups: Groups::new(),
            };
            for n in &c.maps[&1].graph.nodes {
                r.observe(n, status, ts, None, false)?
            }
            r.group()?;
            tx.commit()?;
            Ok(())
        };
        run(&c, "down", 900.)?;
        run(&c, "down", 960.)?;
        assert_eq!(c.queue_size(960.)?.0, 0);
        run(&c, "down", 980.)?;
        assert_eq!(c.queue_size(1000.)?.0, 1);
        let (batch, _) = c.pending()?;
        assert!(batch[0].subject.contains("обрыв · 3"));
        assert!(c.skip(&batch[0].id).is_err());
        let failed = send_batch(batch, || false, async |_| Delivery::SmtpError(None)).await;
        c.acknowledge(&failed, 1000.)?;
        assert!(c.pending()?.0.is_empty());
        c.clock = || 1061.;
        let (retry, _) = c.pending()?;
        assert_eq!(retry[0].id, failed[0].id);
        let sent = send_batch(retry, || false, async |_| Delivery::Accepted).await;
        c.acknowledge(&sent, 1061.)?;
        run(&c, "partial", 1070.)?;
        let (recovery, _) = c.pending()?;
        assert!(recovery[0].subject.contains("восстановление · 3"));
        let rejected = send_batch(recovery, || false, async |_| Delivery::Rejected).await;
        c.acknowledge(&rejected, 1070.)?;
        let info = c.mail_info(1070.)?;
        assert_eq!(info["events_total"], 6);
        assert_eq!(info["queued"], 0);
        assert_eq!(info["events"][0]["failure"], "SMTPError");
        assert_eq!(info["events"][5]["attempts"], 2);
        Ok(())
    }
}
