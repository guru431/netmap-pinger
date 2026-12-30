//! Durable FIFO notifications. Only the worker touches SMTP, never a SQLite transaction.
use crate::{
    App, Core,
    api::{conflict, fail},
    model::Node,
    store::{Map, rows},
};
use anyhow::{Context, Result, ensure};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor, message::Mailbox,
    transport::smtp::authentication::Credentials,
};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, path::Path, sync::Arc, time::Duration};
use tokio::{sync::Notify, time::timeout};

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    sender: Mailbox,
}
#[derive(Clone)]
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
        if host.is_empty() {
            return Ok(None);
        }
        let sender = var("NETMAP_SMTP_SENDER");
        let local = var("NETMAP_SMTP_LOCAL") == "1";
        let tls = env::var("NETMAP_SMTP_TLS").unwrap_or_else(|_| "starttls".into());
        ensure!(
            matches!(tls.as_str(), "ssl" | "starttls"),
            "NETMAP_SMTP_TLS"
        );
        let default = if local {
            25
        } else if tls == "ssl" {
            465
        } else {
            587
        };
        let port = env::var("NETMAP_SMTP_PORT").map_or(Ok(default), |s| s.parse::<u16>())?;
        ensure!(port > 0, "NETMAP_SMTP_PORT");
        type Smtp = AsyncSmtpTransport<Tokio1Executor>;
        let builder = if local {
            ensure!(
                matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost"),
                "Локальный SMTP требует loopback"
            );
            Smtp::builder_dangerous(if host == "localhost" {
                "127.0.0.1"
            } else {
                &host
            })
        } else {
            let mut password = var("NETMAP_SMTP_PASSWORD");
            if password.is_empty()
                && let Some(dir) = env::var_os("CREDENTIALS_DIRECTORY")
            {
                password = std::fs::read_to_string(Path::new(&dir).join("smtp_password"))?
                    .trim_end_matches(['\r', '\n'])
                    .to_owned();
            }
            ensure!(!password.is_empty(), "Не задан NETMAP_SMTP_PASSWORD");
            let user = var("NETMAP_SMTP_USER");
            let credentials = Credentials::new(
                if user.is_empty() {
                    sender.clone()
                } else {
                    user
                },
                password,
            );
            let secure = if tls == "ssl" {
                Smtp::relay(&host)?
            } else {
                Smtp::starttls_relay(&host)?
            };
            secure.credentials(credentials)
        };
        Ok(Some(Arc::new(Self {
            transport: builder
                .port(port)
                .timeout(Some(Duration::from_secs(10)))
                .build(),
            sender: sender.parse().context("NETMAP_SMTP_SENDER")?,
        })))
    }

    async fn send(&self, m: &Outgoing) -> Delivery {
        let build = || -> Result<Message> {
            ensure!(
                !m.id.contains(['\n', '\r']) && !m.subject.contains(['\n', '\r']),
                "Invalid message"
            );
            Ok(Message::builder()
                .from(self.sender.clone())
                .to(m.recipient.parse()?)
                .message_id(Some(m.id.clone()))
                .subject(&m.subject)
                .body(m.body.clone())?)
        };
        let Ok(message) = build() else {
            return Delivery::Rejected;
        };
        match timeout(Duration::from_secs(25), self.transport.send(message)).await {
            Ok(Ok(_)) => Delivery::Accepted,
            Ok(Err(err)) if matches!(err.status().map(u16::from), Some(552 | 554)) => {
                Delivery::Rejected
            }
            _ => Delivery::Retry,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Delivery {
    Accepted,
    Rejected,
    Retry,
}

pub struct MailState {
    pub status: &'static str,
    pub enabled: bool,
    pub zone: chrono_tz::Tz,
    inflight: Option<String>,
}
impl MailState {
    pub fn new(enabled: bool, zone: chrono_tz::Tz) -> Self {
        Self {
            enabled,
            zone,
            status: if enabled { "idle" } else { "disabled" },
            inflight: None,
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
                || delta > self.gap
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
    pub fn queue_size(&self, now: f64) -> Result<(usize, Option<f64>)> {
        Ok(self.store.db.query_row(
            "SELECT count(*),min(queued_at) FROM netwatch_outbox",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get::<_, Option<f64>>(1)?.map(|t| (now - t).max(0.)),
                ))
            },
        )?)
    }
    pub fn mail_info(&self, now: f64) -> Result<Value> {
        let db = &self.store.db;
        let (queued, oldest) = self.queue_size(now)?;
        let last: Option<f64> = db
            .query_row(
                "SELECT last_delivered FROM netwatch_delivery WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let events=rows(db,"SELECT node_id,node_name,event,queued_at,attempts,delivered_at,failure FROM netwatch_delivery_events
            WHERE queued_at>=?1 OR delivered_at>=?1 OR message_id IN (SELECT message_id FROM netwatch_outbox) ORDER BY queued_at DESC,rowid DESC LIMIT 100",[now-30.*86400.])?;
        let count:i64=db.query_row("SELECT count(*) FROM netwatch_delivery_events WHERE queued_at>=?1 OR delivered_at>=?1 OR message_id IN (SELECT message_id FROM netwatch_outbox)",[now-30.*86400.],|r|r.get(0))?;
        Ok(
            json!({"status":self.mail.status,"last_delivered":last,"head":head(db)?,"queued":queued,"oldest_age":oldest,"events":events,"events_total":count}),
        )
    }
    pub fn skip(&self, id: &str) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        ensure!(
            self.mail.inflight.is_none() && head(&tx)?.as_deref() == Some(id),
            fail(409, "Очередь уже изменилась или отправка выполняется")
        );
        remove(&tx, id, "skipped")?;
        tx.commit()?;
        Ok(())
    }
    fn pending(&mut self) -> Result<Option<Outgoing>> {
        let recipient = self.maps[&1].graph.settings.netwatch_recipient.clone();
        let first=self.store.db.query_row("SELECT message_id,subject,body,attempts,retry_at FROM netwatch_outbox ORDER BY id LIMIT 1",[],
            |r|Ok((Outgoing{id:r.get(0)?,recipient,subject:r.get(1)?,body:r.get(2)?,attempts:r.get(3)?},r.get::<_,f64>(4)?))).optional()?;
        let Some((msg, retry_at)) = first else {
            self.mail.status = "idle";
            return Ok(None);
        };
        if msg.recipient.is_empty() {
            self.mail.status = "waiting_for_recipient";
            return Ok(None);
        }
        if retry_at > (self.clock)() {
            self.mail.status = "smtp_error";
            return Ok(None);
        }
        self.mail.inflight = Some(msg.id.clone());
        self.mail.status = "sending";
        Ok(Some(msg))
    }
    fn acknowledge(&mut self, msg: &Outgoing, outcome: Delivery) -> Result<()> {
        let now = (self.clock)();
        let tx = self.store.db.unchecked_transaction()?;
        let id = &msg.id;
        tx.execute(
            "UPDATE netwatch_delivery_events SET attempts=attempts+1 WHERE message_id=?",
            [id],
        )?;
        match outcome {
            Delivery::Accepted => {
                tx.execute("DELETE FROM netwatch_outbox WHERE message_id=?", [id])?;
                tx.execute(
                    "UPDATE netwatch_delivery_events SET delivered_at=? WHERE message_id=?",
                    (now, id),
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO netwatch_delivery VALUES(1,?)",
                    [now],
                )?;
            }
            Delivery::Retry if msg.attempts < 9 => {
                let delay = (60u32 << msg.attempts).min(3600);
                tx.execute(
                    "UPDATE netwatch_outbox SET attempts=attempts+1,retry_at=? WHERE message_id=?",
                    (now + delay as f64, id),
                )?;
            }
            _ => remove(&tx, id, "SMTPError")?,
        }
        tx.commit()?;
        self.mail.inflight = None;
        self.mail.status = if outcome == Delivery::Accepted {
            "idle"
        } else {
            "smtp_error"
        };
        Ok(())
    }
}

pub async fn test(
    app: &App,
    access: crate::access::Access,
    revision: Option<i64>,
) -> Result<Value> {
    let mailer = app
        .mailer
        .as_ref()
        .ok_or_else(|| fail(409, "Настройте SMTP"))?;
    let _slot = app
        .test_mail
        .try_acquire()
        .map_err(|_| fail(429, "Пробное письмо уже отправляется"))?;
    let recipient = app
        .work(move |c| {
            access.resolve(c, "POST", "/api/netwatch/test")?;
            let g = &c.maps[&1].graph;
            ensure!(revision.is_none_or(|r| r == g.revision), conflict());
            ensure!(
                !g.settings.netwatch_recipient.is_empty(),
                fail(409, "Сохраните адрес получателя")
            );
            Ok(g.settings.netwatch_recipient.clone())
        })
        .await?;
    let message = Outgoing {
        id: message_id()?,
        recipient,
        subject: "Netwatch · Пробное письмо".into(),
        body: "Проверка настроек Netwatch.".into(),
        attempts: 0,
    };
    ensure!(
        mailer.send(&message).await == Delivery::Accepted,
        fail(503, "Не удалось отправить пробное письмо")
    );
    Ok(if revision.is_some() {
        json!({"sent":true,"recipient":message.recipient})
    } else {
        json!({"sent":true})
    })
}

pub async fn worker(app: App, mailer: Arc<Mailer>, stop: Arc<Notify>) {
    let mut pending_ack: Option<(Outgoing, Delivery)> = None;
    loop {
        let sent = pending_ack.clone();
        let result = app
            .work(move |c| {
                if let Some((msg, result)) = sent {
                    c.acknowledge(&msg, result)?;
                }
                Ok(())
            })
            .await;
        if result.is_ok() {
            pending_ack = None;
            let can_send = matches!(app.guarded(), Ok(false));
            tokio::select! {
                biased;
                _=stop.notified()=>break,
                next=app.work(Core::pending),if can_send=>match next{
                    Ok(Some(msg))=>{
                        let result=mailer.send(&msg).await;
                        pending_ack=Some((msg,result));
                        continue;
                    }
                    Ok(None)=>{},
                    Err(_)=>eprintln!("Netwatch queue unavailable")
                },
                _=tokio::time::sleep(Duration::from_secs(2)),if !can_send=>continue,
            }
        } else {
            eprintln!("Netwatch acknowledgement pending")
        }
        tokio::select! {
            _=stop.notified()=>break,
            _=app.mail_wake.notified()=>{},
            _=tokio::time::sleep(Duration::from_secs(30))=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn maintenance_grouping_retry_and_recovery() -> Result<()> {
        let store = crate::Store::open(Path::new(":memory:"))?;
        let mut c = Core::new(store, false, MailState::new(true, chrono_tz::UTC))?;
        c.clock = || 1000.;
        c.maps.get_mut(&1).unwrap().graph=crate::Graph::parse(serde_json::to_string(&json!({
            "settings":{"netwatch_recipient":"fixture@example.invalid"},
            "nodes":(1..=3).map(|id|json!({"id":id.to_string(),"name":"Fixture","site":"Lab","x":0,"y":0,"addresses":[format!("192.0.2.{id}")]})).collect::<Vec<_>>()
        }))?.as_bytes())?;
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
        let msg = c.pending()?.unwrap();
        assert!(msg.subject.contains("обрыв · 3"));
        assert!(c.skip(&msg.id).is_err());
        c.acknowledge(&msg, Delivery::Retry)?;
        assert!(c.pending()?.is_none());
        c.clock = || 1061.;
        let retry = c.pending()?.unwrap();
        assert_eq!(retry.id, msg.id);
        c.acknowledge(&retry, Delivery::Accepted)?;
        run(&c, "partial", 1070.)?;
        let recovery = c.pending()?.unwrap();
        assert!(recovery.subject.contains("восстановление · 3"));
        c.acknowledge(&recovery, Delivery::Rejected)?;
        let info = c.mail_info(1070.)?;
        assert_eq!(info["events_total"], 6);
        assert_eq!(info["queued"], 0);
        assert_eq!(info["events"][0]["failure"], "SMTPError");
        assert_eq!(info["events"][5]["attempts"], 2);
        Ok(())
    }
}
