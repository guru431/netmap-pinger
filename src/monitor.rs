use crate::{
    App, Core,
    icmp::ping,
    model::{Graph, Node, Settings},
    store::{Map, has_table},
};
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, time::timeout};

#[derive(Clone, Default)]
pub struct Policy(Option<Vec<IpNet>>);
impl Policy {
    pub fn load(map: Map) -> Result<Self> {
        if !has_table(map.db, "map_probe_policy")? {
            return Ok(Self::default());
        }
        let row = map
            .db
            .query_row(
                "SELECT networks FROM map_probe_policy WHERE map_id=?",
                [map.id],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        let Some(row) = row else {
            return Ok(Self::default());
        };
        let mut nets = vec![];
        for raw in serde_json::from_str::<Vec<String>>(&row)? {
            let net = if let Ok(ip) = raw.parse::<IpAddr>() {
                IpNet::from(ip)
            } else {
                raw.parse::<IpNet>()?
            };
            ensure!(net == net.trunc(), "Некорректная сеть");
            if let IpAddr::V6(v6) = net.addr()
                && let Some(v4) = v6.to_ipv4_mapped()
            {
                nets.push(IpNet::new(v4.into(), net.prefix_len() - 96)?);
            } else {
                nets.push(net)
            }
        }
        Ok(Self(Some(nets)))
    }
    pub fn blocked(&self) -> bool {
        self.0.as_ref().is_some_and(Vec::is_empty)
    }
    pub fn unrestricted(&self) -> bool {
        self.0.is_none()
    }
    pub fn permits(&self, ip: IpAddr) -> bool {
        self.0
            .as_ref()
            .is_none_or(|nets| nets.iter().any(|net| net.contains(&ip.to_canonical())))
    }
}

pub async fn resolve(name: &str, secs: f64, limit: Arc<Semaphore>) -> Option<IpAddr> {
    if let Ok(ip) = name.parse() {
        return Some(ip);
    }
    let name = name.to_owned();
    // Keep the permit until the system resolver exits, even when the caller times out.
    let permit = timeout(Duration::from_secs_f64(secs), limit.acquire_owned())
        .await
        .ok()?
        .ok()?;
    timeout(
        Duration::from_secs_f64(secs),
        tokio::task::spawn_blocking(move || {
            use std::net::{SocketAddr, ToSocketAddrs};
            let _slot = permit;
            (name.as_str(), 0)
                .to_socket_addrs()
                .ok()?
                .filter(|a| !matches!(a,SocketAddr::V6(v) if v.scope_id()!=0))
                .min_by_key(|a| a.is_ipv6())
                .map(|a| a.ip())
        }),
    )
    .await
    .ok()?
    .ok()?
}

#[derive(Clone, Serialize)]
pub struct Sample {
    pub status: String,
    pub rtt_ms: Option<f64>,
    pub detail: String,
    pub checked_at: f64,
}
impl Sample {
    pub fn new(status: &str, rtt_ms: Option<f64>, detail: &str) -> Self {
        Self {
            status: status.into(),
            rtt_ms,
            detail: detail.into(),
            checked_at: 0.,
        }
    }
    pub fn error(s: &str) -> Self {
        Self::new("error", None, s)
    }
}

pub const DENIED: &str = "Направление запрещено политикой опроса";
pub const UNRESOLVED: &str = "Не удалось разрешить DNS-имя";
#[derive(Default)]
pub struct DnsCache(tokio::sync::Mutex<HashMap<String, (Instant, Option<IpAddr>)>>);

impl DnsCache {
    async fn lookup(&self, name: &str, seconds: f64, limit: Arc<Semaphore>) -> Option<IpAddr> {
        if let Some(&(expires, ip)) = self.0.lock().await.get(name)
            && expires > Instant::now()
        {
            return ip;
        }
        let ip = resolve(name, seconds, limit).await;
        let mut entries = self.0.lock().await;
        if entries.len() >= 1024 {
            entries.retain(|_, (end, _)| *end > Instant::now());
        }
        if entries.len() < 1024 {
            let ttl = Duration::from_secs(if ip.is_some() { 30 } else { 5 });
            entries.insert(name.into(), (Instant::now() + ttl, ip));
        }
        ip
    }
}

#[derive(Default)]
struct Timing {
    dns: Option<f64>,
    probe: Option<f64>,
}

async fn probe(
    target: &str,
    seconds: f64,
    policy: &Policy,
    app: &App,
    timing: &mut Timing,
) -> Sample {
    if policy.blocked() {
        return Sample::error(DENIED);
    }
    let ip = match target.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            let start = Instant::now();
            let answer = app
                .cache
                .lookup(target, seconds, app.collector_dns.clone())
                .await;
            timing.dns = Some(start.elapsed().as_secs_f64());
            let Some(ip) = answer else {
                return Sample::error(UNRESOLVED);
            };
            ip
        }
    };
    if !policy.permits(ip) {
        return Sample::error(DENIED);
    }
    let start = Instant::now();
    let mut result = ping(ip.to_canonical(), seconds).await;
    timing.probe = Some(start.elapsed().as_secs_f64());
    if timing.dns.is_some() {
        result.detail = if result.detail.is_empty() {
            format!("DNS → {ip}")
        } else {
            format!("DNS → {ip}; {}", result.detail)
        };
    }
    result
}

fn status(n: &Node, states: &[&str]) -> &'static str {
    if !n.enabled {
        "paused"
    } else if states.is_empty() {
        "unmonitored"
    } else if states.iter().all(|s| *s == "up") {
        "up"
    } else if states.contains(&"up") {
        "partial"
    } else if states.iter().all(|s| *s == "down") {
        "down"
    } else if states.contains(&"stale") {
        "stale"
    } else if states.contains(&"error") {
        "error"
    } else {
        "unknown"
    }
}

impl Map<'_> {
    fn sample(self, target: &str, s: &Sample, nodes: &[&Node], gap: f64) -> Result<bool> {
        let saved=self.db.prepare_cached("INSERT INTO probes SELECT ?1,?2,?3,?4,?5,?6
            WHERE NOT EXISTS (SELECT 1 FROM probe_statistics WHERE map_id=?1 AND target=?2 AND resolution=86400 AND bucket>=?7 AND last_at>=?4)
            ON CONFLICT(map_id,target) DO UPDATE SET status=excluded.status,checked_at=excluded.checked_at,
            rtt_ms=excluded.rtt_ms,detail=excluded.detail WHERE excluded.checked_at>probes.checked_at")?
            .execute(params![self.id,target,s.status,s.checked_at,s.rtt_ms,s.detail,s.checked_at as i64/86400*86400])?;
        if saved == 0 {
            return Ok(false);
        }
        self.aggregate(target, &s.status, s.checked_at, s.rtt_ms)?;
        for n in nodes {
            self.db.prepare_cached("UPDATE probe_memberships SET observed_at=? WHERE map_id=? AND node_id=? AND target=?")?.execute((s.checked_at,self.id,&n.id,target))?;
            self.record(
                (&n.id, &n.name, target),
                &s.status,
                s.checked_at,
                gap,
                &s.detail,
            )?;
        }
        Ok(true)
    }

    fn snapshot(self, g: &Graph, now: f64, stale: f64) -> Result<(Value, Value)> {
        let mut probe = self
            .db
            .prepare("SELECT target,status,checked_at,rtt_ms,detail FROM probes WHERE map_id=?")?;
        let samples = probe
            .query_map([self.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Sample {
                        status: r.get(1)?,
                        checked_at: r.get(2)?,
                        rtt_ms: r.get(3)?,
                        detail: r.get(4)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        let mut memberships = self
            .db
            .prepare("SELECT node_id,target,observed_at FROM probe_memberships WHERE map_id=?")?;
        let observed = memberships
            .query_map([self.id], |r| {
                Ok((
                    (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                    r.get::<_, Option<f64>>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        let mut nodes = json!({});
        let mut counts = BTreeMap::new();
        for n in &g.nodes {
            let mut states = vec![];
            let mut items = vec![];
            for t in &n.addresses {
                let sample = samples.get(t).filter(|s| {
                    n.enabled
                        && observed
                            .get(&(n.id.clone(), t.clone()))
                            .is_none_or(|ts| *ts == Some(s.checked_at))
                });
                let state = match sample {
                    None if !n.enabled => "paused",
                    None => "unknown",
                    Some(s) if now - s.checked_at > stale => "stale",
                    Some(s) => &s.status,
                };
                states.push(state);
                items.push(json!({"target":t,"status":state,"checked_at":sample.map(|s|s.checked_at),"rtt_ms":sample.and_then(|s|s.rtt_ms),"detail":sample.map_or("",|s|s.detail.as_str())}));
            }
            let state = status(n, &states);
            *counts.entry(state).or_insert(0) += 1;
            nodes[&n.id] = json!({"status":state,"addresses":items});
        }
        Ok((nodes, json!(counts)))
    }
}

#[derive(Default, Serialize)]
pub struct Monitor {
    pub running: bool,
    pub round_number: u64,
    completed_round: u64,
    round_started: Option<f64>,
    last_completed: Option<f64>,
    last_progress: Option<f64>,
    polling: bool,
    duration: f64,
    last_error: String,
    completed: usize,
    targets: usize,
    ping_error: bool,
    manual_completions: BTreeMap<u64, f64>,
    pub clock_error: bool,
    #[serde(skip)]
    pub requested: Option<u64>,
    #[serde(skip)]
    started: Option<Instant>,
    #[serde(skip)]
    progress: Option<Instant>,
    #[serde(skip)]
    finished: Option<Instant>,
    #[serde(skip)]
    durations: VecDeque<f64>,
    #[serde(skip)]
    timings: VecDeque<Value>,
    #[serde(skip)]
    changes: u64,
    #[serde(skip)]
    next_prune: f64,
    #[serde(skip)]
    indexed_revision: Option<i64>,
    #[serde(skip)]
    members: BTreeMap<String, Vec<usize>>,
}

impl Monitor {
    fn summary(mut samples: Vec<f64>) -> Value {
        samples.sort_by(f64::total_cmp);
        let n = samples.len();
        let median = (samples[n / 2] + samples[(n - 1) / 2]) / 2.;
        let p95 = samples[(n * 95).div_ceil(100) - 1];
        json!({"count":n,"median":median,"p95":p95})
    }
    // Index only the active addresses. A shared IP has a single probe and multiple histories.
    fn index(&mut self, graph: &Graph) {
        if self.indexed_revision == Some(graph.revision) {
            return;
        }
        self.members.clear();
        for (i, n) in graph.nodes.iter().enumerate().filter(|(_, n)| n.enabled) {
            for t in &n.addresses {
                self.members.entry(t.clone()).or_default().push(i);
            }
        }
        self.indexed_revision = Some(graph.revision);
    }
    fn age(t: Option<Instant>) -> Option<f64> {
        t.map(|v| v.elapsed().as_secs_f64())
    }
    fn limit(&self, s: &Settings) -> f64 {
        (s.interval * 3.).max(s.timeout * 2. + 2.)
    }
    pub fn stale(&self, s: &Settings) -> f64 {
        let d = if self.polling && Self::age(self.progress).is_some_and(|age| age <= self.limit(s))
        {
            self.duration
                .max(Self::age(self.started).unwrap_or_default())
        } else {
            self.duration
        };
        (s.interval * 3.).max(d * 2. + s.timeout)
    }
    pub fn health(&self, s: &Settings) -> Value {
        let progress = Self::age(self.progress);
        let age = Self::age(self.finished);
        let status = if !self.running {
            "stopped"
        } else if self.clock_error {
            "clock_error"
        } else if self.ping_error {
            "ping_error"
        } else if !self.last_error.is_empty() {
            "error"
        } else if self.polling {
            if progress.is_some_and(|a| a <= self.limit(s)) {
                "ready"
            } else {
                "stalled"
            }
        } else if age.is_none() {
            "starting"
        } else if age.unwrap_or_default() > self.stale(s) {
            "stale"
        } else {
            "ready"
        };
        let mut out = json!(self);
        let extra = json!({
            "alive": self.running, "ready": status=="ready", "status": status, "interval": s.interval,
            "progress_age": progress, "progress_limit": self.limit(s), "data_age": age,
            "stale_after": self.stale(s), "progress": self.changes, "round_durations": self.durations,
            "round_timings": self.timings,
            "exceeds_interval": self.durations.len()>=3 && self.durations.iter().rev().take(3).all(|&d|d>s.interval)
        });
        if let Value::Object(fields) = extra {
            out.as_object_mut().unwrap().extend(fields);
        }
        out
    }
}
impl Core {
    pub fn state(&self, now: f64, known: bool, version: Option<&str>) -> Result<Value> {
        let g = &self.graph;
        let m = &self.monitor;
        let gap = m.stale(&g.settings);
        let map = self.map();
        let stale: i64 = map.db.query_row(
            "SELECT count(*) FROM probes WHERE map_id=? AND checked_at<?",
            (map.id, now - gap),
            |r| r.get(0),
        )?;
        let token = format!(
            "{}-{}-{}-{}",
            g.revision, m.changes, stale, m.clock_error as u8
        );
        let ready = self.mail.enabled && !g.settings.netwatch_recipient.is_empty();
        let mut out = json!({"revision":g.revision,"monitor":m,"server_time":now,"stale_after":gap,"state_version":token,"password_change":false,"netwatch_ready":ready});
        if !known || version != Some(&token) {
            let (nodes, counts) = map.snapshot(g, now, gap)?;
            out["nodes"] = nodes;
            out["counts"] = counts;
            out["history_since"] = json!(map.since()?);
            out["netwatch_mail"] = json!(self.mail.enabled);
        }
        if !known {
            out["graph"] = json!(g);
            let mut display = json!({});
            for name in g
                .nodes
                .iter()
                .flat_map(|n| &n.addresses)
                .filter(|a| a.contains("xn--"))
            {
                let (decoded, result) = idna::domain_to_unicode(name);
                if result.is_ok() {
                    display[name] = json!(decoded)
                }
            }
            out["idna"] = display;
        }
        Ok(out)
    }

    // Reject the entire in-flight batch after an edit, even if a target was removed and added back.
    pub fn flush(&mut self, revision: i64, batch: &mut [(String, Sample)]) -> Result<bool> {
        if self.graph.revision != revision {
            return Ok(false);
        }
        self.monitor.index(&self.graph);
        let gap = self.monitor.stale(&self.graph.settings);
        for (_, s) in batch.iter_mut() {
            s.checked_at = self.tick();
            if s.status == "local_error" {
                self.monitor.ping_error = true;
                s.status = "error".into();
            }
        }
        let map = self.map();
        let tx = map.db.unchecked_transaction()?;
        for (t, s) in batch.iter() {
            let nodes: Vec<_> = self
                .monitor
                .members
                .get(t)
                .into_iter()
                .flatten()
                .map(|&i| &self.graph.nodes[i])
                .collect();
            if !nodes.is_empty() {
                map.sample(t, s, &nodes, gap)?;
            }
        }
        tx.commit()?;
        self.monitor.completed += batch.len();
        self.monitor.progress = Some(Instant::now());
        self.monitor.last_progress = Some(self.observed);
        self.monitor.changes += 1;
        Ok(true)
    }

    fn finish(
        &mut self,
        revision: i64,
        samples: HashMap<String, Sample>,
        phases: Value,
    ) -> Result<()> {
        let started = Instant::now();
        let now = self.tick();
        let m = &mut self.monitor;
        let duration = Monitor::age(m.started).unwrap_or_default();
        let gap = m
            .stale(&self.graph.settings)
            .max(duration * 2. + self.graph.settings.timeout);
        m.polling = false;
        m.changes += 1;
        if self.graph.revision != revision {
            return Ok(());
        }
        let map = Map {
            db: &self.store.db,
            id: 1,
        };
        let tx = map.db.unchecked_transaction()?;
        let mut watch = crate::netwatch::Round {
            map,
            gap,
            zone: self.mail.zone,
            groups: Default::default(),
            threshold: (self.mail.enabled
                && !self.graph.settings.netwatch_recipient.is_empty()
                && !m.clock_error)
                .then_some(self.graph.settings.netwatch_minutes),
        };
        for n in &self.graph.nodes {
            let mut time = 0f64;
            let states: Vec<_> = n
                .addresses
                .iter()
                .filter_map(|t| samples.get(t))
                .map(|s| {
                    time = time.max(s.checked_at);
                    s.status.as_str()
                })
                .collect();
            if n.enabled && states.len() != n.addresses.len() {
                continue;
            }
            let status = status(n, &states);
            let ts = if !n.enabled || time == 0. { now } else { time };
            map.record((&n.id, &n.name, ""), status, ts, gap, "")?;
            if n.watched() {
                watch.observe(n, status, ts)?;
            }
        }
        watch.group()?;
        if now >= m.next_prune {
            map.prune_stats(now)?;
            if self.history_days > 0 {
                map.prune_history(now - f64::from(self.history_days) * 86400.)?;
            }
            tx.execute("DELETE FROM netwatch_delivery_events WHERE delivered_at<?1
                OR (delivered_at IS NULL AND queued_at<?1 AND message_id NOT IN (SELECT message_id FROM netwatch_outbox))",[now-30.*86400.])?;
            m.next_prune = now + 3600.;
        }
        tx.commit()?;
        m.finished = Some(Instant::now());
        m.last_completed = Some(now);
        m.duration = duration;
        m.completed_round = m.round_number;
        if m.requested.is_some_and(|n| n <= m.round_number) {
            m.manual_completions
                .insert(m.requested.take().unwrap(), now);
            if m.manual_completions.len() > 10 {
                m.manual_completions.pop_first();
            }
        }
        m.durations.push_back(duration);
        m.timings.push_back(json!({"duration":duration,"phases":phases,"final_write":started.elapsed().as_secs_f64()}));
        if m.durations.len() > 5 {
            m.durations.pop_front();
            m.timings.pop_front();
        }
        Ok(())
    }
}

pub(crate) async fn round(app: &App) -> Result<f64> {
    ensure!(!app.guarded()?, "Проверка новой версии");
    let (revision, settings, targets, policy) = app
        .work(|core| {
            let now = core.now();
            let m = &mut core.monitor;
            m.round_number += 1;
            m.started = Some(Instant::now());
            m.progress = m.started;
            m.last_progress = Some(now);
            m.round_started = Some(now);
            m.changes += 1;
            m.polling = true;
            m.ping_error = false;
            m.last_error.clear();
            m.completed = 0;
            m.index(&core.graph);
            m.targets = m.members.len();
            Ok((
                core.graph.revision,
                core.graph.settings.clone(),
                m.members.keys().cloned().collect::<Vec<_>>(),
                core.policy.clone(),
            ))
        })
        .await?;
    let started = Instant::now();
    let policy = Arc::new(policy);
    let secs = settings.timeout;
    let jobs = stream::iter(targets)
        .map(|t| {
            let policy = policy.clone();
            let app = app.clone();
            async move {
                let wait = started.elapsed().as_secs_f64();
                let mut timing = Timing::default();
                let result = probe(&t, secs, &policy, &app, &mut timing).await;
                (t, result, wait, timing)
            }
        })
        .buffer_unordered(settings.concurrency.min(48))
        .ready_chunks(50);
    tokio::pin!(jobs);
    let mut samples = HashMap::new();
    let mut timings: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    while let Some(done) = jobs.next().await {
        ensure!(!app.guarded()?, "Проверка новой версии");
        let mut batch = Vec::with_capacity(done.len());
        for (target, sample, wait, timing) in done {
            timings.entry("worker_wait").or_default().push(wait);
            if let Some(d) = timing.dns {
                timings.entry("dns").or_default().push(d);
            }
            if let Some(d) = timing.probe {
                timings.entry("probe").or_default().push(d);
            }
            batch.push((target, sample));
        }
        let write = Instant::now();
        let Some(done) = app
            .work(move |c| Ok(c.flush(revision, &mut batch)?.then_some(batch)))
            .await?
        else {
            break;
        };
        timings
            .entry("write")
            .or_default()
            .push(write.elapsed().as_secs_f64());
        samples.extend(done);
    }
    ensure!(!app.guarded()?, "Проверка новой версии");
    let phases = timings
        .into_iter()
        .map(|(key, data)| (key.to_owned(), Monitor::summary(data)))
        .collect();
    app.work(move |c| c.finish(revision, samples, Value::Object(phases)))
        .await?;
    app.mail_wake.notify_one();
    Ok(settings.interval)
}
pub async fn collect(app: App) {
    loop {
        let start = Instant::now();
        let delay = match round(&app).await {
            Ok(interval) => (interval - start.elapsed().as_secs_f64()).max(1.),
            Err(err) => {
                eprintln!("Collector failed: {err:#}");
                let _ = app
                    .work(|c| {
                        c.monitor.last_error = "Ошибка сборщика. Проверьте журнал сервиса.".into();
                        c.monitor.polling = false;
                        c.monitor.changes += 1;
                        Ok(())
                    })
                    .await;
                5.
            }
        };
        let _ = timeout(Duration::from_secs_f64(delay), app.wake.notified()).await;
    }
}
