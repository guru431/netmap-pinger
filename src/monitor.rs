use crate::{
    App, Core, accounts,
    icmp::ping,
    model::{Graph, Node, Settings},
    runtime::Runtime,
    store::{Map, has_table},
};
use anyhow::{Result, ensure};
use futures_util::{StreamExt, stream};
use ipnet::IpNet;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{Notify, OnceCell, Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

#[derive(Clone, Default, PartialEq)]
pub struct Policy(Option<Vec<IpNet>>, bool);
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
        if let Some(row) = row {
            let networks = serde_json::from_str::<Vec<String>>(&row)?
                .iter()
                .map(|s| accounts::parse_network(s))
                .collect::<Result<Vec<_>>>()?;
            return Ok(Self(Some(networks), false));
        }
        let guard = map.id != 1
            && has_table(map.db, "personal_usage")?
            && map
                .db
                .prepare_cached("SELECT 1 FROM personal_usage WHERE map_id=? AND guard_local=1")?
                .exists([map.id])?;
        Ok(Self(None, guard))
    }
    pub fn blocked(&self) -> bool {
        self.0.as_ref().is_some_and(Vec::is_empty)
    }
    pub fn unrestricted(&self) -> bool {
        self.0.is_none()
    }
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if self.1
            && (ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || match ip {
                    IpAddr::V4(a) => a.is_link_local(),
                    IpAddr::V6(a) => a.is_unicast_link_local(),
                })
        {
            return false;
        }
        self.0
            .as_ref()
            .is_none_or(|nets| nets.iter().any(|net| net.contains(&ip)))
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
// All maps can share the answer. Each map still applies its own policy to the resolved IP.
type Answer = Arc<OnceCell<(Instant, Option<IpAddr>)>>;
#[derive(Default)]
pub struct DnsCache(tokio::sync::Mutex<HashMap<String, Answer>>);

impl DnsCache {
    pub async fn lookup(&self, name: &str, seconds: f64, limit: Arc<Semaphore>) -> Option<IpAddr> {
        if let Ok(ip) = name.parse() {
            return Some(ip);
        }
        let answer = {
            let mut entries = self.0.lock().await;
            let now = Instant::now();
            if entries.len() >= 1024 {
                entries.retain(|_, entry| {
                    entry.get().is_some_and(|(expiry, _)| *expiry > now)
                        || Arc::strong_count(entry) > 1
                });
            }
            if entries
                .get(name)
                .and_then(|entry| entry.get())
                .is_some_and(|(end, _)| *end <= now)
            {
                entries.remove(name);
            }
            if entries.len() < 1024 {
                entries.entry(name.into()).or_default().clone()
            } else {
                entries.get(name).cloned().unwrap_or_default()
            }
        };
        let request = answer.get_or_init(|| async {
            let ip = resolve(name, seconds, limit).await;
            let ttl = if ip.is_some() { 30 } else { 5 };
            (Instant::now() + Duration::from_secs(ttl), ip)
        });
        timeout(Duration::from_secs_f64(seconds), request)
            .await
            .ok()?
            .1
    }
}

#[derive(Default)]
struct Timing {
    dns_wait: Option<f64>,
    probe_wait: Option<f64>,
    dns: Option<f64>,
    probe: Option<f64>,
}

struct Pool {
    probes: Semaphore,
    dns: Arc<Semaphore>,
}
impl Pool {
    fn new(probes: usize, dns: usize) -> Self {
        Self {
            probes: Semaphore::new(probes),
            dns: Arc::new(Semaphore::new(dns)),
        }
    }
}

pub struct Pools {
    initial: Pool,
    shared: Pool,
    personal: Pool,
}
impl Default for Pools {
    fn default() -> Self {
        Self {
            initial: Pool::new(48, 3),
            shared: Pool::new(8, 1),
            personal: Pool::new(8, 1),
        }
    }
}

struct Collector {
    id: i64,
    serial: u64,
    owner: Option<Arc<Pool>>,
    wake: Arc<Notify>,
    lifetime: watch::Receiver<()>,
}
impl Collector {
    fn new(id: i64, state: &Runtime, owner: Option<Arc<Pool>>) -> Self {
        Self {
            id,
            serial: state.serial,
            owner,
            wake: state.wake.clone(),
            lifetime: state.lifetime.subscribe(),
        }
    }
}

async fn probe(
    target: &str,
    seconds: f64,
    policy: &Policy,
    app: &App,
    collector: &Collector,
    timing: &mut Timing,
) -> Sample {
    if policy.blocked() {
        return Sample::error(DENIED);
    }
    let pool = match (collector.id, &collector.owner) {
        (1, _) => &app.pools.initial,
        (_, None) => &app.pools.shared,
        _ => &app.pools.personal,
    };
    let ip = match target.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            let start = Instant::now();
            let _owner = match &collector.owner {
                Some(limit) => Some(limit.dns.acquire().await.unwrap()),
                None => None,
            };
            timing.dns_wait = Some(start.elapsed().as_secs_f64());
            let start = Instant::now();
            let dns_timeout = if collector.owner.is_some() {
                seconds.min(5.)
            } else {
                seconds
            };
            let answer = app
                .cache
                .lookup(target, dns_timeout, pool.dns.clone())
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
    let wait = Instant::now();
    let _owner = match &collector.owner {
        Some(limit) => Some(limit.probes.acquire().await.unwrap()),
        None => None,
    };
    let _slot = pool.probes.acquire().await.unwrap();
    timing.probe_wait = Some(wait.elapsed().as_secs_f64());
    if !matches!(collector.lifetime.has_changed(), Ok(false)) {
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

    fn snapshot(self, g: &Graph, now: f64, stale: f64, paused: bool) -> Result<(Value, Value)> {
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
                    !paused
                        && n.enabled
                        && observed
                            .get(&(n.id.clone(), t.clone()))
                            .is_none_or(|ts| *ts == Some(s.checked_at))
                });
                let state = match sample {
                    None if paused || !n.enabled => "paused",
                    None => "unknown",
                    Some(s) if now - s.checked_at > stale => "stale",
                    Some(s) => &s.status,
                };
                states.push(state);
                items.push(json!({"target":t,"status":state,"checked_at":sample.map(|s|s.checked_at),"rtt_ms":sample.and_then(|s|s.rtt_ms),"detail":sample.map_or("",|s|s.detail.as_str())}));
            }
            let state = if paused { "paused" } else { status(n, &states) };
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
    pub requested: BTreeSet<u64>,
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
    down_ticks: HashMap<String, Instant>,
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
    pub fn state(
        &self,
        id: i64,
        now: f64,
        known: bool,
        version: Option<&str>,
        access: (i64, i64),
    ) -> Result<Value> {
        let state = &self.maps[&id];
        let g = &state.graph;
        let m = &state.monitor;
        let gap = m.stale(&g.settings);
        let map = self.map(id);
        let stale: i64 = map.db.query_row(
            "SELECT count(*) FROM probes WHERE map_id=? AND checked_at<?",
            (map.id, now - gap),
            |r| r.get(0),
        )?;
        let token = format!(
            "{:x}-{:x}-{:x}-{:x}-{:x}-{}-{}",
            state.serial, g.revision, m.changes, stale, access.0, access.1, m.clock_error as u8
        );
        let mail_enabled = id == 1 && self.mail.enabled;
        let ready = mail_enabled && !g.settings.netwatch_recipient.is_empty();
        let mut out = json!({"revision":g.revision,"monitor":m,"server_time":now,"stale_after":gap,"state_version":token,"password_change":false,"netwatch_ready":ready});
        if !known || version != Some(&token) {
            let (nodes, counts) = map.snapshot(g, now, gap, self.paused.contains_key(&id))?;
            out["nodes"] = nodes;
            out["counts"] = counts;
            out["history_since"] = json!(map.since()?);
            out["netwatch_mail"] = json!(mail_enabled);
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

    fn current(&mut self, id: i64, serial: u64) -> Result<&mut Runtime> {
        self.maps
            .get_mut(&id)
            .filter(|m| m.serial == serial)
            .ok_or_else(|| anyhow::anyhow!("Сборщик карты остановлен"))
    }
}
impl Runtime {
    // Reject the entire in-flight batch after an edit, even if a target was removed and added back.
    pub fn flush(
        &mut self,
        map: Map,
        clock: fn() -> f64,
        revision: i64,
        batch: &mut [(String, Sample)],
    ) -> Result<bool> {
        if self.graph.revision != revision {
            return Ok(false);
        }
        self.monitor.index(&self.graph);
        let gap = self.monitor.stale(&self.graph.settings);
        for (_, s) in batch.iter_mut() {
            s.checked_at = self.tick(clock);
            if s.status == "local_error" {
                self.monitor.ping_error = true;
                s.status = "error".into();
            }
        }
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
        map: Map,
        clock: fn() -> f64,
        mail: &crate::netwatch::MailState,
        revision: i64,
        samples: HashMap<String, Sample>,
        phases: Value,
    ) -> Result<()> {
        if self.graph.revision != revision {
            return Ok(());
        }
        let started = Instant::now();
        let now = self.tick(clock);
        let m = &mut self.monitor;
        let duration = Monitor::age(m.started).unwrap_or_default();
        let gap = m
            .stale(&self.graph.settings)
            .max(duration * 2. + self.graph.settings.timeout);
        m.polling = false;
        m.changes += 1;
        let tx = map.db.unchecked_transaction()?;
        let mut watch = crate::netwatch::Round {
            map,
            gap,
            zone: mail.zone,
            groups: Default::default(),
            threshold: (map.id == 1
                && mail.enabled
                && !self.graph.settings.netwatch_recipient.is_empty()
                && !m.clock_error)
                .then_some(self.graph.settings.netwatch_minutes),
        };
        let mut down_ticks = HashMap::new();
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
            if map.id == 1 && n.watched() {
                let elapsed = m
                    .down_ticks
                    .get(&n.id)
                    .map(|t| started.duration_since(*t).as_secs_f64());
                watch.observe(n, status, ts, elapsed, m.clock_error)?;
                if status == "down" {
                    down_ticks.insert(n.id.clone(), started);
                }
            }
        }
        if map.id == 1 {
            watch.group()?;
        }
        if now >= m.next_prune {
            let deleted = map.prune_stats(now)?;
            if map.id == 1 {
                tx.execute("DELETE FROM netwatch_delivery_events WHERE delivered_at<?1
                OR (delivered_at IS NULL AND queued_at<?1 AND message_id NOT IN (SELECT message_id FROM netwatch_outbox))",[now-30.*86400.])?;
            }
            m.next_prune = now + if deleted >= 2000 { 60. } else { 3600. };
        }
        tx.commit()?;
        m.down_ticks = down_ticks;
        m.finished = Some(Instant::now());
        m.last_completed = Some(now);
        m.duration = duration;
        m.completed_round = m.round_number;
        if m.requested.remove(&m.round_number) {
            m.manual_completions.insert(m.round_number, now);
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

async fn round(app: &App, collector: &Collector) -> Result<f64> {
    let (id, serial) = (collector.id, collector.serial);
    ensure!(!app.guarded()?, "Проверка новой версии");
    let (revision, settings, targets, policy, check_ping) = app
        .work(move |c| {
            let clock = c.clock;
            let core = c.current(id, serial)?;
            let now = core.now(clock());
            let m = &mut core.monitor;
            m.round_number += 1;
            m.requested.retain(|number| *number >= m.round_number);
            m.started = Some(Instant::now());
            m.progress = m.started;
            m.last_progress = Some(now);
            m.round_started = Some(now);
            m.changes += 1;
            m.polling = true;
            let check_ping = id == 1
                && core.policy.unrestricted()
                && (m.last_completed.is_none() || m.ping_error);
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
                check_ping,
            ))
        })
        .await?;
    let started = Instant::now();
    let policy = Arc::new(policy);
    let secs = settings.timeout;
    if check_ping
        && ping(std::net::Ipv4Addr::LOCALHOST.into(), secs)
            .await
            .status
            != "up"
    {
        app.work(move |c| {
            let m = &mut c.current(id, serial)?.monitor;
            m.polling = false;
            m.ping_error = true;
            m.changes += 1;
            Ok(())
        })
        .await?;
        return Ok(settings.interval);
    }
    let jobs = stream::iter(targets)
        .map(|t| {
            let policy = policy.clone();
            let app = app.clone();
            async move {
                let wait = started.elapsed().as_secs_f64();
                let mut timing = Timing::default();
                let result = probe(&t, secs, &policy, &app, collector, &mut timing).await;
                (t, result, wait, timing)
            }
        })
        .buffer_unordered(settings.concurrency.min(if id == 1 { 48 } else { 4 }))
        .fuse();
    tokio::pin!(jobs);
    let mut samples = HashMap::new();
    let mut timings: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    while let Some(first) = jobs.next().await {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let mut done = vec![first];
        while done.len() < 50 {
            match tokio::time::timeout_at(deadline, jobs.next()).await {
                Ok(Some(item)) => done.push(item),
                _ => break,
            }
        }
        ensure!(!app.guarded()?, "Проверка новой версии");
        let mut batch = Vec::with_capacity(done.len());
        for (target, sample, wait, timing) in done {
            timings.entry("worker_wait").or_default().push(wait);
            if let Some(d) = timing.dns_wait {
                timings.entry("dns_wait").or_default().push(d);
            }
            if let Some(d) = timing.probe_wait {
                timings.entry("probe_wait").or_default().push(d);
            }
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
            .work(move |c| {
                c.current(id, serial)?;
                let map = Map {
                    db: &c.store.db,
                    id,
                };
                Ok(c.maps
                    .get_mut(&id)
                    .unwrap()
                    .flush(map, c.clock, revision, &mut batch)?
                    .then_some(batch))
            })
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
    app.work(move |c| {
        c.current(id, serial)?;
        if id == 1 {
            c.store.optimize((c.clock)())?;
        }
        let map = Map {
            db: &c.store.db,
            id,
        };
        c.maps.get_mut(&id).unwrap().finish(
            map,
            c.clock,
            &c.mail,
            revision,
            samples,
            Value::Object(phases),
        )
    })
    .await?;
    if id == 1 {
        app.mail_wake.notify_one();
    }
    Ok(settings.interval)
}
async fn run(app: App, collector: Collector) {
    let mut stop = collector.lifetime.clone();
    let (id, serial) = (collector.id, collector.serial);
    loop {
        let start = Instant::now();
        let result = tokio::select! {
            biased;
            _=stop.changed()=>return,
            result=round(&app,&collector)=>result,
        };
        let delay = match result {
            Ok(interval) => (interval - start.elapsed().as_secs_f64()).max(1.),
            Err(err) => {
                if stop.has_changed().is_err() {
                    return;
                }
                eprintln!("Collector {id} failed: {err:#}");
                let _ = app
                    .work(move |c| {
                        let monitor = &mut c.current(id, serial)?.monitor;
                        monitor.last_error = "Ошибка сборщика. Проверьте журнал сервиса.".into();
                        monitor.polling = false;
                        monitor.changes += 1;
                        Ok(())
                    })
                    .await;
                5.
            }
        };
        tokio::select! {
            _=stop.changed()=>return,
            _=collector.wake.notified()=>{},
            _=tokio::time::sleep(Duration::from_secs_f64(delay))=>{},
        }
    }
}

pub async fn collect(app: App) {
    let mut tasks = JoinSet::new();
    let mut owners: HashMap<i64, Arc<Pool>> = HashMap::new();
    loop {
        let next = app
            .work(move |core| {
                owners.retain(|id, _| core.maps.values().any(|m| m.owner == Some(*id)));
                let mut start = Vec::new();
                for (&id, state) in &core.maps {
                    if state.monitor.running && state.lifetime.receiver_count() == 0 {
                        let pool = state.owner.map(|key| {
                            owners
                                .entry(key)
                                .or_insert_with(|| Arc::new(Pool::new(4, 1)))
                                .clone()
                        });
                        start.push(Collector::new(id, state, pool));
                    }
                }
                Ok((owners, start))
            })
            .await;
        let Ok((active, start)) = next else {
            return;
        };
        owners = active;
        for collector in start {
            tasks.spawn(run(app.clone(), collector));
        }
        tokio::select! {
            _=app.wake.notified()=>{},
            ended=tasks.join_next(),if !tasks.is_empty()=>{
                if let Some(Err(e))=ended {eprintln!("Collector exited: {e}");}
            }
        }
        while tasks.try_join_next().is_some() {}
    }
}

#[cfg(test)]
pub async fn initial_round(app: &App) -> Result<f64> {
    let collector = Collector::new(1, &app.core.lock().unwrap().maps[&1], None);
    round(app, &collector).await
}
