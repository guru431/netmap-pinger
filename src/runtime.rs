//! The SQLite writer and the per-map state it protects.
use crate::{
    App, Map, Store, accounts, api,
    model::Graph,
    monitor::{Monitor, Policy},
    netwatch::MailState,
    store::has_table,
    wall,
};
use anyhow::{Result, ensure};
use rusqlite::OptionalExtension;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Notify, watch};

pub struct Runtime {
    pub graph: Graph,
    pub monitor: Monitor,
    pub policy: Policy,
    pub owner: Option<i64>,
    pub wake: Arc<Notify>,
    // Dropping the sender cancels the old collector, including any probes still in flight.
    pub lifetime: watch::Sender<()>,
    pub serial: u64,
    pub observed: f64,
    wall_high: f64,
}

impl Runtime {
    pub fn now(&mut self, t: f64) -> f64 {
        self.monitor.clock_error = t < self.wall_high;
        if self.monitor.clock_error {
            self.observed = self.observed.max(self.wall_high).next_up();
        } else {
            self.wall_high = t;
        }
        t.max(self.observed)
    }

    pub fn tick(&mut self, measured_at: f64) -> f64 {
        // A state request may read a later wall time between the probe and its batch write.
        // Only earlier observations constrain the timestamp of this measurement.
        self.observed = measured_at.max(self.observed.next_up());
        self.wall_high = self.wall_high.max(measured_at);
        self.observed
    }
}

pub struct Core {
    pub store: Store,
    pub maps: BTreeMap<i64, Runtime>,
    pub paused: HashMap<i64, &'static str>,
    pub mail: MailState,
    pub accounts: bool,
    pub clock: fn() -> f64,
    recent: VecDeque<i64>,
    running: bool,
    serial: u64,
    data_version: i64,
}

impl Core {
    pub fn new(mut store: Store, running: bool, mail: MailState) -> Result<Self> {
        let db = &store.db;
        let mode = std::env::var("NETMAP_ACCOUNTS").unwrap_or_default();
        ensure!(
            matches!(mode.as_str(), "" | "0" | "1"),
            "NETMAP_ACCOUNTS должен быть 0 или 1"
        );
        // Never allow anonymous access to a database populated by the accounts server.
        let accounts = mode == "1"
            || (has_table(db, "users")? && db.prepare("SELECT 1 FROM users LIMIT 1")?.exists([])?)
            || db
                .prepare("SELECT 1 FROM topology WHERE id<>1")?
                .exists([])?;
        ensure!(!running || mail.enabled || !db.prepare(
            "SELECT 1 FROM netwatch_outbox UNION ALL SELECT 1 FROM netwatch_outages WHERE announced=1 LIMIT 1"
        )?.exists([])?, "Netwatch ожидает отправки или восстановления. Настройте SMTP.");
        if accounts {
            accounts::init(&mut store.db)?;
        }
        let data_version = store
            .db
            .query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let mut core = Self {
            store,
            accounts,
            mail,
            running,
            data_version,
            clock: wall,
            serial: 0,
            maps: BTreeMap::new(),
            paused: HashMap::new(),
            recent: VecDeque::new(),
        };
        core.sync_maps()?;
        Ok(core)
    }

    pub fn map(&self, id: i64) -> Map<'_> {
        Map {
            db: &self.store.db,
            id,
        }
    }
    pub fn check_writer(&self) -> Result<()> {
        let current: i64 = self
            .store
            .db
            .query_row("PRAGMA data_version", [], |r| r.get(0))?;
        ensure!(
            current == self.data_version && self.maps.contains_key(&1),
            api::fail(503, "Базу изменил другой процесс. Перезапустите Netmap.")
        );
        Ok(())
    }

    fn load(&mut self, id: i64, running: bool) -> Result<()> {
        let db = &self.store.db;
        let map = Map { db, id };
        let policy = Policy::load(map)?;
        let owner = if self.accounts {
            db.query_row(
                "SELECT owner_id FROM map_owners WHERE map_id=?",
                [id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        if self
            .maps
            .get(&id)
            .is_some_and(|m| m.owner == owner && m.policy == policy)
        {
            return Ok(());
        }
        let graph = map.graph()?;
        let observed = map.latest()?.unwrap_or_default();
        let mut monitor = Monitor::default();
        monitor.running = running;
        self.serial += 1;
        self.maps.insert(
            id,
            Runtime {
                graph,
                monitor,
                policy,
                owner,
                observed,
                wall_high: observed,
                serial: self.serial,
                wake: Arc::default(),
                lifetime: watch::channel(()).0,
            },
        );
        Ok(())
    }

    pub fn sync_maps(&mut self) -> Result<()> {
        // A committed policy change must never leave a collector using stale permissions.
        if let Err(e) = self.refresh() {
            self.maps.clear();
            return Err(e);
        }
        Ok(())
    }
    fn refresh(&mut self) -> Result<()> {
        for id in self.recent.drain(..) {
            self.maps.remove(&id);
        }
        self.load(1, self.running)?;
        if self.accounts {
            self.paused = accounts::paused_maps(&self.store.db)?;
            self.maps.retain(|id, _| !self.paused.contains_key(id));
            for id in accounts::monitor_maps(&self.store.db)? {
                self.load(id, self.running)?;
            }
        }
        Ok(())
    }

    // Only accessible paused maps enter this cache. They never acquire a collector.
    pub fn select(&mut self, id: i64) -> Result<()> {
        if self.paused.contains_key(&id) {
            self.load(id, false)?;
            self.recent.retain(|&key| key != id);
            self.recent.push_back(id);
            if self.recent.len() > 8
                && let Some(key) = self.recent.pop_front()
            {
                self.maps.remove(&key);
            }
        }
        ensure!(
            self.maps.contains_key(&id),
            api::fail(503, "Карта пока недоступна")
        );
        Ok(())
    }
    pub fn now(&mut self, id: i64) -> f64 {
        self.maps
            .get_mut(&id)
            .expect("selected map")
            .now((self.clock)())
    }
}

async fn prune_once(app: &App, history: u32, audit: u32) -> Result<()> {
    if app.guarded()? {
        return Ok(());
    }
    let ids = app
        .work(move |c| {
            let now = c.now(1);
            let db = &c.store.db;
            if audit > 0 && has_table(db, "admin_audit")? {
                accounts::prune(db, now - f64::from(audit) * 86400.)?;
            }
            if history == 0 {
                return Ok(Vec::new());
            }
            let mut query = db.prepare("SELECT id FROM topology")?;
            Ok(query
                .query_map([], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?;
    for id in ids {
        if app.guarded()? {
            break;
        }
        app.work(move |c| {
            let now = c.now(1);
            let tx = c.store.db.unchecked_transaction()?;
            c.map(id).prune_history(now - f64::from(history) * 86400.)?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
    Ok(())
}

pub async fn prune(app: App, history: u32, audit: u32) {
    loop {
        if let Err(err) = prune_once(&app, history, audit).await {
            eprintln!("Retention: {err:#}");
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}
