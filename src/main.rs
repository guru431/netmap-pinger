mod api;
mod diagnostics;
mod friendly;
mod history;
mod icmp;
mod import;
mod model;
mod monitor;
mod netwatch;
mod statistics;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use model::Graph;
use monitor::{Monitor, Policy};
use std::{
    env,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use store::{Map, Store, has_table};
use tokio::sync::{Notify, Semaphore};

#[derive(Parser)]
#[command(about = "Netmap Pinger · local single-map server")]
#[command(group(clap::ArgGroup::new("destination").args(["db","output_json"])))]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 55474)]
    port: u16,
    /// Database file (default var/netmap-rust.sqlite for the server).
    #[arg(long, conflicts_with = "output_json")]
    db: Option<PathBuf>,
    /// Copy an existing database via SQLite Backup to a new file.
    #[arg(long, requires = "db", conflicts_with = "import_friendly")]
    backup: Option<PathBuf>,
    /// Import a prepared Friendly Pinger bundle into a new database or JSON file.
    #[arg(long, requires = "destination")]
    import_friendly: Option<PathBuf>,
    #[arg(long, requires = "import_friendly")]
    output_json: Option<PathBuf>,
    /// Disable scheduled measurements (manual diagnostics are still available).
    #[arg(long)]
    no_monitor: bool,
}

fn wall() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

struct Core {
    store: Store,
    graph: Graph,
    monitor: Monitor,
    mail: netwatch::MailState,
    policy: Policy,
    data_version: i64,
    history_days: u32,
    wall_high: f64,
    observed: f64,
    clock: fn() -> f64,
    last_diagnostic: Option<Instant>,
}

impl Core {
    fn new(store: Store, running: bool, mail: netwatch::MailState) -> Result<Self> {
        let db = &store.db;
        if has_table(db, "users")? && db.prepare("SELECT 1 FROM users LIMIT 1")?.exists([])? {
            bail!("Для базы с аккаунтами нужен сервер Python")
        }
        ensure!(
            !db.prepare("SELECT 1 FROM topology WHERE id<>1")?
                .exists([])?,
            "Поддерживается только исходная карта"
        );
        ensure!(mail.enabled || !db.prepare(
            "SELECT 1 FROM netwatch_outbox UNION ALL SELECT 1 FROM netwatch_outages WHERE announced=1 LIMIT 1"
        )?.exists([])?, "Netwatch ожидает отправки или восстановления. Настройте SMTP.");
        let map = Map { db, id: 1 };
        let graph = map.graph()?;
        let observed = map.latest()?.unwrap_or_default();
        let policy = Policy::load(map)?;
        let data_version = db.query_row("PRAGMA data_version", [], |row| row.get(0))?;
        let mut monitor = Monitor::default();
        monitor.running = running;
        Ok(Self {
            store,
            graph,
            policy,
            data_version,
            history_days: 0,
            wall_high: observed,
            monitor,
            mail,
            observed,
            clock: wall,
            last_diagnostic: None,
        })
    }
    fn map(&self) -> Map<'_> {
        Map {
            db: &self.store.db,
            id: 1,
        }
    }
    fn check_writer(&self) -> Result<()> {
        let current: i64 = self
            .store
            .db
            .query_row("PRAGMA data_version", [], |r| r.get(0))?;
        ensure!(
            current == self.data_version,
            api::fail(503, "Базу изменил другой процесс. Перезапустите Netmap.")
        );
        Ok(())
    }
    fn now(&mut self) -> f64 {
        let t = (self.clock)();
        self.monitor.clock_error = t < self.wall_high;
        self.wall_high = self.wall_high.max(t);
        t.max(self.observed)
    }
    fn tick(&mut self) -> f64 {
        self.observed = self.now().max(self.observed.next_up());
        self.observed
    }
}

#[derive(Clone)]
struct App {
    core: Arc<Mutex<Core>>,
    generation: Arc<str>,
    hosts: Arc<Vec<String>>,
    zone: chrono_tz::Tz,
    guard: Option<PathBuf>,
    wake: Arc<Notify>,
    mail_wake: Arc<Notify>,
    mailer: Option<Arc<netwatch::Mailer>>,
    test_mail: Arc<Semaphore>,
    dns: Arc<Semaphore>,
    collector_dns: Arc<Semaphore>,
    cache: Arc<monitor::DnsCache>,
    diagnostics: Arc<Semaphore>,
    history: Arc<Semaphore>,
}

impl App {
    fn guarded(&self) -> Result<bool> {
        Ok(self
            .guard
            .as_deref()
            .map(Path::try_exists)
            .transpose()?
            .unwrap_or(false))
    }
    fn new(
        store: Store,
        path: &Path,
        running: bool,
        zone: chrono_tz::Tz,
        mailer: Option<Arc<netwatch::Mailer>>,
    ) -> Result<Self> {
        let guard = (path != Path::new(":memory:")).then(|| {
            let mut filename = path.as_os_str().to_owned();
            filename.push(".deploying");
            PathBuf::from(filename)
        });
        ensure!(
            !guard
                .as_deref()
                .map(Path::try_exists)
                .transpose()?
                .unwrap_or(false),
            "Идёт проверка новой версии"
        );
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Self {
            core: Arc::new(Mutex::new(Core::new(
                store,
                running,
                netwatch::MailState::new(mailer.is_some(), zone),
            )?)),
            mailer,
            mail_wake: Arc::new(Notify::new()),
            test_mail: Arc::new(Semaphore::new(1)),
            generation: format!("{:032x}", u128::from_le_bytes(random)).into(),
            hosts: Arc::new(vec!["127.0.0.1".into(), "localhost".into(), "[::1]".into()]),
            zone,
            guard,
            wake: Arc::new(Notify::new()),
            dns: Arc::new(Semaphore::new(3)),
            collector_dns: Arc::new(Semaphore::new(3)),
            cache: Arc::default(),
            diagnostics: Arc::new(Semaphore::new(1)),
            history: Arc::new(Semaphore::new(3)),
        })
    }
    async fn work<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Core) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let core = self.core.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = core
                .lock()
                .map_err(|_| anyhow::anyhow!("Database unavailable"))?;
            state.check_writer()?;
            f(&mut state)
        })
        .await?
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(bundle) = args.import_friendly {
        return import::convert_file(&bundle, args.db.as_deref(), args.output_json.as_deref());
    }
    let db = args
        .db
        .unwrap_or_else(|| PathBuf::from("var/netmap-rust.sqlite"));
    if let Some(path) = args.backup {
        return store::backup(&db, &path);
    }
    let host: IpAddr = if args.host == "localhost" {
        "127.0.0.1"
    } else {
        &args.host
    }
    .parse()?;
    ensure!(
        matches!(
            host,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) | IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        ),
        "Разрешены только 127.0.0.1 и ::1"
    );
    for key in [
        "NETMAP_ACCOUNTS",
        "NETMAP_PASSWORD_FILE",
        "NETMAP_WATCH_INDEX",
        "NETMAP_AUDIT_RETENTION_DAYS",
    ] {
        if let Some(value) = env::var_os(key)
            && !value.is_empty()
            && value != "0"
        {
            bail!("{key} требует сервера Python")
        }
    }
    let zone = env::var("NETMAP_TIMEZONE")
        .unwrap_or_else(|_| "Europe/Moscow".into())
        .parse()
        .context("NETMAP_TIMEZONE")?;
    let history_days = env::var("NETMAP_HISTORY_RETENTION_DAYS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u32>()
        .context("NETMAP_HISTORY_RETENTION_DAYS")?;
    let listener = tokio::net::TcpListener::bind((host, args.port)).await?;
    let mailer = if args.no_monitor {
        None
    } else {
        netwatch::Mailer::from_env()?
    };
    let mut app = App::new(Store::open(&db)?, &db, !args.no_monitor, zone, mailer)?;
    if let Ok(allowed) = env::var("NETMAP_HOSTS") {
        Arc::make_mut(&mut app.hosts).retain(|host| {
            allowed
                .split(',')
                .any(|name| host.eq_ignore_ascii_case(name.trim()))
        });
        ensure!(
            !app.hosts.is_empty(),
            "NETMAP_HOSTS не содержит разрешённых локальных имён"
        );
    }
    app.work(move |c| {
        c.history_days = history_days;
        Ok(())
    })
    .await?;
    let task = (!args.no_monitor).then(|| tokio::spawn(monitor::collect(app.clone())));
    let stop = Arc::new(Notify::new());
    let delivery = app
        .mailer
        .clone()
        .map(|m| tokio::spawn(netwatch::worker(app.clone(), m, stop.clone())));
    println!("http://{}/", listener.local_addr()?);
    axum::serve(listener, api::router(app))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
    if let Some(delivery) = delivery {
        stop.notify_one();
        delivery.await?;
    }
    Ok(())
}
