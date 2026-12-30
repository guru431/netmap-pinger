mod access;
mod accounts;
mod admin;
mod api;
mod auth;
mod diagnostics;
mod enrich;
#[cfg(feature = "fixtures")]
mod fixtures;
mod friendly;
mod history;
mod icmp;
mod import;
mod map_backup;
mod migrations;
mod model;
mod monitor;
mod netwatch;
mod rehearse;
#[cfg(any(target_os = "linux", test))]
mod release;
mod runtime;
mod statistics;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
#[cfg(test)]
use model::Graph;
#[cfg(test)]
use monitor::Policy;
use runtime::Core;
use std::{
    env,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use store::{Map, Store};
use tokio::sync::{Notify, Semaphore};

#[derive(clap::Subcommand)]
enum Command {
    /// Serve synthetic browser data on an ephemeral loopback port until stdin closes.
    #[cfg(feature = "fixtures")]
    Fixture {
        #[arg(value_enum)]
        scene: fixtures::Scene,
    },
    /// Transfer one map, including its history and probe statistics.
    MapBackup(map_backup::Command),
    /// Enrich a map from local inventory, labels and comments.
    Enrich(enrich::Command),
    /// Match inventory addresses using an offline DNS snapshot.
    Inventory(enrich::Inventory),
    /// Assign channel labels from SmokePing targets.
    Labels(enrich::Labels),
    /// Fill address comments from the inventory.
    Comments(enrich::Comments),
    /// Process one Netwatch SMTP worker request on stdin and acknowledge each accepted message.
    SmtpSend,
    /// Install this binary from a pinned Git commit or rehearse a restore (Linux/systemd).
    #[cfg(target_os = "linux")]
    Release(Box<release::Options>),
    /// Validate migration and compare measurements on a disposable database copy.
    Rehearse {
        #[arg(long)]
        db: PathBuf,
    },
}

#[derive(Parser)]
#[command(about = "Netmap Pinger", args_conflicts_with_subcommands = true)]
#[command(group(clap::ArgGroup::new("destination").args(["db","output_json"])))]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    accounts_cli: auth::Cli,
    /// Use the private Unix listener passed by systemd behind an HTTPS proxy.
    #[arg(long, conflicts_with_all = ["host", "port"])]
    fd: Option<i32>,
    /// URL prefix stripped by the HTTPS proxy (for example /netmap).
    #[arg(long, requires = "fd", default_value = "")]
    root_path: String,
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 55474)]
    port: u16,
    /// Database file for the server and administrator (NETMAP_DB or var/netmap-rust.sqlite).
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

#[derive(Clone)]
struct App {
    #[cfg(feature = "fixtures")]
    fixture: bool,
    auth: Arc<auth::Auth>,
    proxy: bool,
    root_path: Arc<str>,
    watch: Option<Arc<PathBuf>>,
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
    pools: Arc<monitor::Pools>,
    cache: Arc<monitor::DnsCache>,
    diagnostics: Arc<diagnostics::Limits>,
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
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
        let core = Core::new(
            store,
            running,
            netwatch::MailState::new(mailer.is_some(), zone),
        )?;
        Ok(Self {
            #[cfg(feature = "fixtures")]
            fixture: false,
            auth: Arc::new(auth::Auth::new(core.accounts)),
            proxy: false,
            root_path: "".into(),
            watch: None,
            core: Arc::new(Mutex::new(core)),
            mailer,
            mail_wake: Arc::new(Notify::new()),
            test_mail: Arc::new(Semaphore::new(1)),
            generation: format!("{:032x}", u128::from_le_bytes(random)).into(),
            hosts: Arc::new(vec!["127.0.0.1".into(), "localhost".into(), "[::1]".into()]),
            zone,
            guard,
            wake: Arc::new(Notify::new()),
            dns: Arc::new(Semaphore::new(3)),
            pools: Arc::default(),
            cache: Arc::default(),
            diagnostics: Arc::default(),
            history: Arc::new(Semaphore::new(3)),
        })
    }
    fn with_core<T>(&self, f: impl FnOnce(&mut Core) -> Result<T>) -> Result<T> {
        let mut state = self
            .core
            .lock()
            .map_err(|_| anyhow::anyhow!("Database unavailable"))?;
        state.check_writer()?;
        f(&mut state)
    }

    async fn work<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Core) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let app = self.clone();
        tokio::task::spawn_blocking(move || app.with_core(f)).await?
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(command) = args.command {
        return match command {
            #[cfg(feature = "fixtures")]
            Command::Fixture { scene } => fixtures::serve(scene),
            Command::MapBackup(cmd) => cmd.run(),
            Command::Enrich(cmd) => cmd.run(),
            Command::Inventory(cmd) => cmd.run(),
            Command::Labels(cmd) => cmd.run(),
            Command::Comments(cmd) => cmd.run(),
            Command::SmtpSend => netwatch::smtp_send::run(),
            #[cfg(target_os = "linux")]
            Command::Release(opts) => opts.execute(),
            Command::Rehearse { db } => rehearse::run(&db),
        };
    }
    if let Some(bundle) = args.import_friendly {
        return import::convert_file(&bundle, args.db.as_deref(), args.output_json.as_deref());
    }
    let db = args
        .db
        .clone()
        .or_else(|| {
            env::var_os("NETMAP_DB")
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("var/netmap-rust.sqlite"));
    if args.accounts_cli.run(&db)? {
        return Ok(());
    }
    if let Some(path) = args.backup {
        return store::backup(&db, &path);
    }
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(serve(args, db));
    // A timed-out operating system resolver may still be running in a blocking thread.
    runtime.shutdown_timeout(Duration::from_secs(2));
    result
}

fn valid_root_path(path: &str) -> bool {
    path.is_empty()
        || (path.starts_with('/')
            && path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
            && !path.split('/').any(|p| p == ".." || p == "."))
}

fn valid_hosts(names: &[String]) -> bool {
    !names.is_empty()
        && names.iter().all(|s| {
            !s.contains(['*', '@'])
                && s.parse::<axum::http::uri::Authority>()
                    .is_ok_and(|a| a.host() == s)
        })
}

async fn serve(args: Args, db: PathBuf) -> Result<()> {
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
    let socket = listener(args.fd, host, args.port).await?;
    ensure!(valid_root_path(&args.root_path), "Некорректный --root-path");
    let zone = env::var("NETMAP_TIMEZONE")
        .unwrap_or_else(|_| "Europe/Moscow".into())
        .parse()
        .context("NETMAP_TIMEZONE")?;
    let history_days = env::var("NETMAP_HISTORY_RETENTION_DAYS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u32>()
        .context("NETMAP_HISTORY_RETENTION_DAYS")?;
    let audit_days = env::var("NETMAP_AUDIT_RETENTION_DAYS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u32>()
        .context("NETMAP_AUDIT_RETENTION_DAYS")?;
    let mailer = if args.no_monitor {
        None
    } else {
        netwatch::Mailer::from_env()?
    };
    let store = if args.fd.is_some() {
        Store::open_service(&db)?
    } else {
        Store::open(&db)?
    };
    let mut app = App::new(store, &db, !args.no_monitor, zone, mailer)?;
    app.proxy = args.fd.is_some();
    ensure!(
        app.proxy || !app.auth.password_change(),
        "NETMAP_PASSWORD_FILE требует приватного сокета за HTTPS и Apache Basic Auth"
    );
    app.root_path = args.root_path.trim_end_matches('/').into();
    app.watch = env::var_os("NETMAP_WATCH_INDEX")
        .filter(|p| !p.is_empty())
        .map(|p| Arc::new(p.into()));
    if app.proxy {
        let hosts = env::var("NETMAP_HOSTS").context("Для прокси задайте NETMAP_HOSTS")?;
        let names = hosts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        ensure!(valid_hosts(&names), "Укажите допустимые имена NETMAP_HOSTS");
        app.hosts = Arc::new(names);
        ensure!(
            app.core.lock().unwrap().accounts || app.auth.password_change(),
            "Для прокси включите NETMAP_ACCOUNTS=1 или настройте legacy Basic Auth"
        );
    } else if let Ok(allowed) = env::var("NETMAP_HOSTS") {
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
    let task = (!args.no_monitor).then(|| tokio::spawn(monitor::collect(app.clone())));
    let retention = (!args.no_monitor && (history_days > 0 || audit_days > 0))
        .then(|| tokio::spawn(runtime::prune(app.clone(), history_days, audit_days)));
    let stop = Arc::new(Notify::new());
    let delivery = app
        .mailer
        .clone()
        .map(|m| tokio::spawn(netwatch::worker(app.clone(), m, stop.clone())));
    let router = api::router(app);
    let draining = Arc::new(Notify::new());
    let close = draining.clone().notified_owned();
    let serving = async {
        match socket {
            Listener::Tcp(listener) => {
                println!("http://{}/", listener.local_addr()?);
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .with_graceful_shutdown(close)
                .await
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                axum::serve(listener, router)
                    .with_graceful_shutdown(close)
                    .await
            }
        }
    };
    tokio::pin!(serving);
    let result = tokio::select! {
        result = &mut serving => result,
        _ = shutdown() => {
            draining.notify_one();
            tokio::time::timeout(Duration::from_secs(10), serving).await.unwrap_or_else(|_| {
                eprintln!("Netmap: closing remaining requests after 10 seconds");
                Ok(())
            })
        }
    };
    for task in [task, retention].into_iter().flatten() {
        task.abort();
        let _ = task.await;
    }
    if let Some(mut delivery) = delivery {
        stop.notify_one();
        match tokio::time::timeout(Duration::from_secs(30), &mut delivery).await {
            Ok(done) => done?,
            Err(_) => {
                delivery.abort();
                eprintln!("Netwatch: shutdown timed out, undelivered messages remain queued");
            }
        }
    }
    result?;
    Ok(())
}

enum Listener {
    Tcp(tokio::net::TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

async fn listener(fd: Option<i32>, host: IpAddr, port: u16) -> Result<Listener> {
    match fd {
        None => Ok(Listener::Tcp(
            tokio::net::TcpListener::bind((host, port)).await?,
        )),
        #[cfg(unix)]
        Some(3) => {
            let socket = listenfd::ListenFd::from_env()
                .take_unix_listener(0)?
                .context("systemd не передал Unix-сокет")?;
            socket.set_nonblocking(true)?;
            Ok(Listener::Unix(tokio::net::UnixListener::from_std(socket)?))
        }
        Some(_) => bail!("Поддерживается --fd 3 от systemd на Unix"),
    }
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _=term.recv()=>{}, _=tokio::signal::ctrl_c()=>{} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
