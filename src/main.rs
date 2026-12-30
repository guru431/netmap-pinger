mod access;
mod accounts;
mod admin;
mod api;
mod auth;
mod diagnostics;
mod enrich;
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
    time::{SystemTime, UNIX_EPOCH},
};
use store::{Map, Store};
use tokio::sync::{Notify, Semaphore};

#[derive(clap::Subcommand)]
enum Command {
    /// Transfer one map, including its history and probe statistics.
    #[command(subcommand)]
    MapBackup(map_backup::Command),
    /// Enrich a map from local inventory, labels and comments.
    Enrich(enrich::Command),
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

#[derive(Clone)]
struct App {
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
        let core = Core::new(
            store,
            running,
            netwatch::MailState::new(mailer.is_some(), zone),
        )?;
        Ok(Self {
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

fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(command) = args.command {
        return match command {
            Command::MapBackup(cmd) => cmd.run(),
            Command::Enrich(cmd) => cmd.run(),
            Command::Rehearse { db } => rehearse::run(&db),
        };
    }
    if let Some(bundle) = args.import_friendly {
        return import::convert_file(&bundle, args.db.as_deref(), args.output_json.as_deref());
    }
    let db = args
        .db
        .clone()
        .unwrap_or_else(|| PathBuf::from("var/netmap-rust.sqlite"));
    if args.accounts_cli.run(&db)? {
        return Ok(());
    }
    if let Some(path) = args.backup {
        return store::backup(&db, &path);
    }
    serve(args, db)
}

#[tokio::main]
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
    ensure!(
        args.root_path.is_empty()
            || (args.root_path.starts_with('/')
                && args
                    .root_path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
                && !args.root_path.split('/').any(|p| p == ".." || p == ".")),
        "Некорректный --root-path"
    );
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
    let mut app = App::new(Store::open(&db)?, &db, !args.no_monitor, zone, mailer)?;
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
        ensure!(
            !names.is_empty()
                && names.iter().all(|s| !s.contains('*')
                    && !s.contains('@')
                    && s.parse::<axum::http::uri::Authority>().is_ok()),
            "Укажите допустимые имена NETMAP_HOSTS"
        );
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
    match socket {
        Listener::Tcp(listener) => {
            println!("http://{}/", listener.local_addr()?);
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown())
                .await?;
        }
        #[cfg(unix)]
        Listener::Unix(listener) => {
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown())
                .await?;
        }
    }
    for task in [task, retention].into_iter().flatten() {
        task.abort();
        let _ = task.await;
    }
    if let Some(delivery) = delivery {
        stop.notify_one();
        delivery.await?;
    }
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
