//! Install the running Rust binary, never a build script from the deployment repository.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod backup;
mod install;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(test)]
mod tests;

use crate::rehearse;
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(clap::Args)]
#[group(id = "Release")]
pub struct Options {
    /// Full commit ID on origin/main matching this executable's build inputs.
    #[arg(required_unless_present = "archive_only")]
    sha: Option<String>,
    #[arg(long, default_value = "/opt/netmap-pinger")]
    root: PathBuf,
    #[arg(long, default_value = "netmap-pinger.service")]
    service: String,
    #[arg(long, default_value = "/run/netmap-pinger.sock")]
    socket: PathBuf,
    #[arg(long, default_value = "netmap-pinger.socket")]
    socket_unit: String,
    /// Host header accepted by the service.
    #[arg(long, required_unless_present = "archive_only")]
    host: Option<String>,
    #[arg(long, default_value = "/var/lib/netmap-pinger/netmap.sqlite")]
    database: PathBuf,
    #[command(flatten)]
    backup: backup::Options,
    /// Upload pending snapshots only, without contacting systemd or Git.
    #[arg(long, requires = "backup_archive", conflicts_with_all = ["sha", "rehearse"])]
    archive_only: bool,
    #[arg(long, default_value_t = 60)]
    startup_timeout: u64,
    #[arg(long, default_value_t = 900)]
    first_cycle_timeout: u64,
    /// Check a complete SQLite snapshot with this release without stopping the service.
    #[arg(long, value_name = "BACKUP")]
    rehearse: Option<PathBuf>,
    /// Use the local origin/main ref without fetching.
    #[arg(long)]
    offline: bool,
    #[arg(long, default_value = "/etc/netmap-pinger/netmap-pinger.env")]
    env_file: PathBuf,
    /// Number of recent releases to keep in addition to protected versions (0 disables cleanup).
    #[arg(long, default_value_t = 0)]
    keep_releases: usize,
    #[arg(skip)]
    interrupted: Arc<AtomicBool>,
}

fn run(command: &mut Command, seconds: u64) -> Result<Vec<u8>> {
    let (status, data) = capture(command, seconds)?;
    ensure!(
        status.success(),
        "{} exited with {status}",
        command.get_program().to_string_lossy()
    );
    Ok(data)
}

fn capture(command: &mut Command, seconds: u64) -> Result<(ExitStatus, Vec<u8>)> {
    // Do not block on a full pipe or on descendants holding its write end open.
    let mut output = tempfile::tempfile()?;
    let name = command.get_program().to_string_lossy().into_owned();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .spawn()
        .with_context(|| format!("Cannot launch {name}"))?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= Duration::from_secs(seconds) {
            #[cfg(unix)]
            {
                use rustix::process::{Pid, Signal, kill_process_group};
                if let Some(pid) = Pid::from_raw(child.id() as i32) {
                    let _ = kill_process_group(pid, Signal::KILL);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            bail!("{name} timed out after {seconds}s");
        }
        thread::sleep(Duration::from_millis(20));
    };
    ensure!(
        output.metadata()?.len() <= 16 * 1024 * 1024,
        "{name} output too large"
    );
    output.rewind()?;
    let mut bytes = Vec::new();
    output.read_to_end(&mut bytes)?;
    Ok((status, bytes))
}

fn commit(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn check_inputs(tree: &[u8]) -> Result<()> {
    let inputs = include_str!(concat!(env!("OUT_DIR"), "/inputs"));
    let mut expected = inputs.split_terminator('\0').collect::<BTreeSet<_>>();
    for file in std::str::from_utf8(tree)?.split_terminator('\0') {
        let (info, path) = file.split_once('\t').context("Invalid Git tree")?;
        let oid = info
            .strip_prefix("100644 blob ")
            .or_else(|| info.strip_prefix("100755 blob "))
            .context("Only regular files are supported in the build tree")?;
        ensure!(
            expected.remove(format!("{oid} {path}").as_str()),
            "Binary does not match the Git release: {path}"
        );
    }
    ensure!(
        expected.is_empty(),
        "Binary contains inputs missing from the Git release"
    );
    Ok(())
}

fn changed(schema: &Value) -> Result<bool> {
    let content = &schema["contents"];
    for key in ["before", "after"] {
        ensure!(
            schema[key]
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                && content[key].is_object(),
            "Invalid release preflight report"
        );
    }
    Ok(content["differences"] != json!([]) || content["before"] != content["after"])
}

// Record both schema and data from the private copy before handing it to the
// service account. A schema hash alone cannot identify the maps in a snapshot.
fn preflight_input(path: &Path) -> Result<(String, Value)> {
    backup::with_database(path, |db| {
        Ok((rehearse::schema(db)?, rehearse::contents(db)?))
    })
}

fn preflight_output(bytes: &[u8], original: &(String, Value)) -> Result<Value> {
    let report: Value =
        serde_json::from_slice(bytes).context("Invalid release preflight report")?;
    ensure!(
        report["before"] == original.0,
        "Candidate checked a different schema"
    );
    ensure!(
        report["contents"]["before"] == original.1,
        "Candidate checked different maps or measurements"
    );
    Ok(report)
}

#[derive(Default)]
struct Progress {
    last: Option<(Value, Duration)>,
}

impl Progress {
    fn complete(&mut self, health: &Value, elapsed: Duration, startup: Duration) -> Result<bool> {
        let status = health["status"]
            .as_str()
            .unwrap_or("no valid health response");
        if health["ready"] == true {
            if health["last_completed"].is_number() {
                return Ok(true);
            }
            let token = health.get("progress").unwrap_or(&health["last_progress"]);
            if self
                .last
                .as_ref()
                .is_none_or(|(old, _)| !token.is_null() && old != token)
            {
                self.last = Some((token.clone(), elapsed));
            }
        } else if matches!(status, "ping_error" | "clock_error")
            || (status == "stalled" && self.last.is_some())
        {
            bail!("Collector failed first cycle: {status}");
        }
        if let Some((_, last)) = self.last.as_ref() {
            ensure!(
                elapsed.saturating_sub(*last) < startup,
                "Collector stopped reporting progress: {status}"
            );
        } else {
            ensure!(elapsed < startup, "Collector did not start: {status}");
        }
        Ok(false)
    }
}

fn save_report(dir: &Path, sha: &str, report: &mut Value) -> Result<()> {
    report["release"] = json!(sha);
    let mut output = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut output, report)?;
    writeln!(output)?;
    output.as_file().sync_all()?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let target = dir.join(format!("netmap-release-{timestamp}.json"));
    output.persist_noclobber(&target)?;
    println!("Release report: {}", target.display());
    Ok(())
}

fn service_command(data: &str, current: &Path, database: &Path) -> Result<()> {
    let binary = current.join("netmap-pinger");
    let field = |key| {
        data.split_once(key)
            .and_then(|(_, tail)| tail.split_once(';'))
            .map(|(value, _)| value.trim())
    };
    ensure!(
        data.matches("argv[]=").count() == 1 && field("path=").map(Path::new) == Some(&binary),
        "Service must use current/netmap-pinger"
    );
    let args = field("argv[]=")
        .and_then(shlex::split)
        .context("Could not parse ExecStart")?;
    let parsed = crate::Args::try_parse_from(args)
        .map_err(|_| anyhow::anyhow!("Invalid service arguments"))?;
    ensure!(
        parsed.fd == Some(3)
            && crate::valid_root_path(&parsed.root_path)
            && !parsed.no_monitor
            && parsed.backup.is_none()
            && parsed.import_friendly.is_none()
            && parsed.command.is_none(),
        "Expected a monitored service using --fd 3"
    );
    ensure!(
        parsed
            .db
            .as_deref()
            .is_some_and(|db| db.is_absolute() && db == database),
        "The service must name the same absolute SQLite path in ExecStart --db"
    );
    Ok(())
}

fn check_config(text: &str, host: &str) -> Result<()> {
    let mut values = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        if key.trim().starts_with("NETMAP_") {
            values.insert(key.trim(), value.trim().trim_matches(['\'', '"']));
        }
    }
    if let Some(raw) = values.get("NETMAP_HOSTS") {
        let names = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        ensure!(crate::valid_hosts(&names), "Invalid NETMAP_HOSTS");
        let authority = host.parse::<axum::http::uri::Authority>()?;
        ensure!(
            names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(authority.host())),
            "--host is not permitted by NETMAP_HOSTS"
        );
    }
    let get = |key, default| values.get(key).copied().unwrap_or(default);
    ensure!(
        get("NETMAP_SMTP_PORT", "587")
            .parse::<u16>()
            .is_ok_and(|v| v > 0),
        "Invalid NETMAP_SMTP_PORT"
    );
    ensure!(
        matches!(get("NETMAP_SMTP_TLS", "starttls"), "ssl" | "starttls"),
        "Invalid NETMAP_SMTP_TLS"
    );
    if get("NETMAP_SMTP_LOCAL", "") == "1" {
        ensure!(
            matches!(
                get("NETMAP_SMTP_HOST", ""),
                "localhost" | "127.0.0.1" | "::1"
            ),
            "Invalid local relay"
        );
    }
    if let Some(sender) = values.get("NETMAP_SMTP_SENDER")
        && !get("NETMAP_SMTP_HOST", "").is_empty()
    {
        ensure!(
            sender.parse::<lettre::message::Mailbox>().is_ok(),
            "Invalid NETMAP_SMTP_SENDER"
        );
    }
    for key in [
        "NETMAP_HISTORY_RETENTION_DAYS",
        "NETMAP_AUDIT_RETENTION_DAYS",
    ] {
        ensure!(get(key, "0").parse::<u32>().is_ok(), "Invalid {key}");
    }
    ensure!(
        matches!(get("NETMAP_ACCOUNTS", "1"), "0" | "1"),
        "Invalid NETMAP_ACCOUNTS"
    );
    ensure!(
        get("NETMAP_TIMEZONE", "Europe/Moscow")
            .parse::<chrono_tz::Tz>()
            .is_ok(),
        "Invalid NETMAP_TIMEZONE"
    );
    Ok(())
}

fn response(bytes: &[u8], health: bool) -> Result<&[u8]> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut http = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(offset) = http.parse(bytes)? else {
        bail!("Incomplete HTTP headers");
    };
    ensure!(
        http.code == Some(200) || health && http.code == Some(503),
        "Unexpected HTTP response from the service"
    );
    let body = &bytes[offset..];
    for field in http.headers.iter() {
        if field.name.eq_ignore_ascii_case("Content-Length") {
            ensure!(
                std::str::from_utf8(field.value)?.parse::<usize>()? == body.len(),
                "Incomplete HTTP response"
            );
        }
        ensure!(
            !field.name.eq_ignore_ascii_case("Transfer-Encoding"),
            "Unexpected transfer encoding"
        );
    }
    Ok(body)
}
