use crate::{
    App,
    api::{bad, fail},
    model::{Iperf, ports},
    monitor::{DENIED, Sample, UNRESOLVED, resolve},
};
use anyhow::{Result, ensure};
use axum::{
    body::Body,
    response::{IntoResponse, Response},
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    process::Stdio,
    sync::LazyLock,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::mpsc,
    time::timeout,
};

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(0x08000000);
        for (key, _) in std::env::vars_os() {
            if key
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("NETMAP_")
            {
                cmd.env_remove(key);
            }
        }
    }
    #[cfg(unix)]
    cmd.env_clear()
        .env("PATH", "/bin:/usr/bin:/usr/local/bin")
        .env("LC_ALL", "C");
    cmd
}
fn decode(bytes: &[u8]) -> String {
    if cfg!(windows) && std::str::from_utf8(bytes).is_err() {
        encoding_rs::IBM866.decode(bytes).0.into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn ping_command(ip: IpAddr, count: &str, secs: f64) -> Command {
    let mut cmd = command(if cfg!(windows) { "ping.exe" } else { "ping" });
    if cfg!(windows) {
        cmd.args(["-n", count, "-w", &(secs * 1000.).ceil().to_string()]);
    } else {
        cmd.args(["-n", "-c", count, "-W", &secs.ceil().to_string(), "--"]);
    }
    cmd.arg(ip.to_string());
    cmd
}
fn parse_ping(code: Option<i32>, text: &str, secs: f64) -> Sample {
    static RTT: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?i)([=<])\s*([0-9.,]+)\s*(?:ms|мс)\b").unwrap());
    if code == Some(0)
        && let Some(m) = RTT.captures(text)
        && let Ok(v) = m[2].replace(',', ".").parse::<f64>()
        && v.is_finite()
    {
        if &m[1] == "<" {
            return Sample::new("up", Some(v / 2.), "");
        }
        if v <= secs * 1000. {
            return Sample::new("up", Some(v), "");
        }
    }
    if matches!(code, Some(0 | 1)) {
        Sample::new("down", None, "Нет ответа ICMP")
    } else {
        Sample::new("local_error", None, "Ошибка ping")
    }
}
pub async fn ping(ip: IpAddr, secs: f64) -> Sample {
    match timeout(
        Duration::from_secs_f64(secs + 1.),
        ping_command(ip, "1", secs).output(),
    )
    .await
    {
        Ok(Ok(out)) => parse_ping(out.status.code(), &decode(&out.stdout), secs),
        Ok(Err(_)) => Sample::new("local_error", None, "Не удалось запустить ping на сервере"),
        Err(_) => Sample::error("Превышено время проверки ICMP/DNS"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    node_id: String,
    target: String,
    command: String,
    ports: Option<Vec<u16>>,
    options: Option<serde_json::Map<String, Value>>,
}
enum Job {
    Tcp(Vec<u16>),
    Process(Command),
}
type Sender = mpsc::Sender<String>;
async fn send(tx: &Sender, v: Value) -> io::Result<()> {
    tx.send(format!("{v}\n"))
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}
async fn output(mut reader: impl tokio::io::AsyncBufRead + Unpin, tx: &Sender) -> io::Result<()> {
    let mut data = vec![];
    while reader.read_until(b'\n', &mut data).await? > 0 {
        send(
            tx,
            json!({"type":"line","text":decode(&data).trim_end_matches(['\r','\n'])}),
        )
        .await?;
        data.clear();
    }
    Ok(())
}
async fn execute(job: Job, tx: &Sender, ip: IpAddr) -> io::Result<()> {
    match job {
        Job::Tcp(ports) => {
            let mut opened = 0;
            for &port in &ports {
                let status = match timeout(
                    Duration::from_millis(2500),
                    tokio::net::TcpStream::connect(SocketAddr::new(ip, port)),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        opened += 1;
                        "open"
                    }
                    Err(_) => "timeout",
                    Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => "refused",
                    _ => "error",
                };
                send(tx, json!({"type":"port","port":port,"status":status})).await?;
            }
            send(
                tx,
                json!({"type":"done","returncode":0,"open_ports":opened,"total_ports":ports.len()}),
            )
            .await
        }
        Job::Process(mut cmd) => {
            let mut child = cmd.spawn()?;
            let stdout = BufReader::new(child.stdout.take().unwrap());
            let stderr = BufReader::new(child.stderr.take().unwrap());
            tokio::try_join!(output(stdout, tx), output(stderr, tx))?;
            send(
                tx,
                json!({"type":"done","returncode":child.wait().await?.code()}),
            )
            .await
        }
    }
}

pub async fn diagnostic(app: App, body: &[u8]) -> Result<Response> {
    let req: Request = serde_json::from_slice(body).map_err(|_| bad())?;
    ensure!(req.command == "tcp" || req.ports.is_none(), bad());
    let iperf = matches!(req.command.as_str(), "iperf" | "iperf-reverse");
    ensure!(iperf || req.options.is_none(), bad());
    let busy = || fail(429, "Лимит диагностики. Повторите позже.");
    let permit = app
        .diagnostics
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let target = req.target.clone();
    let node = req.node_id.clone();
    let secs = app
        .work(move |c| {
            ensure!(
                c.graph
                    .nodes
                    .iter()
                    .any(|n| n.id == node && n.addresses.contains(&target)),
                fail(404, "Адрес не найден у выбранного узла")
            );
            ensure!(!c.policy.blocked(), fail(403, DENIED));
            ensure!(
                c.last_diagnostic
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(1)),
                fail(429, "Лимит диагностики. Повторите позже.")
            );
            c.last_diagnostic = Some(Instant::now());
            Ok(c.graph.settings.timeout.min(5.))
        })
        .await?;
    let ip = resolve(&req.target, secs, app.dns.clone())
        .await
        .ok_or_else(|| fail(422, UNRESOLVED))?;
    let target = req.target;
    let node = req.node_id;
    let (n, settings) = app
        .work(move |c| {
            ensure!(c.policy.permits(ip), fail(403, DENIED));
            let n = c
                .graph
                .nodes
                .iter()
                .find(|n| n.id == node && n.addresses.contains(&target))
                .ok_or_else(|| fail(404, "Адрес не найден у выбранного узла"))?;
            Ok((n.clone(), c.graph.settings.iperf.clone()))
        })
        .await?;
    let mut start = json!({"type":"start","command":req.command,"target":ip});
    let mut deadline = 45;
    let job = match req.command.as_str() {
        "ping" => Job::Process(ping_command(ip, "10", 1.)),
        "trace" => {
            let mut cmd = if cfg!(windows) {
                let mut c = command("tracert.exe");
                c.args(["-d", "-h", "20", "-w", "1000"]);
                c
            } else {
                let mut c = command("stdbuf");
                c.args([
                    "-oL",
                    "traceroute",
                    "-n",
                    "-m",
                    "20",
                    "-q",
                    "1",
                    "-w",
                    "1",
                    "--",
                ]);
                c
            };
            cmd.arg(ip.to_string());
            Job::Process(cmd)
        }
        "tcp" => {
            let mut p = req.ports.unwrap_or(n.tcp_ports);
            ports(&mut p).map_err(|_| bad())?;
            ensure!(!p.is_empty(), bad());
            Job::Tcp(p)
        }
        "iperf" | "iperf-reverse" => {
            let mut v = json!(settings);
            v.as_object_mut()
                .unwrap()
                .extend(req.options.unwrap_or_default());
            let s: Iperf = serde_json::from_value(v).map_err(|_| bad())?;
            s.validate().map_err(|_| bad())?;
            let rate = if s.bandwidth_mbps == 0. {
                0
            } else {
                ((s.bandwidth_mbps * 1e6 / s.streams as f64) as u64).max(1)
            };
            let mut cmd = command("iperf3");
            cmd.args([
                "-c",
                &ip.to_string(),
                "-p",
                &n.iperf_port.to_string(),
                "-P",
                &s.streams.to_string(),
                "-t",
                &s.duration.to_string(),
                "-b",
                &rate.to_string(),
                "-f",
                "m",
                "--forceflush",
                "--connect-timeout",
                "5000",
            ]);
            if s.protocol == "udp" {
                cmd.arg("-u");
            }
            if let Some(size) = s.block_size {
                cmd.arg("-l").arg(size.to_string());
            }
            if req.command == "iperf-reverse" {
                cmd.arg("-R");
            }
            start["port"] = json!(n.iperf_port);
            deadline = s.duration as u64 + 10;
            Job::Process(cmd)
        }
        _ => return Err(bad()),
    };
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _slot = permit;
        if send(&tx, start).await.is_err() {
            return;
        }
        let err = tokio::select! {
            _=tx.closed()=>return,
            result=timeout(Duration::from_secs(deadline),execute(job,&tx,ip))=>match result{
                Ok(Ok(()))=>return,
                Ok(Err(_))=>json!("Не удалось запустить команду на сервере."),
                Err(_)=>json!({"message":"Остановлено по лимиту {0} с","params":[deadline]})
            }
        };
        let _ = send(&tx, json!({"type":"error","text":err})).await;
    });
    let events = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|s| (Ok::<_, io::Error>(s), rx))
    });
    Ok((
        [
            ("content-type", "application/x-ndjson"),
            ("x-accel-buffering", "no"),
        ],
        Body::from_stream(events),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_rtt_from_unreachable() {
        assert_eq!(
            parse_ping(Some(0), "время<1мс TTL=128", 2.).rtt_ms,
            Some(0.5)
        );
        assert_eq!(parse_ping(Some(0), "time=1,25 ms", 2.).rtt_ms, Some(1.25));
        assert_eq!(
            parse_ping(Some(0), "Destination host unreachable", 2.).status,
            "down"
        );
        assert_eq!(parse_ping(Some(2), "", 2.).status, "local_error");
    }
}
