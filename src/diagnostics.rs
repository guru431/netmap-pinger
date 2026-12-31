use crate::{
    App,
    access::Access,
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
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    process::Stdio,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{Child, Command},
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
#[cfg(windows)]
fn oem_text(bytes: &[u8], code_page: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    let len = i32::try_from(bytes.len()).ok()?;
    let mut wide = vec![0_u16; bytes.len()];
    // SAFETY: both slices have exactly len elements and do not overlap.
    // A positive return value counts UTF-16 units written to wide.
    let count =
        unsafe { MultiByteToWideChar(code_page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), len) };
    (count > 0).then(|| String::from_utf16_lossy(&wide[..count as usize]))
}

fn decode(bytes: &[u8]) -> String {
    #[cfg(windows)]
    if !bytes.is_ascii()
        && let Some(s) = oem_text(bytes, windows_sys::Win32::Globalization::CP_OEMCP)
    {
        return s;
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn ping_command(ip: IpAddr, secs: f64) -> Command {
    let mut cmd = command(if cfg!(windows) { "ping.exe" } else { "ping" });
    if cfg!(windows) {
        cmd.args(["-n", "1", "-w", &(secs * 1000.).ceil().to_string()]);
    } else {
        cmd.args(["-n", "-c", "1", "-W", &secs.ceil().to_string(), "--"]);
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
async fn reap(running: &mut Option<Child>) {
    if let Some(child) = running
        && child.id().is_some()
    {
        let _ = child.kill().await;
    }
}

pub(super) async fn ping(ip: IpAddr, secs: f64, running: &mut Option<Child>) -> Sample {
    // Keep the child reachable by the caller if a manual check is cancelled.
    let result = timeout(Duration::from_secs_f64(secs + 1.), async {
        let child = running.insert(ping_command(ip, secs).spawn()?);
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (status, _, _) = tokio::try_join!(
            child.wait(),
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err)
        )?;
        let mut text = decode(&out);
        if !err.is_empty() {
            text.push('\n');
            text.push_str(&decode(&err));
        }
        Ok::<_, io::Error>(parse_ping(status.code(), &text, secs))
    })
    .await;
    reap(running).await;
    match result {
        Ok(Ok(sample)) => sample,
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
    // Explicit null means saved ports for TCP. Other commands forbid even a null field.
    #[serde(default, deserialize_with = "present")]
    ports: Option<Option<Vec<u16>>>,
    #[serde(default, deserialize_with = "present")]
    options: Option<serde_json::Map<String, Value>>,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

fn iperf_settings(options: serde_json::Map<String, Value>) -> Result<Iperf> {
    let settings: Iperf = serde_json::from_value(Value::Object(options)).map_err(|_| bad())?;
    if settings.protocol == "udp"
        && settings
            .block_size
            .is_some_and(|b| !(16..=65507).contains(&b))
    {
        return Err(fail(
            422,
            "Размер пакета UDP должен быть от 16 до 65507 байт",
        ));
    }
    settings.validate().map_err(|_| bad())?;
    Ok(settings)
}
enum Job {
    #[cfg(feature = "fixtures")]
    Synthetic,
    Ping(Arc<Reservation>),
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
    const LINE_LIMIT: u64 = 64 * 1024;
    let mut data = vec![];
    while (&mut reader)
        .take(LINE_LIMIT + 1)
        .read_until(b'\n', &mut data)
        .await?
        > 0
    {
        if data.len() as u64 > LINE_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        send(
            tx,
            json!({"type":"line","text":decode(&data).trim_end_matches(['\r','\n'])}),
        )
        .await?;
        data.clear();
    }
    Ok(())
}

const PING_COUNT: usize = 10;

async fn ping_summary(tx: &Sender, replies: &[f64]) -> io::Result<()> {
    let count = replies.len();
    let loss = 100 * (PING_COUNT - count) / PING_COUNT;
    let mut text = format!("ICMP {count}/{PING_COUNT}  loss={loss}%");
    if count > 0 {
        let min = replies.iter().copied().fold(f64::INFINITY, f64::min);
        let max = replies.iter().copied().fold(0., f64::max);
        let avg = replies.iter().sum::<f64>() / count as f64;
        text.push_str(&format!("  RTT min/avg/max={min:.3}/{avg:.3}/{max:.3} ms"));
    }
    send(tx, json!({"type":"line","text":text})).await?;
    send(
        tx,
        json!({"type":"done","returncode":i32::from(count == 0)}),
    )
    .await
}

async fn execute(job: Job, tx: &Sender, ip: IpAddr, running: &mut Option<Child>) -> io::Result<()> {
    match job {
        #[cfg(feature = "fixtures")]
        Job::Synthetic => {
            send(tx, json!({"type":"line","text":"synthetic reply"})).await?;
            send(tx, json!({"type":"done","returncode":0})).await
        }
        Job::Ping(permit) => {
            let ip = ip.to_canonical();
            let mut replies = Vec::with_capacity(PING_COUNT);
            for seq in 1..=PING_COUNT {
                let next = tokio::time::Instant::now() + Duration::from_secs(1);
                let sample = crate::icmp::echo(ip, 1., &permit, running).await;
                let result = match sample.rtt_ms {
                    Some(ms) => {
                        replies.push(ms);
                        format!("RTT={ms:.3} ms")
                    }
                    None if sample.status == "down" => "no reply".into(),
                    None => return send(tx, json!({"type":"error","text":sample.detail})).await,
                };
                let text = format!("{ip}  icmp_seq={seq}  {result}");
                send(tx, json!({"type":"line","text":text})).await?;
                if seq < PING_COUNT {
                    tokio::time::sleep_until(next).await;
                }
            }
            ping_summary(tx, &replies).await
        }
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
                    Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut => "timeout",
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
            let child = running.insert(cmd.spawn()?);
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

#[derive(Default)]
pub struct Limits {
    running: Mutex<Running>,
}
#[derive(Default)]
struct Running {
    checking: HashSet<i64>,
    active: HashMap<i64, bool>,
    last: HashMap<i64, Instant>,
}
pub struct Reservation {
    limits: Arc<Limits>,
    owner: i64,
    check: bool,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut running = self.limits.running.lock().unwrap();
        if self.check {
            running.checking.remove(&self.owner);
        } else {
            running.active.remove(&self.owner);
        }
    }
}
impl Limits {
    pub fn check(self: &Arc<Self>, owner: i64) -> Result<Reservation> {
        let mut running = self.running.lock().unwrap();
        ensure!(
            running.checking.len() < 3 && running.checking.insert(owner),
            fail(429, "Проверка адреса уже выполняется")
        );
        Ok(Reservation {
            limits: self.clone(),
            owner,
            check: true,
        })
    }

    fn reserve(self: &Arc<Self>, owner: i64, initial: bool) -> Result<Reservation> {
        let mut running = self.running.lock().unwrap();
        running
            .last
            .retain(|_, when| when.elapsed() < Duration::from_secs(1));
        ensure!(
            !running.last.contains_key(&owner)
                && !running.active.contains_key(&owner)
                && running.active.len() < 3
                && (initial || running.active.values().filter(|&&v| !v).count() < 2),
            fail(429, "Лимит диагностики. Повторите позже.")
        );
        running.active.insert(owner, initial);
        running.last.insert(owner, Instant::now());
        Ok(Reservation {
            limits: self.clone(),
            owner,
            check: false,
        })
    }
}
fn parse_request(body: &[u8]) -> Result<Request> {
    let mut req: Request = crate::model::parse_object(body).map_err(|_| bad())?;
    ensure!(
        (1..=100).contains(&req.node_id.chars().count())
            && (1..=253).contains(&req.target.chars().count()),
        bad()
    );
    ensure!(req.command == "tcp" || req.ports.is_none(), bad());
    let iperf = matches!(req.command.as_str(), "iperf" | "iperf-reverse");
    ensure!(
        iperf || matches!(req.command.as_str(), "ping" | "trace" | "tcp"),
        bad()
    );
    ensure!(iperf || req.options.is_none(), bad());
    if let Some(Some(ports_to_check)) = &mut req.ports {
        ports(ports_to_check).map_err(|_| bad())?;
    }
    if let Some(options) = &req.options {
        iperf_settings(options.clone())?;
    }
    Ok(req)
}

pub async fn diagnostic(app: App, access: Access, body: &[u8]) -> Result<Response> {
    let req = parse_request(body)?;
    #[cfg(feature = "fixtures")]
    if app.fixture {
        ensure!(
            req.command == "ping" && req.target == "192.0.2.1",
            fail(403, DENIED)
        );
    }
    let target = req.target.clone();
    let node = req.node_id.clone();
    let check = access.clone();
    let (scope, secs) = app
        .work(move |c| {
            let scope = check.resolve(c, "POST", "/api/diagnostics")?;
            let runtime = &c.maps[&scope.id];
            ensure!(
                runtime
                    .graph
                    .nodes
                    .iter()
                    .any(|n| n.id == node && n.addresses.contains(&target)),
                fail(404, "Адрес не найден у выбранного узла")
            );
            ensure!(!runtime.policy.blocked(), fail(403, DENIED));
            Ok((scope, runtime.graph.settings.timeout.min(5.)))
        })
        .await?;
    let permit = Arc::new(app.diagnostics.reserve(scope.actor(), scope.id == 1)?);
    let ip = resolve(&req.target, secs, app.dns.clone()).await;
    let target = req.target;
    let node = req.node_id;
    let (n, settings, ip) = app
        .work(move |c| {
            let scope = access.resolve(c, "POST", "/api/diagnostics")?;
            let runtime = &c.maps[&scope.id];
            let n = runtime
                .graph
                .nodes
                .iter()
                .find(|n| n.id == node && n.addresses.contains(&target))
                .ok_or_else(|| fail(404, "Адрес не найден у выбранного узла"))?;
            ensure!(!runtime.policy.blocked(), fail(403, DENIED));
            let ip = ip.ok_or_else(|| fail(422, UNRESOLVED))?;
            ensure!(runtime.policy.permits(ip), fail(403, DENIED));
            Ok((n.clone(), runtime.graph.settings.iperf.clone(), ip))
        })
        .await?;
    let mut start = json!({"type":"start","command":req.command,"target":ip});
    let mut deadline = 45;
    let job = match req.command.as_str() {
        #[cfg(feature = "fixtures")]
        "ping" if app.fixture => Job::Synthetic,
        "ping" => Job::Ping(permit.clone()),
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
            let p = req.ports.flatten().unwrap_or(n.tcp_ports);
            ensure!(!p.is_empty(), fail(422, "Укажите хотя бы один TCP-порт"));
            Job::Tcp(p)
        }
        "iperf" | "iperf-reverse" => {
            let Value::Object(mut v) = json!(settings) else {
                unreachable!()
            };
            v.extend(req.options.unwrap_or_default());
            let s = iperf_settings(v)?;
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
    let failure = if matches!(req.command.as_str(), "iperf" | "iperf-reverse") {
        "Не удалось запустить iperf3. Проверьте установку на сервере мониторинга."
    } else {
        "Не удалось запустить команду на сервере. Проверьте установку ping/traceroute/coreutils."
    };
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _slot = permit;
        if send(&tx, start).await.is_err() {
            return;
        }
        let mut running = None;
        let err = tokio::select! {
            _=tx.closed()=>None,
            result=timeout(Duration::from_secs(deadline),execute(job,&tx,ip,&mut running))=>match result{
                Ok(Ok(()))=>return,
                Ok(Err(_))=>Some(json!(failure)),
                Err(_)=>Some(json!({"message":"Остановлено по лимиту {0} с","params":[deadline]}))
            }
        };
        // Keep the reservation until the child is reaped, including after a disconnect.
        reap(&mut running).await;
        if let Some(err) = err {
            // A stalled reader may have filled the entire queue. Never let the
            // final error keep a reaped process's reservation indefinitely.
            let _ = tx.try_send(format!("{}\n", json!({"type":"error","text":err})));
        }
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

    #[tokio::test]
    async fn manual_ping_reports_loss_without_including_it_in_rtt() -> Result<()> {
        let (tx, mut rx) = mpsc::channel(2);
        for (replies, summary, code) in [
            (
                &[4., 1., 1.][..],
                "ICMP 3/10  loss=70%  RTT min/avg/max=1.000/2.000/4.000 ms",
                0,
            ),
            (&[][..], "ICMP 0/10  loss=100%", 1),
        ] {
            ping_summary(&tx, replies).await?;
            let line: Value = serde_json::from_str(&rx.try_recv()?)?;
            let done: Value = serde_json::from_str(&rx.try_recv()?)?;
            assert_eq!(line, json!({"type":"line","text":summary}));
            assert_eq!(done, json!({"type":"done","returncode":code}));
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "sends ten ICMP echoes to loopback"]
    async fn manual_ping_stream_does_not_change_map_measurements() -> Result<()> {
        use crate::{Store, tests::request};
        use std::path::Path;

        let path = Path::new(":memory:");
        let app = App::new(Store::open(path)?, path, false, chrono_tz::UTC, None)?;
        app.core.lock().unwrap().clock = || 1200.;
        let graph = json!({"nodes":[{"id":"local","name":"Fixture","x":0,"y":0,"addresses":["127.0.0.1"]}]});
        let saved = request(&app, "PUT", "/api/map", graph, Some(&app.generation)).await;
        assert_eq!(saved.0, 200);
        let access = Access {
            headers: Default::default(),
            requested: Some(1),
        };
        let body = br#"{"node_id":"local","command":"ping","target":"127.0.0.1"}"#;
        let response = diagnostic(app.clone(), access, body).await?;
        assert_eq!(response.headers()["content-type"], "application/x-ndjson");
        let bytes = timeout(
            Duration::from_secs(25),
            axum::body::to_bytes(response.into_body(), 8192),
        )
        .await??;
        let events: Vec<Value> = serde_json::Deserializer::from_slice(&bytes)
            .into_iter()
            .collect::<Result<_, _>>()?;
        assert_eq!(events.len(), 13);
        assert_eq!(events[0]["type"], "start");
        for (i, event) in events[1..=10].iter().enumerate() {
            assert_eq!(event["type"], "line");
            let prefix = format!("127.0.0.1  icmp_seq={}  RTT=", i + 1);
            assert!(event["text"].as_str().unwrap().starts_with(&prefix));
        }
        assert!(events[11]["text"].as_str().unwrap().contains("loss=0%"));
        assert_eq!(events[12], json!({"type":"done","returncode":0}));
        let state = request(&app, "GET", "/api/state", Value::Null, None)
            .await
            .2;
        assert_eq!(state["nodes"]["local"]["addresses"][0]["status"], "unknown");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_diagnostics_follow_the_oem_code_page() {
        assert_eq!(
            oem_text(b"\x8e\xe2\xa2\xa5\xe2", 866).as_deref(),
            Some("Ответ")
        );
        assert_eq!(oem_text(b"R\x82ponse", 850).as_deref(), Some("Réponse"));
        assert_eq!(oem_text("時間".as_bytes(), 65001).as_deref(), Some("時間"));
    }

    #[test]
    fn command_fields_and_saved_protocol_are_validated_before_launch() -> Result<()> {
        let parse = |command: &str, field: &str, value: Value| {
            let mut request = json!({"command":command,"node_id":"fixture","target":"192.0.2.1"});
            request[field] = value;
            parse_request(request.to_string().as_bytes())
        };
        assert!(parse("tcp", "ports", Value::Null)?.ports.unwrap().is_none());
        assert_eq!(
            parse("tcp", "ports", json!([80, 443, 80]))?.ports.flatten(),
            Some(vec![80, 443])
        );
        for (command, key, value) in [
            ("ping", "ports", Value::Null),
            ("tcp", "options", Value::Null),
            ("iperf", "options", Value::Null),
            ("iperf-reverse", "ports", json!([443])),
            ("iperf", "options", json!({"streams":true})),
            ("iperf", "options", json!({"args":["-s"]})),
            ("tcp", "ports", json!(["22"])),
        ] {
            assert!(parse(command, key, value).is_err());
        }
        let mut options = parse("iperf", "options", json!({"block_size":65508}))?
            .options
            .unwrap();
        options.insert("protocol".into(), json!("udp"));
        let err = iperf_settings(options).unwrap_err();
        assert!(err.to_string().contains("UDP"));
        Ok(())
    }

    #[tokio::test]
    async fn diagnostic_output_stops_at_the_line_limit_or_on_disconnect() -> Result<()> {
        let (tx, mut rx) = mpsc::channel(2);
        output(&b"first\r\nlast"[..], &tx).await?;
        assert_eq!(
            serde_json::from_str::<Value>(&rx.recv().await.unwrap())?["text"],
            "first"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&rx.recv().await.unwrap())?["text"],
            "last"
        );
        let long = vec![b'x'; 65_537];
        assert_eq!(
            output(&long[..], &tx).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(rx);
        assert_eq!(
            output(&b"line\n"[..], &tx).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        Ok(())
    }

    #[test]
    fn distinguishes_rtt_from_unreachable() {
        assert_eq!(
            parse_ping(Some(0), "время<1мс TTL=128", 2.).rtt_ms,
            Some(0.5)
        );
        assert_eq!(parse_ping(Some(0), "time=1,25 ms", 2.).rtt_ms, Some(1.25));
        assert_eq!(parse_ping(Some(0), "time=750 ms", 0.5).status, "down");
        assert_eq!(
            parse_ping(Some(0), "Destination host unreachable", 2.).status,
            "down"
        );
        assert_eq!(parse_ping(Some(2), "", 2.).status, "local_error");
    }
}
