//! Exercise the compiled server with real local sockets and synthetic data.
use anyhow::Result;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{fs, io, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, ChildStdout, Command},
    time::timeout,
};

const BINARY: &str = env!("CARGO_BIN_EXE_netmap-pinger");

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.kill_on_drop(true).stdin(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("NETMAP_") || key.starts_with("LISTEN_") {
            cmd.env_remove(name);
        }
    }
    cmd
}

async fn smtp_worker(batch: &Value) -> Result<Child> {
    let mut child = command(BINARY)
        .arg("smtp-send")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    input.write_all(&serde_json::to_vec(batch)?).await?;
    Ok(child)
}

async fn smtp_fixture(listener: TcpListener, stdout: ChildStdout) -> io::Result<Vec<String>> {
    let mut receipts = BufReader::new(stdout).lines();
    let (client, _) = listener.accept().await?;
    let (read, mut write) = client.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut messages = Vec::new();
    write.write_all(b"220 fixture.invalid ESMTP\r\n").await?;
    while let Some(line) = lines.next_line().await? {
        match line.as_str() {
            "DATA" => {
                write.write_all(b"354 Ready\r\n").await?;
                let mut data = String::new();
                loop {
                    let line = lines.next_line().await?.expect("incomplete SMTP DATA");
                    if line == "." {
                        break;
                    }
                    data.push_str(&line);
                    data.push_str("\r\n");
                }
                messages.push(data);
                if messages.len() == 2 {
                    // The first acknowledgement must be flushed before the second outcome.
                    assert_eq!(
                        receipts.next_line().await?.as_deref(),
                        Some(r#"{"sent":true}"#)
                    );
                    write.write_all(b"554 private fixture response\r\n").await?;
                    continue;
                }
            }
            "QUIT" => {
                write.write_all(b"221 Bye\r\n").await?;
                break;
            }
            _ => {}
        }
        write.write_all(b"250 OK\r\n").await?;
    }
    assert!(receipts.next_line().await?.is_none());
    Ok(messages)
}

#[tokio::test]
#[ignore = "starts the SMTP worker and a loopback SMTP receiver"]
async fn smtp_acknowledges_only_the_accepted_prefix() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let batch = json!({
            "local": true, "host": "127.0.0.1", "port": listener.local_addr()?.port(),
            "sender": "sender@example.invalid", "recipient": "recipient@example.invalid",
            "password": "synthetic",
            "messages": (1..=3).map(|i| json!([format!("<{i}@netmap.invalid>"), "Test", "Sample"])).collect::<Vec<_>>(),
        });
        let mut child = smtp_worker(&batch).await?;
        let fixture = smtp_fixture(listener, child.stdout.take().unwrap());
        let (output, messages) = tokio::try_join!(child.wait_with_output(), fixture)?;
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr)?,
            json!({"code": 554, "error": "SMTPError"})
        );
        assert_eq!(messages.len(), 2);
        for (i, message) in messages.iter().enumerate() {
            assert!(message.contains("To: recipient@example.invalid"));
            assert!(message.to_ascii_lowercase().contains("mime-version: 1.0"));
            assert!(message.contains(&format!("<{}@netmap.invalid>", i + 1)));
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "starts SMTP worker processes with invalid synthetic input"]
async fn smtp_rejects_invalid_batches_without_disclosing_fields_or_connecting() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        for (host, count) in [("localhost", 0), ("localhost", 11), ("127.0.0.2", 1)] {
            let batch = json!({
                "local":true,"host":host,"port":listener.local_addr()?.port(),
                "sender":"sender@example.invalid","recipient":"recipient@example.invalid",
                "password":"fixture-only-secret",
                "messages":vec![["<test@netmap.invalid>","Test","Private fixture"];count]
            });
            let output = smtp_worker(&batch).await?.wait_with_output().await?;
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr)?,
                json!({"code":null,"error":"ValueError"})
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    })
    .await?
}

async fn provision(configured: &Path, explicit: Option<&Path>) -> Result<()> {
    let dir = configured.parent().unwrap();
    let htpasswd = dir.join("fixture.htpasswd");
    fs::write(
        &htpasswd,
        "admin:$2y$04$0/rX4azWX2JJhuEAFgmc2ejZYkv2Cugy194fsDXhQ9ruTpUfbiN86\n",
    )?;
    let mut admin = command(BINARY);
    admin
        .current_dir(dir)
        .env("NETMAP_DB", configured)
        .args(["--create-admin", "--from-htpasswd"])
        .arg(htpasswd);
    if let Some(db) = explicit {
        admin.arg("--db").arg(db);
    }
    let output = timeout(Duration::from_secs(5), admin.output()).await??;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(explicit.unwrap_or(configured).is_file() && !dir.join("var").exists());
    Ok(())
}

#[tokio::test]
#[ignore = "runs the CLI on two temporary account databases and a single-map archive"]
async fn damaged_restore_rolls_back_owner_history_and_audit() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source.sqlite");
        let dest = dir.path().join("destination.sqlite");
        let archive = dir.path().join("map.sqlite");
        provision(&source, None).await?;
        provision(&source, Some(&dest)).await?;
        let key = "::ffff:192.0.2.1";
        {
            let db = Connection::open(&source)?;
            let graph = json!({"revision":1,"name":"Сеть","settings":{"netwatch_recipient":"sender@example.invalid"},
                "nodes":[{"id":"a","name":"A","x":0,"y":0,"addresses":[key]}]});
            db.execute("UPDATE topology SET revision=1,body=? WHERE id=1", [serde_json::to_vec(&graph)?])?;
            db.execute("INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
                        VALUES ('a','A',?,'up',100,110,120)", [key])?;
        }
        let mut export = command(BINARY);
        export
            .args(["map-backup", "export", "--db"])
            .arg(&source)
            .args(["--map-id", "1", "--output"])
            .arg(&archive);
        assert!(export.status().await?.success());
        {
            let db = Connection::open(&archive)?;
            db.execute_batch("UPDATE map_data SET graph=CAST(graph AS BLOB);
                              INSERT INTO history_detail VALUES(999,105,'orphan')")?;
        }
        let mut verify = command(BINARY);
        verify.args(["map-backup", "verify", "--input"]).arg(&archive);
        let mut restore = command(BINARY);
        restore
            .args(["map-backup", "--db"]).arg(&dest)
            .args(["restore", "--input"]).arg(&archive)
            .args(["--owner", "admin"]);
        for cmd in [&mut verify, &mut restore] {
            let result = cmd.output().await?;
            assert!(!result.status.success());
            assert!(String::from_utf8(result.stderr)?.contains("Invalid history detail reference"));
        }
        {
            let db = Connection::open(&dest)?;
            let count: usize = db.query_row("SELECT count(*) FROM topology", [], |row| row.get(0))?;
            assert_eq!(count, 1);
            for table in ["history", "map_owners", "map_archives", "personal_usage", "admin_audit"] {
                assert!(!db.prepare(&format!("SELECT 1 FROM {table}"))?.exists([])?, "{table}");
            }
        }
        Connection::open(&archive)?.execute("DELETE FROM history_detail WHERE history_id=999", [])?;
        let report = verify.output().await?;
        assert!(report.status.success());
        assert_eq!(serde_json::from_slice::<Value>(&report.stdout)?["name"], "Сеть");
        assert!(restore.output().await?.status.success());
        let db = Connection::open(&dest)?;
        let (body, target): (String, String) = db.query_row(
            "SELECT t.body,h.target FROM topology t JOIN map_archives a ON t.id=a.map_id
             JOIN history h ON h.map_id=t.id JOIN map_owners o ON o.map_id=t.id
             JOIN admin_audit u ON u.map_id=t.id WHERE u.action='restore_map_backup'",
            [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let graph: Value = serde_json::from_str(&body)?;
        assert_eq!(graph["settings"]["netwatch_recipient"], "");
        assert_eq!(graph["nodes"][0]["addresses"], json!([key]));
        assert_eq!(target, key);
        Ok(())
    }).await?
}

#[tokio::test]
#[ignore = "rehearses a malformed temporary database"]
async fn rehearsal_failure_keeps_private_values_and_source_bytes_intact() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("fixture.sqlite");
    provision(&source, None).await?;
    Connection::open(&source)?.execute(
        "INSERT INTO topology_backups(map_id,revision,created_at,body) VALUES(1,0,1200,?)",
        [r#"{"nodes":["private-fixture"]}"#],
    )?;
    let original = fs::read(&source)?;
    let result = timeout(
        Duration::from_secs(10),
        command(BINARY)
            .args(["rehearse", "--db"])
            .arg(&source)
            .output(),
    )
    .await??;
    assert!(!result.status.success() && result.stdout.is_empty());
    let error = String::from_utf8(result.stderr)?;
    assert!(
        error.contains("topology snapshot") && !error.contains("private-fixture"),
        "{error}"
    );
    assert!(original == fs::read(&source)?);
    Ok(())
}

#[cfg(target_os = "linux")]
mod systemd {
    use super::*;
    use anyhow::{Context, bail};
    use rustix::process::{Pid, Signal, kill_process};
    use tokio::{io::AsyncReadExt, net::UnixStream, time::sleep};

    const HOST: &str = "netmap.example.invalid";
    const PROXY: &str = "X-Forwarded-Proto: https\r\nX-Forwarded-For: 192.0.2.2\r\n\
        X-Forwarded-Prefix: /forged\r\nX-Netmap-Request: 1\r\nContent-Type: application/json\r\n";

    async fn request(
        socket: &Path,
        route: &str,
        status: u16,
        headers: &str,
        body: &str,
    ) -> Result<(Option<String>, Vec<u8>)> {
        let method = if body.is_empty() { "GET" } else { "POST" };
        let request = format!(
            "{method} {route} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\
             {headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut bytes = Vec::new();
        timeout(Duration::from_secs(5), async {
            // A socket path can exist between bind and listen. Retry only the connection.
            let mut stream = loop {
                match UnixStream::connect(socket).await {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        sleep(Duration::from_millis(25)).await;
                    }
                    result => break result?,
                }
            };
            stream.write_all(request.as_bytes()).await?;
            stream.read_to_end(&mut bytes).await
        })
        .await
        .with_context(|| format!("timeout requesting {route}"))??;
        let mut fields = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut fields);
        let httparse::Status::Complete(offset) = response.parse(&bytes)? else {
            bail!("incomplete HTTP response for {route}");
        };
        assert_eq!(response.code, Some(status), "{route}");
        let cookie = response
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| String::from_utf8(h.value.to_vec()))
            .transpose()?;
        Ok((cookie, bytes.split_off(offset)))
    }

    async fn check_access(socket: &Path, guard: &Path) -> Result<()> {
        let https = format!("{PROXY}Origin: https://{HOST}\r\n");
        let http = format!("{PROXY}Origin: http://{HOST}\r\n");
        let login = r#"{"username":"admin","password":"synthetic-user"}"#;
        request(socket, "/api/health", 503, "", "").await?;
        request(socket, "/api/state", 403, "", "").await?;
        request(socket, "/api/metrics", 403, &https, "").await?;
        request(socket, "/api/login", 503, &https, login).await?;
        fs::remove_file(guard)?;
        request(socket, "/api/login", 403, &http, login).await?;
        let (cookie, _) = request(socket, "/api/login", 200, &https, login).await?;
        let cookie = cookie.context("missing session cookie")?;
        let mut fields = cookie.split("; ");
        let session = fields.next().unwrap();
        let token = session.strip_prefix("__Secure-netmap_session=").unwrap();
        assert!(!token.is_empty() && !token.contains(char::is_whitespace));
        let fields: Vec<_> = fields.collect();
        for attribute in ["Secure", "HttpOnly", "Path=/netmap/"] {
            assert!(fields.contains(&attribute), "missing {attribute}");
        }
        let headers = format!("{https}Cookie: {session}\r\n");
        let (_, body) = request(socket, "/api/state", 200, &headers, "").await?;
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?["account"]["admin"],
            true
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires systemd-socket-activate and a local Unix socket"]
    async fn deployment_guard_origin_and_secure_cookie_scope() -> Result<()> {
        timeout(Duration::from_secs(30), async {
            let dir = tempfile::tempdir()?;
            let db = dir.path().join("fixture.sqlite");
            let guard = dir.path().join("fixture.sqlite.deploying");
            let socket = dir.path().join("site.sock");
            provision(&db, None).await?;
            fs::write(&guard, "")?;
            let mut server = command("systemd-socket-activate")
                .arg("--listen")
                .arg(&socket)
                .arg(format!("--setenv=NETMAP_HOSTS={HOST}"))
                .args([
                    "--setenv=NETMAP_ACCOUNTS=1",
                    "--setenv=NETMAP_METRICS=1",
                    "--",
                    BINARY,
                ])
                .arg("--db")
                .arg(&db)
                .args(["--fd", "3", "--root-path", "/netmap", "--no-monitor"])
                .spawn()?;
            tokio::select! {
                result = check_access(&socket, &guard) => result?,
                status = server.wait() => bail!("server stopped during verification: {}", status?),
            }
            let pid = Pid::from_raw(server.id().unwrap() as i32).unwrap();
            kill_process(pid, Signal::TERM)?;
            assert!(
                timeout(Duration::from_secs(5), server.wait())
                    .await??
                    .success()
            );
            Ok(())
        })
        .await?
    }
}
