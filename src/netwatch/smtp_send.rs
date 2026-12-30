//! Stdin/stdout contract of netmap.smtp_send. No credentials in argv or error text.
use super::{Delivery, MAIL_BATCH, Mailer, Outgoing, SMTP_DEADLINE, SmtpSettings};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::json;
use std::io::{self, Write};

#[derive(Deserialize)]
struct Batch {
    #[serde(flatten)]
    settings: SmtpSettings,
    recipient: String,
    messages: Vec<(String, String, String)>,
}

fn deliver() -> Result<Delivery> {
    let Batch {
        settings,
        recipient,
        messages,
    } = serde_json::from_reader(io::stdin().lock())?;
    ensure!(
        (1..=MAIL_BATCH).contains(&messages.len()),
        "Invalid batch size"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let mailer = Mailer::new(settings)?;
        let send = async {
            let mut session = None;
            for (id, subject, body) in messages {
                let message = Outgoing {
                    id,
                    recipient: recipient.clone(),
                    subject,
                    body,
                    attempts: 0,
                };
                let result = mailer.send(&mut session, message).await;
                if result != Delivery::Accepted {
                    return Ok(result);
                }
                // The caller must see a successful prefix even if a later send times out.
                let mut out = io::stdout().lock();
                out.write_all(b"{\"sent\":true}\n")?;
                out.flush()?;
            }
            if let Some(mut conn) = session {
                let _ = conn.quit().await;
            }
            Ok(Delivery::Accepted)
        };
        tokio::time::timeout(SMTP_DEADLINE, send)
            .await
            .unwrap_or(Ok(Delivery::TimedOut))
    });
    runtime.shutdown_background();
    result
}

pub fn run() -> Result<()> {
    let (error, code) = match deliver() {
        Ok(Delivery::Accepted) => return Ok(()),
        Ok(Delivery::TimedOut) => ("TimeoutError", None),
        Ok(Delivery::SmtpError(code)) => ("SMTPError", code),
        Ok(Delivery::Rejected) | Err(_) => ("ValueError", None),
    };
    eprintln!("{}", json!({"error":error,"code":code}));
    std::process::exit(1)
}
