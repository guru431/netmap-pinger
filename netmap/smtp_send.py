"""One isolated SMTP session, one line of acknowledgement per accepted message."""
from contextlib import suppress
from email.message import EmailMessage
from email.utils import formatdate
import json
import smtplib
import ssl
import sys


def send_messages(messages, *, recipient, host, port, sender, password, user=None, tls="starttls", local=False,
                  acknowledge=lambda: None):
    if local and host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Local SMTP relay must use loopback")
    if tls not in {"starttls", "ssl"} or not 1 <= len(messages) <= 10:
        raise ValueError("Invalid SMTP settings")
    if local and host == "localhost":
        host = "127.0.0.1"
    if not local and tls == "ssl":
        client = smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context())
    else:
        client = smtplib.SMTP(host, port, timeout=10)
    try:
        if not local:
            if tls == "starttls":
                client.starttls(context=ssl.create_default_context())
            client.login(user or sender, password)
        for message_id, subject, body in messages:
            message = EmailMessage()
            message["From"] = sender
            message["To"] = recipient
            message["Message-ID"] = message_id
            message["Subject"] = subject
            message["Date"] = formatdate(localtime=False)
            message.set_content(body)
            client.send_message(message)
            acknowledge()
        with suppress(OSError):
            client.quit()
    finally:
        client.close()


if __name__ == "__main__":
    try:
        send_messages(**json.load(sys.stdin), acknowledge=lambda: print('{"sent":true}', flush=True))
    except Exception as exc:
        code = getattr(exc, "smtp_code", None)
        if isinstance(exc, smtplib.SMTPRecipientsRefused) and exc.recipients:
            code = next(iter(exc.recipients.values()))[0]
        print(json.dumps({"error": type(exc).__name__, "code": code}), file=sys.stderr, flush=True)
        sys.exit(1)
