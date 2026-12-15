"""Track confirmed node outages and deliver their email notifications in order."""
from __future__ import annotations

import asyncio
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import make_msgid
import json
import logging
import smtplib
import sqlite3
import ssl
import subprocess
import sys
import time

from .model import Graph, Node

RETRY_SECONDS = 60
SMTP_DEADLINE = 25
MAIL_SHUTDOWN_TIMEOUT = 30
MSK = timezone(timedelta(hours=3))
log = logging.getLogger(__name__)


def send_email(message_id: str, subject: str, body: str, *, recipient: str,
               host: str, port: int, sender: str, password: str):
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Message-ID"] = message_id
    message["Subject"] = subject
    message.set_content(body)
    client = smtplib.SMTP(host, port, timeout=10)
    try:
        client.starttls(context=ssl.create_default_context())
        client.login(sender, password)
        client.send_message(message)
    finally:
        client.close()


def send_bounded(message_id, subject, body, **settings):
    # The child can be stopped even when the OS resolver or TLS handshake hangs.
    payload = json.dumps(dict(settings, message_id=message_id, subject=subject, body=body))
    try:
        subprocess.run([sys.executable, "-m", "netmap.netwatch"], input=payload, text=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=SMTP_DEADLINE)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise OSError("SMTP delivery failed or exceeded its deadline") from exc


class Netwatch:
    def __init__(self, conn, clock=time.time):
        self.conn, self.clock = conn, clock
        self.queued = asyncio.Event()
        self.stopping = asyncio.Event()
        self.down_durations = {}
        self.delivery = {"status": "disabled", "last_delivered": None}
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_outages (
                node_id TEXT PRIMARY KEY, started_at REAL NOT NULL, last_down_at REAL NOT NULL,
                announced INTEGER NOT NULL DEFAULT 0, elapsed REAL
            )""")
        if "elapsed" not in {row[1] for row in conn.execute("PRAGMA table_info(netwatch_outages)")}:
            conn.execute("ALTER TABLE netwatch_outages ADD COLUMN elapsed REAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_outbox (
                id INTEGER PRIMARY KEY, message_id TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
                queued_at REAL
            )""")
        if "queued_at" not in {row[1] for row in conn.execute("PRAGMA table_info(netwatch_outbox)")}:
            conn.execute("ALTER TABLE netwatch_outbox ADD COLUMN queued_at REAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_delivery (
            id INTEGER PRIMARY KEY CHECK(id=1), last_delivered REAL NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_delivery_events (
            message_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, node_name TEXT NOT NULL,
            event TEXT NOT NULL, queued_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, delivered_at REAL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS netwatch_events_node ON netwatch_delivery_events(node_id, queued_at DESC)")
        previous = conn.execute("SELECT last_delivered FROM netwatch_delivery WHERE id=1").fetchone()
        if previous is not None:
            self.delivery["last_delivered"] = previous[0]

    @staticmethod
    def topology_actions(previous: Graph, current: Graph):
        tracked = {node.id: set(node.addresses) for node in current.nodes if node.netwatch_active}
        for node in previous.nodes:
            if not node.netwatch_active or tracked.get(node.id) == set(node.addresses):
                continue
            yield node, bool(tracked.get(node.id, set()).intersection(node.addresses))

    def topology_changed(self, previous: Graph, current: Graph):
        for node, retain_announced in self.topology_actions(previous, current):
            self.conn.execute("DELETE FROM netwatch_outages WHERE node_id=? AND (announced=0 OR ?=0)",
                              (node.id, retain_announced))
            self.down_durations.pop(node.id, None)

    def observe(self, node: Node, status: str, now: float, gap_after: float, *, threshold_minutes: int | None, tick=None, suppress_mail=False, clock_error=False):
        """Update the episode and outbox in the same transaction as the observation."""
        episode = self.conn.execute("SELECT * FROM netwatch_outages WHERE node_id=?", (node.id,)).fetchone()
        if episode is not None and now <= episode["last_down_at"]:
            return
        announced = episode is not None and episode["announced"]
        if status != "down":
            self.down_durations.pop(node.id, None)
            if announced and status in {"up", "partial"}:
                self.enqueue(node, episode["started_at"], now)
            elif episode is None or announced:
                return
            self.conn.execute("DELETE FROM netwatch_outages WHERE node_id=?", (node.id,))
            return

        started = episode["started_at"] if episode is not None else now
        elapsed = 0
        if not announced and episode is not None:
            wall_delta = now - episode["last_down_at"]
            previous_tick = self.down_durations.get(node.id)
            delta = wall_delta if tick is None or previous_tick is None else tick - previous_tick
            if 0 <= delta <= gap_after and wall_delta <= gap_after and (previous_tick is not None or not clock_error):
                saved_elapsed = episode["elapsed"]
                elapsed = (episode["last_down_at"] - started if saved_elapsed is None else saved_elapsed) + delta
            else:
                started = now
        if tick is not None:
            self.down_durations[node.id] = tick
        if not announced and not suppress_mail and threshold_minutes is not None and elapsed >= threshold_minutes * 60:
            self.enqueue(node, started, now, threshold_minutes=threshold_minutes)
            announced = True
        self.conn.execute("""INSERT INTO netwatch_outages VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET started_at=excluded.started_at,
                last_down_at=excluded.last_down_at, announced=excluded.announced, elapsed=excluded.elapsed""",
                          (node.id, started, now, int(announced), elapsed))

    def enqueue(self, node: Node, started: float, now: float, *, threshold_minutes: int | None = None):
        name = " ".join(node.name.split()) or node.id
        event = "снова доступен" if threshold_minutes is None else f"недоступен {threshold_minutes} мин."
        start_time, event_time = (datetime.fromtimestamp(ts, MSK).strftime("%d.%m.%Y %H:%M:%S")
                                  for ts in (started, now))
        message_id = make_msgid(domain="netmap.invalid")
        self.conn.execute("INSERT INTO netwatch_outbox (message_id, subject, body, queued_at) VALUES (?, ?, ?, ?)", (
            message_id, f"Netwatch · {name} · {event}",
            f"Узел: {name}\nОсновной адрес: {node.addresses[0]}\n"
            f"Первый замер без ответа: {start_time} МСК\nСобытие: {event_time} МСК\n", now,
        ))
        self.conn.execute("""INSERT INTO netwatch_delivery_events
            (message_id,node_id,node_name,event,queued_at) VALUES (?,?,?,?,?)""",
                          (message_id, node.id, name, "recovery" if threshold_minutes is None else "outage", now))
        self.queued.set()

    def node_state(self, node, now, gap_after, threshold, suppressed_until, ready):
        episode = self.conn.execute("SELECT * FROM netwatch_outages WHERE node_id=?", (node.id,)).fetchone()
        event = self.conn.execute("""SELECT event, delivered_at, attempts, message_id IN
            (SELECT message_id FROM netwatch_outbox) AS pending FROM netwatch_delivery_events
            WHERE node_id=? ORDER BY queued_at DESC, rowid DESC LIMIT 1""", (node.id,)).fetchone()
        if episode and not episode["announced"] and now - episode["last_down_at"] > gap_after:
            episode = None
        elapsed = (episode["elapsed"] or 0) if episode else 0
        remaining = max(0, threshold * 60 - elapsed) if ready and episode and not episode["announced"] else None
        return {"ready": ready, "started_at": episode["started_at"] if episode else None,
                "remaining": remaining, "suppressed_until": suppressed_until,
                "delivery": dict(event) if event else None}

    def delivery_events(self, now, limit=100):
        cutoff = now - 30 * 86400
        return [dict(row) for row in self.conn.execute("""SELECT node_id,node_name,event,queued_at,attempts,delivered_at
            FROM netwatch_delivery_events WHERE queued_at>=? OR delivered_at>=? OR message_id IN
                (SELECT message_id FROM netwatch_outbox)
            ORDER BY queued_at DESC, rowid DESC LIMIT ?""", (cutoff, cutoff, limit))]

    def delivery_event_count(self, now):
        cutoff = now - 30 * 86400
        return self.conn.execute("""SELECT COUNT(*) FROM netwatch_delivery_events
            WHERE queued_at>=? OR delivered_at>=? OR message_id IN (SELECT message_id FROM netwatch_outbox)""",
                                 (cutoff, cutoff)).fetchone()[0]

    def stop(self):
        self.stopping.set()
        self.queued.set()

    async def retry(self):
        with suppress(TimeoutError):
            await asyncio.wait_for(self.stopping.wait(), RETRY_SECONDS)

    async def deliver(self, send, get_recipient):
        """Retries keep the oldest message in SQLite and never delay the ICMP scheduler."""
        acknowledged = None
        while acknowledged is not None or not self.stopping.is_set():
            self.queued.clear()
            try:
                if acknowledged is not None:
                    with self.conn:
                        self.conn.execute("DELETE FROM netwatch_outbox WHERE id=? AND message_id=?", acknowledged)
                        self.conn.execute("UPDATE netwatch_delivery_events SET delivered_at=? WHERE message_id=?",
                                          (self.delivery["last_delivered"], acknowledged[1]))
                        self.conn.execute("""INSERT INTO netwatch_delivery VALUES (1,?)
                            ON CONFLICT(id) DO UPDATE SET last_delivered=excluded.last_delivered""",
                                          (self.delivery["last_delivered"],))
                    acknowledged = None
                if self.stopping.is_set():
                    return
                pending = self.conn.execute("SELECT * FROM netwatch_outbox ORDER BY id LIMIT 1").fetchone()
                if pending is None:
                    self.delivery["status"] = "idle"
                    await self.queued.wait()
                    continue
                recipient = get_recipient()
                if not recipient:
                    self.delivery["status"] = "waiting_for_recipient"
                    await self.retry()
                    continue
                self.delivery["status"] = "sending"
                with self.conn:
                    self.conn.execute("UPDATE netwatch_delivery_events SET attempts=attempts+1 WHERE message_id=?",
                                      (pending["message_id"],))
                await asyncio.to_thread(send, pending["message_id"], pending["subject"], pending["body"],
                                        recipient=recipient)
                acknowledged = (pending["id"], pending["message_id"])
                self.delivery["last_delivered"] = self.clock()
            except sqlite3.OperationalError as exc:
                self.delivery["status"] = "database_error"
                log.warning("Netwatch queue unavailable (%s). Will retry in %ds.",
                            type(exc).__name__, RETRY_SECONDS)
                if self.stopping.is_set():
                    if acknowledged is None:
                        return
                    await asyncio.sleep(.5)
                else:
                    await self.retry()
            except OSError as exc:
                self.delivery["status"] = "smtp_error"
                log.warning("Netwatch mail delivery failed (%s). Will retry in %ds.",
                            type(exc).__name__, RETRY_SECONDS)
                await self.retry()

    def prune_delivery_events(self, now):
        self.conn.execute("""DELETE FROM netwatch_delivery_events WHERE delivered_at<?
            OR (delivered_at IS NULL AND queued_at<? AND message_id NOT IN (SELECT message_id FROM netwatch_outbox))""", (now - 30 * 86400, now - 30 * 86400))

    def health(self, now):
        info = self.delivery.copy()
        try:
            count, oldest = self.conn.execute("""SELECT COUNT(*),
                (SELECT queued_at FROM netwatch_outbox ORDER BY id LIMIT 1) FROM netwatch_outbox""").fetchone()
        except sqlite3.Error:
            return info | {"status": "database_error", "queued": None, "oldest_age": None}
        return info | {"queued": count, "oldest_age": max(0, now - oldest) if oldest is not None else None}


if __name__ == "__main__":
    send_email(**json.load(sys.stdin))
