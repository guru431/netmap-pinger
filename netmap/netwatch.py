"""Track confirmed node outages and deliver their email notifications in order."""
from __future__ import annotations

import asyncio
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import make_msgid
import logging
import smtplib
import sqlite3
import ssl
import time

from .model import Graph, Node

RETRY_SECONDS = 60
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


class Netwatch:
    def __init__(self, conn, clock=time.time):
        self.conn, self.clock = conn, clock
        self.queued = asyncio.Event()
        self.stopping = asyncio.Event()
        self.down_durations = {}
        self.delivery = {"status": "disabled", "last_delivered": None}
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_outages (
                node_id TEXT PRIMARY KEY, started_at REAL NOT NULL, last_down_at REAL NOT NULL,
                announced INTEGER NOT NULL DEFAULT 0
            )""")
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
        previous = conn.execute("SELECT last_delivered FROM netwatch_delivery WHERE id=1").fetchone()
        if previous is not None:
            self.delivery["last_delivered"] = previous[0]

    def topology_changed(self, previous: Graph, current: Graph):
        tracked = {node.id: set(node.addresses) for node in current.nodes if node.netwatch_active}
        removed = [node.id for node in previous.nodes
                   if node.netwatch_active and tracked.get(node.id) != set(node.addresses)]
        self.conn.executemany("DELETE FROM netwatch_outages WHERE node_id=?", ((ident,) for ident in removed))
        for ident in removed:
            self.down_durations.pop(ident, None)

    def observe(self, node: Node, status: str, now: float, gap_after: float, *, threshold_minutes: int | None, tick=None, suppress_mail=False):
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
            if tick is None:
                if now - episode["last_down_at"] <= gap_after:
                    elapsed = now - started
                else:
                    started = now
            else:
                previous_tick, previous_elapsed = self.down_durations.get(node.id, (None, 0))
                delta = None if previous_tick is None else tick - previous_tick
                if delta is not None and 0 <= delta <= gap_after:
                    elapsed = previous_elapsed + delta
                else:
                    started = now
        if tick is not None:
            self.down_durations[node.id] = (tick, elapsed)
        if not announced and not suppress_mail and threshold_minutes is not None and elapsed >= threshold_minutes * 60:
            self.enqueue(node, started, now, threshold_minutes=threshold_minutes)
            announced = True
        self.conn.execute("""INSERT INTO netwatch_outages VALUES (?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET started_at=excluded.started_at,
                last_down_at=excluded.last_down_at, announced=excluded.announced""",
                          (node.id, started, now, int(announced)))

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

    def delivery_events(self, now):
        cutoff = now - 30 * 86400
        return [dict(row) for row in self.conn.execute("""SELECT node_id,node_name,event,queued_at,attempts,delivered_at
            FROM netwatch_delivery_events WHERE queued_at>=? OR delivered_at>=?
            ORDER BY queued_at DESC, rowid DESC LIMIT 100""", (cutoff, cutoff))]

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
        self.conn.execute("""DELETE FROM netwatch_delivery_events WHERE queued_at<?
            AND (delivered_at IS NULL OR delivered_at<?)""", (now - 30 * 86400, now - 30 * 86400))

    def health(self, now):
        info = self.delivery.copy()
        try:
            count, oldest = self.conn.execute("""SELECT COUNT(*),
                (SELECT queued_at FROM netwatch_outbox ORDER BY id LIMIT 1) FROM netwatch_outbox""").fetchone()
        except sqlite3.Error:
            return info | {"status": "database_error", "queued": None, "oldest_age": None}
        return info | {"queued": count, "oldest_age": max(0, now - oldest) if oldest is not None else None}
