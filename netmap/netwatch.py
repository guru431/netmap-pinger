"""Track confirmed node outages and deliver their email notifications in order."""
from __future__ import annotations

import asyncio
from contextlib import suppress
from email.utils import make_msgid
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

from .model import Graph, Node
from .timezones import local_time

RETRY_SECONDS = 60
SMTP_DEADLINE = 25
MAIL_SHUTDOWN_TIMEOUT = 30
log = logging.getLogger(__name__)


def smtp_config():
    host = os.getenv("NETMAP_SMTP_HOST")
    sender = os.getenv("NETMAP_SMTP_SENDER")
    password = os.getenv("NETMAP_SMTP_PASSWORD", "")
    if not password and (directory := os.getenv("CREDENTIALS_DIRECTORY")):
        path = Path(directory) / "smtp_password"
        if path.is_file():
            password = path.read_text().rstrip("\r\n")
    tls = os.getenv("NETMAP_SMTP_TLS", "starttls")
    local = os.getenv("NETMAP_SMTP_LOCAL") == "1"
    port = int(os.getenv("NETMAP_SMTP_PORT", "25" if local else "465" if tls == "ssl" else "587"))
    if not 1 <= port <= 65535 or tls not in {"starttls", "ssl"}:
        raise ValueError("Invalid NETMAP_SMTP_PORT or NETMAP_SMTP_TLS")
    if local and host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Local SMTP relay must use loopback")
    if host and sender and (password or local):
        return dict(host=host, sender=sender, password=password, tls=tls, local=local,
                    port=port, user=os.getenv("NETMAP_SMTP_USER"))


class DeliveryError(OSError):
    def __init__(self, reason, code, accepted):
        self.reason, self.code, self.accepted = reason, code, accepted
        super().__init__(f"{reason} {code or ''}".strip())


def send_bounded(message_id=None, subject=None, body=None, *, messages=None, **settings):
    messages = messages or [(message_id, subject, body)]
    payload = json.dumps(dict(settings, messages=messages)).encode()
    reason, code = "SMTPError", None
    try:
        env = {key: value for key, value in os.environ.items() if key != "NETMAP_SMTP_PASSWORD"}
        result = subprocess.run([sys.executable, "-m", "netmap.smtp_send"], input=payload, env=env,
                                capture_output=True, timeout=SMTP_DEADLINE)
        output = result.stdout
        if result.returncode:
            with suppress(ValueError, KeyError, TypeError):
                failure = json.loads(result.stderr[:256])
                if re.fullmatch("[a-zA-Z]{1,60}", failure["error"]):
                    reason = failure["error"]
                if type(failure["code"]) is int:
                    code = failure["code"]
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
        reason = "TimeoutError"
    accepted = sum(line == b'{"sent":true}' for line in output.splitlines())
    if accepted < len(messages):
        raise DeliveryError(reason, code, accepted)


class Netwatch:
    def __init__(self, conn, clock=time.time):
        self.conn, self.clock = conn, clock
        self.queued = asyncio.Event()
        self.stopping = asyncio.Event()
        self.down_durations = {}
        self.delivery = {"status": "disabled", "last_delivered": None}
        self.grouping = None
        self.inflight = set()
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
        columns = list(conn.execute("PRAGMA table_info(netwatch_delivery_events)"))
        migrate = columns and sum(bool(c[5]) for c in columns) == 1
        if migrate:
            conn.execute("ALTER TABLE netwatch_delivery_events RENAME TO delivery_old")
        conn.execute("""CREATE TABLE IF NOT EXISTS netwatch_delivery_events (
            message_id TEXT NOT NULL, node_id TEXT NOT NULL, node_name TEXT NOT NULL,
            event TEXT NOT NULL, queued_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, delivered_at REAL,
            failure TEXT, PRIMARY KEY(message_id,node_id)
        )""")
        if migrate:
            legacy = {row[1] for row in columns}
            fields = "message_id,node_id,node_name,event,queued_at,delivered_at"
            for name in ("attempts", "failure"):
                if name in legacy:
                    fields += "," + name
            conn.execute(f"INSERT INTO netwatch_delivery_events ({fields}) SELECT {fields} FROM delivery_old")
            conn.execute("DROP TABLE delivery_old")
        if "attempts" not in {row[1] for row in conn.execute("PRAGMA table_info(netwatch_outbox)")}:
            conn.execute("ALTER TABLE netwatch_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE netwatch_outbox ADD COLUMN retry_at REAL NOT NULL DEFAULT 0")
        conn.execute("CREATE INDEX IF NOT EXISTS netwatch_outbox_message ON netwatch_outbox(message_id)")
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
        start_time, event_time = (local_time(ts).strftime("%d.%m.%Y %H:%M:%S %Z")
                                  for ts in (started, now))
        message_id = make_msgid(domain="netmap.invalid")
        self.conn.execute("INSERT INTO netwatch_outbox (message_id, subject, body, queued_at) VALUES (?, ?, ?, ?)", (
            message_id, f"Netwatch · {name} · {event}",
            f"Узел: {name}\nОсновной адрес: {node.addresses[0]}\n"
            f"Первый замер без ответа: {start_time}\nСобытие: {event_time}\n", now,
        ))
        self.conn.execute("""INSERT INTO netwatch_delivery_events
            (message_id,node_id,node_name,event,queued_at) VALUES (?,?,?,?,?)""",
                          (message_id, node.id, name, "recovery" if threshold_minutes is None else "outage", now))
        if self.grouping is not None and node.site:
            self.grouping.setdefault((node.site, threshold_minutes is None), []).append(message_id)
        self.queued.set()

    def group_notifications(self):
        for (site, recovered), identifiers in self.grouping.items():
            if len(identifiers) < 3:
                continue
            subject = f"Netwatch · {site} · {'восстановление' if recovered else 'обрыв'} · {len(identifiers)}"
            first, *rest = identifiers
            bodies = [self.conn.execute("SELECT body FROM netwatch_outbox WHERE message_id=?", (ident,)).fetchone()[0]
                      for ident in identifiers]
            self.conn.execute("UPDATE netwatch_outbox SET subject=?,body=? WHERE message_id=?",
                              (subject, "\n".join(bodies), first))
            self.conn.executemany("UPDATE netwatch_delivery_events SET message_id=? WHERE message_id=?",
                                  ((first, ident) for ident in rest))
            self.conn.executemany("DELETE FROM netwatch_outbox WHERE message_id=?", ((ident,) for ident in rest))
        self.grouping = None

    def node_state(self, node, now, gap_after, threshold, suppressed_until, ready):
        episode = self.conn.execute("SELECT * FROM netwatch_outages WHERE node_id=?", (node.id,)).fetchone()
        event = self.conn.execute("""SELECT event, delivered_at, attempts, failure, message_id IN
            (SELECT message_id FROM netwatch_outbox) AS pending FROM netwatch_delivery_events
            WHERE node_id=? ORDER BY queued_at DESC, rowid DESC LIMIT 1""", (node.id,)).fetchone()
        if episode and not episode["announced"] and now - episode["last_down_at"] > gap_after:
            episode = None
        elapsed = (episode["elapsed"] or 0) if episode else 0
        remaining = max(0, min(threshold, 525600) * 60 - elapsed) if ready and episode and not episode["announced"] else None
        return {"ready": ready, "started_at": episode["started_at"] if episode else None,
                "remaining": remaining, "suppressed_until": suppressed_until,
                "delivery": dict(event) if event else None}

    def delivery_events(self, now, limit=100):
        cutoff = now - 30 * 86400
        return [dict(row) for row in self.conn.execute("""SELECT node_id,node_name,event,queued_at,attempts,delivered_at,failure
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

    def fail(self, message_id, reason):
        with self.conn:
            deleted = self.conn.execute("DELETE FROM netwatch_outbox WHERE message_id=?", (message_id,)).rowcount
            if deleted:
                self.conn.execute("UPDATE netwatch_delivery_events SET failure=? WHERE message_id=?", (reason, message_id))
        return deleted

    async def deliver(self, send, get_recipient, *, batch=False):
        """Retries keep the oldest message in SQLite and never delay the ICMP scheduler."""
        acknowledged = []
        failure = None
        while acknowledged or failure or not self.stopping.is_set():
            self.queued.clear()
            try:
                if acknowledged:
                    with self.conn:
                        for ident in acknowledged:
                            self.conn.execute("DELETE FROM netwatch_outbox WHERE message_id=?", (ident,))
                            self.conn.execute("UPDATE netwatch_delivery_events SET delivered_at=? WHERE message_id=?",
                                              (self.delivery["last_delivered"], ident))
                        self.conn.execute("""INSERT INTO netwatch_delivery VALUES (1,?)
                            ON CONFLICT(id) DO UPDATE SET last_delivered=excluded.last_delivered""",
                                          (self.delivery["last_delivered"],))
                    acknowledged.clear()
                self.inflight.clear()
                if failure:
                    row, exc = failure
                    reason = str(exc) if isinstance(exc, DeliveryError) else type(exc).__name__
                    self.delivery.update(status="smtp_error", last_error=reason)
                    log.warning("Netwatch SMTP delivery failed (%s)", reason)
                    if getattr(exc, "code", None) in (552, 554) or row["attempts"] >= 9:
                        self.fail(row["message_id"], reason)
                    else:
                        delay = min(3600, RETRY_SECONDS * 2 ** row["attempts"])
                        with self.conn:
                            self.conn.execute("UPDATE netwatch_outbox SET attempts=attempts+1,retry_at=? WHERE id=?",
                                              (self.clock() + delay, row["id"]))
                    failure = None
                if self.stopping.is_set():
                    return
                rows = self.conn.execute("SELECT * FROM netwatch_outbox ORDER BY id LIMIT ?", (10 if batch else 1,)).fetchall()
                if not rows:
                    self.delivery["status"] = "idle"
                    await self.queued.wait()
                    continue
                if rows[0]["retry_at"] > self.clock():
                    self.delivery["status"] = "smtp_error"
                    with suppress(TimeoutError):
                        await asyncio.wait_for(self.queued.wait(), min(60, rows[0]["retry_at"] - self.clock()))
                    continue
                recipient = get_recipient()
                if not recipient:
                    self.delivery["status"] = "waiting_for_recipient"
                    await self.retry()
                    continue
                self.delivery["status"] = "sending"
                messages = [(row["message_id"], row["subject"], row["body"]) for row in rows]
                self.inflight = {m[0] for m in messages}
                accepted = len(rows)
                try:
                    if batch:
                        await asyncio.to_thread(send, messages=messages, recipient=recipient)
                    else:
                        await asyncio.to_thread(send, *messages[0], recipient=recipient)
                except OSError as exc:
                    accepted = getattr(exc, "accepted", 0)
                    if type(accepted) is not int or not 0 <= accepted <= len(rows):
                        accepted = 0
                    if accepted < len(rows):
                        failure = rows[accepted], exc
                acknowledged = [m[0] for m in messages[:accepted]]
                if acknowledged:
                    self.delivery["last_delivered"] = self.clock()
                with self.conn:
                    for m in messages[:accepted + int(bool(failure))]:
                        self.conn.execute("UPDATE netwatch_delivery_events SET attempts=attempts+1 WHERE message_id=?",
                                          (m[0],))
            except sqlite3.OperationalError as exc:
                self.delivery["status"] = "database_error"
                log.warning("Netwatch queue unavailable (%s). Will retry in %ds.",
                            type(exc).__name__, RETRY_SECONDS)
                if self.stopping.is_set():
                    if not acknowledged:
                        return
                    await asyncio.sleep(.5)
                else:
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
