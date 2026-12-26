"""Collector and SMTP boundaries without network access."""
import asyncio
from contextlib import closing
import json
import socket
import sqlite3
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from netmap import monitor, netwatch, smtp_send
from netmap.app import create_app
from netmap.diagnostics import Diagnostics
from netmap.model import Graph, Node
from netmap.store import Store


def test_getent_selection_timeout_and_ping_failure(monkeypatch):
    process = SimpleNamespace(communicate=AsyncMock(), wait=AsyncMock(), returncode=0)
    process.kill = lambda: setattr(process, "returncode", -9)
    spawn = AsyncMock(return_value=process)
    monkeypatch.setattr(monitor.asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setenv("NETMAP_SMTP_PASSWORD", "test")
    for result, expected in ((b"2001:db8::1 STREAM\n192.0.2.1 RAW", "192.0.2.1"),
                             (b"fe80::1%bad RAW\n2001:db8::2 RAW", "2001:db8::2"), (b"", None)):
        process.communicate.return_value = (result, None)
        assert asyncio.run(monitor.resolve_host("router.example", 1)) == expected
        assert "NETMAP_SMTP_PASSWORD" not in spawn.call_args.kwargs["env"]
    process.communicate.side_effect = TimeoutError
    process.returncode = None
    assert asyncio.run(monitor.resolve_host("router.example", 1)) is None
    process.wait.assert_awaited_once()
    assert process.returncode == -9
    process.returncode = None
    assert asyncio.run(monitor.ping("192.0.2.1", .2))[0] == "error"
    assert process.wait.await_count == 2 and process.returncode == -9
    for error in (OSError, ValueError):
        spawn.side_effect = error
        assert asyncio.run(monitor.ping("192.0.2.1", 1))[0] == "local_error"


def test_posix_without_getent_uses_separate_bounded_system_resolvers(monkeypatch, tmp_path):
    app = create_app(tmp_path / "map.db", monitoring=False)
    posix = SimpleNamespace(name="posix", defpath="/bin:/usr/bin")
    monkeypatch.setattr("netmap.app.os", posix)
    monkeypatch.setattr(monitor, "os", posix)
    monkeypatch.setattr("shutil.which", lambda *args, **kwargs: None)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET6, None, None, None, ("fe80::1", 0, 0, 2)),
        (socket.AF_INET, None, None, None, ("192.0.2.7", 0)),
    ])
    with TestClient(app) as client:
        resolver = app.state.monitor.resolver
        assert resolver is not app.state.interactive_resolver
        for lookup in (resolver, app.state.interactive_resolver):
            assert client.portal.call(lookup, "router.example", 1) == "192.0.2.7"


def test_posix_ping_uses_integer_wait_but_checks_the_fractional_limit(monkeypatch):
    monkeypatch.setattr(monitor, "os", SimpleNamespace(name="posix", defpath="/bin:/usr/bin"))
    proc = SimpleNamespace(communicate=AsyncMock(return_value=(b"time=750 ms", None)), returncode=0)
    spawn = AsyncMock(return_value=proc)
    monkeypatch.setattr(monitor.asyncio, "create_subprocess_exec", spawn)
    for timeout, wait, status in ((0.5, "1", "down"), (1.2, "2", "up"), (2.0, "2", "up")):
        assert asyncio.run(monitor.ping("192.0.2.1", timeout))[0] == status
        args = spawn.call_args.args
        assert args[args.index("-W") + 1] == wait


def test_cached_resolution_is_shared_and_expires():
    now = [0]
    cache = monitor.DNSCache(lambda: now[0])

    async def scenario():
        started, release = asyncio.Event(), asyncio.Event()

        async def resolve(*_):
            started.set()
            await release.wait()
            return "192.0.2.1"

        first = asyncio.create_task(cache.lookup(resolve, "example.test", 1))
        await started.wait()
        fresh = AsyncMock(return_value=None)
        second = asyncio.create_task(cache.lookup(fresh, "example.test", 1))
        await asyncio.sleep(0)
        release.set()
        assert await first == await second == "192.0.2.1"
        assert await cache.lookup(fresh, "example.test", 1) == "192.0.2.1"
        fresh.assert_not_called()
        now[0] = 31
        assert await cache.lookup(fresh, "example.test", 1) is None
        now[0] += 6
        await cache.lookup(fresh, "example.test", 1)
        assert fresh.await_count == 2

    asyncio.run(scenario())


def test_diagnostics_reserve_initial_capacity_and_reap_invalid_target():
    async def scenario():
        runner = Diagnostics(spawn=AsyncMock(side_effect=ValueError))
        assert runner.acquire(1, False)
        assert not runner.acquire(1, True)
        assert runner.acquire(2, False)
        assert not runner.acquire(3, False)
        assert runner.acquire(3, True)
        for key in list(runner.owners):
            runner.release(key)
        assert runner.reserve()
        events = [json.loads(e) async for e in runner.stream("ping", "192.0.2.1")]
        assert events[-1]["type"] == "error" and runner.active == 0

    asyncio.run(scenario())


def test_batching_and_cache_invalidation_on_stale_boundary():
    ts = [100]
    with closing(Store(":memory:", clock=lambda: ts[0])) as db:
        node = Node(id="n", name="Has many addresses", x=1, y=1,
                    addresses=[f"192.0.2.{i}" for i in range(1, 104)])
        db.save(Graph(nodes=[node]))
        collector = monitor.Monitor(db, clock=lambda: ts[0], monotonic=lambda: ts[0],
                                    probe=AsyncMock(return_value=("up", 1, "")))
        sql = []
        db.conn.set_trace_callback(sql.append)
        asyncio.run(collector.round())
        assert len(db.results()) == 103 and collector.info["completed"] == 103
        assert sql.count("COMMIT") < 10
        first = collector.snapshot()
        assert first["nodes"]["n"]["status"] == "up"
        args = {"known_revision": first["revision"], "state_version": first["state_version"]}
        sql.clear()
        assert "nodes" not in collector.snapshot(**args)
        assert not any("FROM probes" in statement or "probe_memberships" in statement for statement in sql)
        ts[0] += 46
        assert collector.snapshot(**args)["nodes"]["n"]["status"] == "stale"
        assert not db.result("192.0.2.1", "down", 99, None)


@pytest.mark.parametrize("legacy_columns, values, expected", [
    ("attempts INTEGER, delivered_at REAL", (3, 150), (3, 150, None)),
    ("delivered_at REAL, failure TEXT", (None, "SMTPError"), (0, None, "SMTPError")),
])
def test_delivery_migration_preserves_fields_by_name(tmp_path, legacy_columns, values, expected):
    path = tmp_path / "legacy.sqlite"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"""CREATE TABLE netwatch_delivery_events (
            message_id TEXT PRIMARY KEY, node_id TEXT, node_name TEXT, event TEXT, queued_at REAL,
            {legacy_columns})""")
        conn.execute("INSERT INTO netwatch_delivery_events VALUES ('m','n','Node','down',100,?,?)", values)
    with closing(Store(path, clock=lambda: 200)) as store:
        event, = store.netwatch.delivery_events(200)
        assert (event["attempts"], event["delivered_at"], event["failure"]) == expected
        store.netwatch.prune_delivery_events(31 * 86400)
        assert not store.conn.execute("SELECT 1 FROM netwatch_delivery_events").fetchone()


def test_mail_subprocess_preserves_partial_ack_and_safe_error(monkeypatch):
    monkeypatch.setenv("NETMAP_SMTP_PASSWORD", "private")
    messages = [("one", "test", "body"), ("two", "test", "body")]

    def run(argv, **kwargs):
        assert argv[-1] == "netmap.smtp_send"
        assert "private" not in " ".join(argv)
        assert "NETMAP_SMTP_PASSWORD" not in kwargs["env"]
        assert json.loads(kwargs["input"])["messages"] == [list(m) for m in messages]
        return SimpleNamespace(stdout=b'{"sent":true}\n', returncode=1,
                               stderr=b'{"code":554,"error":"SMTPDataError","text":"private"}')

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(netwatch.DeliveryError) as failed:
        netwatch.send_bounded(messages=messages, password="private")
    assert str(failed.value) == "SMTPDataError 554"
    assert failed.value.accepted == 1

    def timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b'{"sent":true}\n')

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(netwatch.DeliveryError, match="TimeoutError") as timed:
        netwatch.send_bounded(messages=messages)
    assert timed.value.accepted == 1


def test_grouped_mail_and_permanent_refusal_do_not_starve_queue():
    with closing(Store(":memory:", clock=lambda: 400)) as db:
        hosts = [Node(id=str(i), name=f"node {i}", addresses=[f"192.0.2.{i}"], site="Site A" if i < 4 else "",
                      x=i, y=0) for i in range(1, 5)]
        for ts in (100, 130, 160):
            db.node_results(hosts, {n.id: "down" for n in hosts}, ts, 45, netwatch_minutes=1)
        db.node_results(hosts, {n.id: "up" for n in hosts}, 175, 45, netwatch_minutes=1)
        queued = db.conn.execute("SELECT message_id,subject,body FROM netwatch_outbox ORDER BY id").fetchall()
        assert len(queued) == 4 and len(db.netwatch.delivery_events(400)) == 8
        assert "Site A" in queued[0][1] and "node 3" in queued[0][2]
        sent = []

        def send(*, messages, recipient):
            sent.append([row[0] for row in messages])
            if len(sent) == 1:
                raise netwatch.DeliveryError("SMTPDataError", 554, 1)
            # A transport can fail during shutdown after acknowledging the whole batch.
            raise netwatch.DeliveryError("SMTPServerDisconnected", None, len(messages))

        async def empty():
            db.netwatch.stop()

        db.netwatch.queued.wait = empty
        asyncio.run(db.netwatch.deliver(send, lambda: "fixture@example.org", batch=True))
        assert sent == [[row[0] for row in queued], [row[0] for row in queued[2:]]]
        assert db.netwatch.health(400)["queued"] == 0
        events = db.netwatch.delivery_events(400)
        assert sum(row["failure"] == "SMTPDataError 554" for row in events) == 1
        assert sum(row["delivered_at"] == 400 for row in events) == 7


def test_smtps_credentials_and_loopback_relay(monkeypatch, tmp_path):
    (tmp_path / "smtp_password").write_text("private\n")
    for name in ("NETMAP_SMTP_PASSWORD", "NETMAP_SMTP_PORT", "NETMAP_SMTP_LOCAL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    monkeypatch.setenv("NETMAP_SMTP_HOST", "relay.example")
    monkeypatch.setenv("NETMAP_SMTP_SENDER", "from@example.org")
    monkeypatch.setenv("NETMAP_SMTP_USER", "fixture")
    monkeypatch.setenv("NETMAP_SMTP_TLS", "ssl")
    config = netwatch.smtp_config()
    assert config["port"] == 465 and config["password"] == "private"
    monkeypatch.setenv("NETMAP_SMTP_PASSWORD", "from-env")
    for _ in range(2):
        assert netwatch.smtp_config()["password"] == "from-env"
    monkeypatch.delenv("NETMAP_SMTP_PASSWORD")
    actions = []

    class Relay:
        def __init__(self, host, port, **kwargs):
            actions.append((host, port, "context" in kwargs))

        def login(self, user, password):
            actions.append(user)

        def send_message(self, message):
            assert message["Date"]
            actions.append("accepted")

        def quit(self):
            raise OSError("already accepted")

        def close(self):
            actions.append("closed")

    monkeypatch.setattr(smtp_send.smtplib, "SMTP_SSL", Relay)
    monkeypatch.setattr(smtp_send.smtplib, "SMTP", Relay)
    monkeypatch.setattr(smtp_send, "formatdate", lambda **kwargs: "Wed, 01 Jan 2025 00:00:00 +0000")
    messages = [("<1@example.org>", "Test", "Test"), ("<2@example.org>", "Test", "Test")]
    smtp_send.send_messages(messages, recipient="to@example.org", **config)
    assert actions == [("relay.example", 465, True), "fixture", "accepted", "accepted", "closed"]
    monkeypatch.setenv("NETMAP_SMTP_LOCAL", "1")
    with pytest.raises(ValueError):
        netwatch.smtp_config()
    monkeypatch.setenv("NETMAP_SMTP_HOST", "localhost")
    smtp_send.send_messages(messages[:1], recipient="to@example.org", **netwatch.smtp_config())
    assert actions[-3:] == [("127.0.0.1", 25, False), "accepted", "closed"]
