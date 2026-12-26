"""Atomic topology updates and most recent probe results on a local SQLite disk."""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path

from .history import History
from .model import Graph, address_bindings, stored_graph
from .netwatch import Netwatch
from .statistics import DAY, ProbeStatistics


SCHEMA_VERSION = 2  # v1 core schema, v2 account tables and personal map usage.


@contextmanager
def writer_lock(path):
    if str(path) == ":memory:":
        yield
        return
    lock = Path(str(Path(path).resolve()) + ".lock")
    lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock.open("a+b") as handle:
        try:
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("База занята другим процессом Netmap") from exc
        yield


class Conflict(Exception):
    pass


class MapStore:
    def __init__(self, conn, clock, map_id, netwatch=None):
        self.conn, self.clock, self.map_id = conn, clock, map_id
        self.history = History(conn, map_id)
        self.statistics = ProbeStatistics(conn, map_id)
        self.netwatch = netwatch

    def graph(self) -> Graph:
        row = self.conn.execute("SELECT revision, body FROM topology WHERE id=?", (self.map_id,)).fetchone()
        graph = stored_graph(row["body"])
        graph.revision = row["revision"]
        return graph

    def revision(self) -> int:
        return self.conn.execute("SELECT revision FROM topology WHERE id=?", (self.map_id,)).fetchone()[0]

    def save(self, graph: Graph, *, gap_after=None, observed_at=None, audit=None, snapshot=False, pause=None) -> Graph:
        updated = graph.model_copy(update={"revision": graph.revision + 1})
        now = self.clock() if observed_at is None else observed_at
        owns_transaction = not self.conn.in_transaction
        with self.conn if owns_transaction else nullcontext():
            if owns_transaction:
                self.conn.execute("BEGIN IMMEDIATE")
            previous = self.graph()
            if previous.revision != graph.revision:
                raise Conflict("Карта изменена в другом окне. Обновите страницу и повторите правку.")
            changed = self.conn.execute(
                "UPDATE topology SET revision=?, body=? WHERE id=? AND revision=?",
                (updated.revision, updated.model_dump_json(), self.map_id, graph.revision),
            ).rowcount
            if not changed:
                raise Conflict("Карта изменена в другом окне. Обновите страницу и повторите правку.")
            if snapshot:
                self.conn.execute("INSERT INTO topology_backups(map_id, revision, created_at, body) VALUES (?,?,?,?)",
                                  (self.map_id, previous.revision, now, previous.model_dump_json()))
                self.conn.execute("""DELETE FROM topology_backups WHERE map_id=? AND id NOT IN (
                    SELECT id FROM topology_backups WHERE map_id=? ORDER BY id DESC LIMIT 5)""",
                                  (self.map_id, self.map_id))
            if gap_after is None:
                gap_after = previous.settings.interval * 3
            self.history.topology_changed(previous, graph, now, gap_after)
            if pause:
                from .history import MAP_PAUSES
                self.history.pause_changed(True, now, gap_after, MAP_PAUSES[pause])
            if previous.settings.interval != graph.settings.interval:
                self.conn.execute("DELETE FROM probes WHERE map_id=? AND checked_at<?",
                                  (self.map_id, now - gap_after))
                if self.netwatch:
                    self.conn.execute("DELETE FROM netwatch_outages WHERE announced=0 AND last_down_at<?",
                                      (now - gap_after,))
            if self.netwatch:
                self.netwatch.topology_changed(previous, updated)
            self.statistics.topology_changed(previous, updated, now)
            self.update_probe_memberships(previous, updated)
            targets = {a for n in graph.nodes if n.enabled for a in n.addresses}
            # No variable-length IN expression: address count is not tied to SQLite's parameter limit.
            obsolete = [(self.map_id, row[0]) for row in self.conn.execute(
                "SELECT target FROM probes WHERE map_id=?", (self.map_id,))
                        if row[0] not in targets]
            self.conn.executemany("DELETE FROM probes WHERE map_id=? AND target=?", obsolete)
            if self.conn.execute("SELECT 1 FROM sqlite_schema WHERE name='personal_usage'").fetchone():
                owner = self.conn.execute("SELECT owner_id FROM map_owners WHERE map_id=?", (self.map_id,)).fetchone()
                if owner:
                    from .accounts import Accounts
                    accounts = Accounts(self.conn, initialize=False)
                    prior = self.conn.execute("""SELECT SUM(bytes) FROM personal_usage JOIN map_owners USING(map_id)
                        WHERE owner_id=?""", (owner[0],)).fetchone()[0]
                    before = accounts.monitor_maps()
                    accounts.update_usage(self.map_id, updated)
                    accounts.check_storage(owner[0], previous=prior or 0)
                    accounts.sync_pauses(before, lambda mid: (now, gap_after))
            if audit is not None:
                audit()
        return updated

    def replacement_effects(self, previous, current):
        before, after = address_bindings(previous), address_bindings(current)
        prior_nodes = {node.id: node for node in previous.nodes}
        next_nodes = {node.id: node for node in current.nodes}
        removed = {}
        for node, target in before - after:
            removed.setdefault(target, []).append(prior_nodes[node].name)
        bindings = [{"node": next_nodes[node].name, "target": target,
                     "former_nodes": sorted(removed.get(target, [])), "rebind": self.statistics.has_statistics(target)}
                    for node, target in sorted(after - before)]
        history = []
        for row in self.conn.execute("""SELECT node_id,node_name,target,status FROM history
            WHERE map_id=? AND ended_at IS NULL AND status NOT IN ('paused','unmonitored','unknown')""", (self.map_id,)):
            prior = prior_nodes.get(row["node_id"])
            status = self.history.topology_state(next_nodes.get(row["node_id"]), row["target"],
                                                 set(prior.addresses) if prior else set())
            if status is not None:
                history.append({"node": row["node_name"], "target": row["target"], "before": row["status"], "after": status})
        alerts = []
        if self.netwatch:
            for node, retain in self.netwatch.topology_actions(previous, current):
                episode = self.conn.execute("SELECT announced FROM netwatch_outages WHERE node_id=?", (node.id,)).fetchone()
                if episode is not None:
                    alerts.append({"node": node.name, "announced": bool(episode[0]),
                                   "continues": bool(retain and episode[0])})
        return {"bindings": bindings, "history": history, "netwatch": alerts}

    def update_probe_memberships(self, previous, current):
        active_before = {(node.id, target) for node in previous.nodes if node.enabled for target in node.addresses}
        active_after = {(node.id, target) for node in current.nodes if node.enabled for target in node.addresses}
        self.conn.executemany("DELETE FROM probe_memberships WHERE map_id=? AND node_id=? AND target=?",
                              ((self.map_id, node, target) for node, target in active_before - active_after))
        self.conn.executemany("INSERT INTO probe_memberships VALUES (?,?,?,?,NULL)",
                              ((self.map_id, node, target, current.revision) for node, target in active_after - active_before))

    def probe_memberships(self):
        return {(row["node_id"], row["target"]): (row["generation"], row["observed_at"])
                for row in self.conn.execute("SELECT * FROM probe_memberships WHERE map_id=?", (self.map_id,))}

    def result(self, target: str, status: str, checked_at: float,
               rtt_ms: float | None, detail: str = "", *, nodes=None, gap_after=45):
        if nodes is None:
            nodes = [node for node in self.graph().nodes if node.enabled and target in node.addresses]
        with nullcontext() if self.conn.in_transaction else self.conn:
            # Topology edits and pauses clear live probes but preserve the daily aggregates.
            saved = self.conn.execute("""INSERT INTO probes
                SELECT :map_id, :target, :status, :checked_at, :rtt_ms, :detail
                WHERE NOT EXISTS (SELECT 1 FROM probe_statistics
                    WHERE map_id=:map_id AND target=:target AND resolution=:resolution
                      AND bucket>=:bucket AND last_at>=:checked_at)
                ON CONFLICT(map_id,target) DO UPDATE SET status=excluded.status,checked_at=excluded.checked_at,
                    rtt_ms=excluded.rtt_ms,detail=excluded.detail
                WHERE excluded.checked_at>probes.checked_at""",
                                      {"map_id": self.map_id, "target": target, "status": status,
                                       "checked_at": checked_at, "rtt_ms": rtt_ms, "detail": detail,
                                       "resolution": DAY, "bucket": int(checked_at // DAY) * DAY}).rowcount
            if saved:
                self.statistics.record(target, status, checked_at, rtt_ms)
                for node in nodes:
                    self.conn.execute("""UPDATE probe_memberships SET observed_at=?
                        WHERE map_id=? AND node_id=? AND target=?""", (checked_at, self.map_id, node.id, target))
                    self.history.record(node.id, node.name, target, status, checked_at, gap_after, detail)

            return bool(saved)

    def node_results(self, nodes, statuses, checked_at: float, gap_after: float, *,
                     netwatch_minutes: int | None = None, watch_nodes=None, observation_times=None, clock_error=False):
        with self.conn:
            if self.netwatch:
                self.netwatch.grouping = {}
            for node in nodes:
                status = statuses[node.id]
                wall, tick = observation_times[node.id] if observation_times is not None else (checked_at, None)
                self.history.record(node.id, node.name, "", status, wall, gap_after)
                if (self.netwatch and node.netwatch_active
                        and (watch_nodes is None or node.id in watch_nodes)):
                    self.netwatch.observe(node, status, wall, gap_after,
                                          threshold_minutes=netwatch_minutes, tick=tick,
                                          suppress_mail=self.mail_suppressed(node, wall), clock_error=clock_error)

            if self.netwatch:
                self.netwatch.group_notifications()

    def mail_suppressed_until(self, node, wall):
        windows = self.conn.execute("""SELECT since,until FROM maintenance_windows
            WHERE map_id=? AND until>? AND suppress_mail=1 AND (node_id=? OR site=?) ORDER BY since""",
                                    (self.map_id, wall, node.id, node.site))
        end = wall
        for since, until in windows:
            if since > end:
                break
            end = max(end, until)
        return end if end > wall else None

    def mail_suppressed(self, node, wall):
        return self.mail_suppressed_until(node, wall) is not None

    def results(self) -> dict:
        return {row["target"]: dict(row) for row in self.conn.execute(
            "SELECT target,status,checked_at,rtt_ms,detail FROM probes WHERE map_id=?", (self.map_id,))}

    def latest_observation(self):
        return self.conn.execute("""SELECT MAX(ts) FROM (
            SELECT MAX(checked_at) AS ts FROM probes WHERE map_id=?
            UNION ALL SELECT MAX(started_at) FROM history WHERE map_id=?
            UNION ALL SELECT MAX(last_at) FROM history WHERE map_id=? AND ended_at IS NULL
            UNION ALL SELECT MAX(last_at) FROM probe_statistics WHERE map_id=? AND resolution=86400
        )""", (self.map_id,) * 4).fetchone()[0]


class Store(MapStore):
    def __init__(self, path: str | Path, *, clock=time.time):
        self.path = str(path)
        if self.path != ":memory:":
            Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        conn = sqlite3.connect(self.path)
        try:
            conn.row_factory = sqlite3.Row
            conn.create_function("casefold", 1, str.casefold, deterministic=True)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                version = conn.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise RuntimeError("Неподдерживаемая версия базы Netmap")
                self._schema(conn)
                History.initialize(conn, clock)
                ProbeStatistics.initialize(conn)
                netwatch = Netwatch(conn, clock=clock)
                if version == 0:
                    conn.execute("PRAGMA user_version=1")
            super().__init__(conn, clock, 1, netwatch)
            self.next_optimize = 0
            self.optimize()
        except BaseException:
            conn.close()
            raise

    @staticmethod
    def _schema(conn):
        # Old installations kept the only map under id=1.
        topology_sql = conn.execute("SELECT sql FROM sqlite_master WHERE name='topology'").fetchone()
        legacy_topology = topology_sql and "CHECK" in topology_sql[0].upper()
        if legacy_topology:
            conn.execute("ALTER TABLE topology RENAME TO topology_legacy")
        conn.execute("""CREATE TABLE IF NOT EXISTS topology (
            id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, body TEXT NOT NULL
        )""")
        if legacy_topology:
            conn.execute("INSERT INTO topology SELECT * FROM topology_legacy")
            conn.execute("DROP TABLE topology_legacy")
        conn.execute("INSERT OR IGNORE INTO topology VALUES (1, 0, ?)", (Graph().model_dump_json(),))
        conn.execute("""CREATE TABLE IF NOT EXISTS topology_backups (
            id INTEGER PRIMARY KEY, map_id INTEGER NOT NULL REFERENCES topology(id),
            revision INTEGER NOT NULL, created_at REAL NOT NULL, body TEXT NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS topology_backups_map ON topology_backups(map_id, id)")
        old_windows = conn.execute("SELECT sql FROM sqlite_master WHERE name='maintenance_windows'").fetchone()
        migrate_windows = old_windows is not None and "AUTOINCREMENT" not in old_windows[0].upper()
        if migrate_windows:
            conn.execute("ALTER TABLE maintenance_windows RENAME TO maintenance_windows_old")
        conn.execute("""CREATE TABLE IF NOT EXISTS maintenance_windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT, map_id INTEGER NOT NULL REFERENCES topology(id),
            node_id TEXT, site TEXT, since REAL NOT NULL, until REAL NOT NULL, reason TEXT NOT NULL,
            suppress_mail INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0,
            CHECK(since<until), CHECK((node_id IS NULL)<>(site IS NULL))
        )""")
        if migrate_windows:
            conn.execute("INSERT INTO maintenance_windows SELECT *, 0 FROM maintenance_windows_old")
            conn.execute("DROP TABLE maintenance_windows_old")
            # Move past identifiers from legacy tabs, including previously deleted windows.
            conn.execute("UPDATE sqlite_sequence SET seq=max(seq, ?) WHERE name='maintenance_windows'", (2 ** 40,))
            conn.execute("INSERT INTO sqlite_sequence SELECT 'maintenance_windows', ? WHERE NOT EXISTS ("
                         "SELECT 1 FROM sqlite_sequence WHERE name='maintenance_windows')", (2 ** 40,))
        conn.execute("CREATE INDEX IF NOT EXISTS maintenance_map_time ON maintenance_windows(map_id, until, since)")
        probes = {column[1] for column in conn.execute("PRAGMA table_info(probes)")}
        legacy_probes = probes and "map_id" not in probes
        if legacy_probes:
            conn.execute("ALTER TABLE probes RENAME TO probes_legacy")
        conn.execute("""CREATE TABLE IF NOT EXISTS probes (
            map_id INTEGER NOT NULL REFERENCES topology(id), target TEXT NOT NULL,
            status TEXT NOT NULL, checked_at REAL NOT NULL, rtt_ms REAL, detail TEXT NOT NULL,
            PRIMARY KEY (map_id, target)
        )""")
        if legacy_probes:
            conn.execute("INSERT INTO probes SELECT 1, * FROM probes_legacy")
            conn.execute("DROP TABLE probes_legacy")

        conn.execute("""CREATE TABLE IF NOT EXISTS probe_memberships (
            map_id INTEGER NOT NULL REFERENCES topology(id),
            node_id TEXT NOT NULL, target TEXT NOT NULL, generation INTEGER NOT NULL, observed_at REAL,
            PRIMARY KEY(map_id, node_id, target)
        ) WITHOUT ROWID""")

    def for_map(self, map_id):
        return self if map_id == 1 else MapStore(self.conn, self.clock, map_id)

    @staticmethod
    def read_map(path, map_id, read):
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            return read(MapStore(conn, time.time, map_id))

    def sizes(self):
        if self.path == ":memory:":
            return {"database": 0, "wal": 0}
        def size(suffix):
            try:
                return Path(self.path + suffix).stat().st_size
            except FileNotFoundError:
                return 0
        return {"database": size(""), "wal": size("-wal")}

    def optimize(self):
        now = self.clock()
        if now < self.next_optimize:
            return
        self.next_optimize = now + DAY
        self.conn.execute("PRAGMA optimize")
        if self.sizes()["wal"] > 64 * 1024 * 1024:
            timeout = self.conn.execute("PRAGMA busy_timeout").fetchone()[0]
            try:
                self.conn.execute("PRAGMA busy_timeout=25")
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            finally:
                self.conn.execute(f"PRAGMA busy_timeout={timeout}")

    def close(self):
        try:
            self.conn.execute("PRAGMA optimize")
        finally:
            self.conn.close()
