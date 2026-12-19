"""Durable observed-state intervals, including gaps in collection (not invented outages)."""
from __future__ import annotations

import base64
import json
import math
import sqlite3
from .timezones import zone_name
from collections import Counter, deque
from pathlib import Path

MAX_ROWS = 10000
MAX_BYTES = 16 * 1024 * 1024
TOO_MANY = "Слишком много событий. Сократите период."

STATES = {"up", "down", "partial", "error", "unknown", "stale", "gap", "paused", "unmonitored"}
INACTIVE = {"paused", "unmonitored", "unknown"}
MAP_PAUSES = {"archived": "Карта в архиве", "owner": "Владелец отключён", "quota": "Превышена квота опроса"}


class History:
    def __init__(self, conn, map_id):
        self.conn, self.map_id = conn, map_id

    @classmethod
    def read_database(cls, database, map_id, operation="query", *, resources=None, **query):
        uri = Path(database).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            conn.create_function("casefold", 1, str.casefold, deterministic=True)
            history = cls(conn, map_id)
            if "now" in query:
                from .store import MapStore
                store = MapStore(conn, None, map_id)
                latest = store.latest_observation()
                if latest is not None and latest >= query["now"]:
                    query["now"] = math.nextafter(latest, math.inf)
                if query.pop("open_end", False):
                    query["until"] = query["now"]
                if operation == "coincident":
                    query["sites"] = {node.id: node.site for node in store.graph().nodes}
            result = getattr(history, operation)(**query)
            if operation == "download":
                # The response may disconnect even before the generator's first iteration.
                resources.callback(conn.close)
                conn = None
            return result
        finally:
            if conn is not None:
                conn.close()

    def download(self, **query):
        rows = self._rows(**query)
        metadata = self._metadata(query["since"], query["until"], query["now"])
        metadata["timezone"] = zone_name()

        def stream():
            chunk = bytearray(json.dumps(metadata, ensure_ascii=False).encode()[:-1] + b',"items":[')
            total = count = 0
            try:
                for item in self._items(rows, query["since"], query["until"], query["now"]):
                    encoded = json.dumps(item, ensure_ascii=False).encode()
                    if total + len(chunk) + len(encoded) + 32 > MAX_BYTES or count >= MAX_ROWS:
                        raise ValueError(TOO_MANY)
                    if count:
                        chunk.extend(b",")
                    chunk.extend(encoded)
                    count += 1
                    if len(chunk) >= 65536:
                        yield bytes(chunk)
                        total += len(chunk)
                        chunk.clear()
            except ValueError as exc:
                if str(exc) != TOO_MANY:
                    raise
                yield bytes(chunk) + b'],"truncated":true}'
            else:
                yield bytes(chunk) + b"]}"

        return stream()

    def coincident(self, sites, **query):
        groups = {}
        rows = self._rows(**query)
        for index, item in enumerate(rows):
            if index >= MAX_ROWS:
                raise ValueError(TOO_MANY)
            site = sites.get(item["node_id"])
            if not site or item["status"] not in ("down", "error", "gap"):
                continue
            start, end = self._visible_bounds(item, query["since"], query["until"], query["now"])
            if start < end:
                groups.setdefault((site, item["status"]), []).append(dict(item, display_start=start, display_end=end))
        combined = []
        for (site, status), items in groups.items():
            items.sort(key=lambda item: (item["display_start"], item["display_end"], item["id"]))
            members = []
            for item in items:
                if members and item["display_start"] >= end:
                    if len({member["node_id"] for member in members}) > 1:
                        combined.append({"site": site, "status": status, "since": start,
                                         "until": end, "members": members})
                    members = []
                if not members:
                    start, end = item["display_start"], item["display_end"]
                end = max(end, item["display_end"])
                members.append({key: item[key] for key in ("id", "node_id", "node_name", "started_at", "last_at",
                                                           "display_start", "display_end")})
            if len({member["node_id"] for member in members}) > 1:
                combined.append({"site": site, "status": status, "since": start, "until": end, "members": members})
        for group in combined:
            active = Counter()
            last, overlap, peak = group["since"], 0, 0
            for ts, delta, node in sorted((member[key], delta, member["node_id"])
                                          for member in group["members"]
                                          for key, delta in (("display_start", 1), ("display_end", -1))):
                if len(active) >= 2:
                    overlap += ts - last
                active[node] += delta
                if not active[node]:
                    del active[node]
                peak = max(peak, len(active))
                last = ts
            group.update(overlap_seconds=overlap, peak_nodes=peak)
        return {"items": sorted(combined, key=lambda group: (-group["since"], group["site"], group["status"]))}

    @staticmethod
    def initialize(conn, clock):
        if not conn.execute("SELECT 1 FROM sqlite_schema WHERE name='node_context'").fetchone():
            conn.execute("""CREATE TABLE node_context (
                map_id INTEGER NOT NULL, node_id TEXT NOT NULL, changed_at REAL NOT NULL,
                name TEXT, site TEXT, added INTEGER NOT NULL)""")
            conn.execute("CREATE INDEX node_context_time ON node_context(map_id,node_id,changed_at)")
            # Start tracking existing nodes at migration. Their earlier site membership is unknown.
            if conn.execute("SELECT 1 FROM topology WHERE json_array_length(body,'$.nodes')>0").fetchone():
                conn.execute("""INSERT INTO node_context
                    SELECT t.id,json_extract(n.value,'$.id'),?,json_extract(n.value,'$.name'),
                           coalesce(json_extract(n.value,'$.site'),''),0
                    FROM topology t, json_each(t.body,'$.nodes') n""", (clock(),))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY,
                node_id TEXT NOT NULL, node_name TEXT NOT NULL, target TEXT NOT NULL,
                status TEXT NOT NULL, started_at REAL NOT NULL, last_at REAL NOT NULL,
                ended_at REAL, initial INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
                map_id INTEGER NOT NULL DEFAULT 1,
                CHECK(last_at >= started_at), CHECK(ended_at IS NULL OR ended_at >= started_at)
            )
        """)
        if "map_id" not in {column[1] for column in conn.execute("PRAGMA table_info(history)")}:
            conn.execute("ALTER TABLE history ADD COLUMN map_id INTEGER NOT NULL DEFAULT 1")
            conn.execute("DROP INDEX IF EXISTS history_open")
            conn.execute("DROP INDEX IF EXISTS history_node_time")
            conn.execute("DROP INDEX IF EXISTS history_time")
            conn.execute("DROP INDEX IF EXISTS history_end")
        conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS history_open ON history(map_id, node_id, target)
                        WHERE ended_at IS NULL""")
        conn.execute("CREATE INDEX IF NOT EXISTS history_node_time ON history(map_id, node_id, target, started_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS history_target_time ON history(map_id, target, started_at, node_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS history_time ON history(map_id, started_at, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS history_end ON history(map_id, ended_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS history_node_end ON history(map_id,node_id,target,ended_at,started_at)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history_detail (
                history_id INTEGER NOT NULL REFERENCES history(id) ON DELETE CASCADE,
                observed_at REAL NOT NULL, detail TEXT NOT NULL,
                PRIMARY KEY (history_id, observed_at)
            )
        """)

    def _insert(self, node_id, name, target, status, started, last, ended, initial, detail):
        self.conn.execute("""INSERT INTO history
            (map_id,node_id,node_name,target,status,started_at,last_at,ended_at,initial,detail)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                          (self.map_id, node_id, name, target, status, started, last, ended, int(initial), detail))

    def record(self, node_id: str, name: str, target: str, status: str, ts: float,
               gap_after: float, detail: str = ""):
        """Called inside the transaction that persists the corresponding measurement."""
        if status not in STATES or not math.isfinite(ts):
            raise ValueError("Invalid history state or timestamp")
        previous = self.conn.execute(
            "SELECT * FROM history WHERE map_id=? AND node_id=? AND target=? AND ended_at IS NULL",
            (self.map_id, node_id, target),
        ).fetchone()
        if previous is not None and ts < previous["last_at"]:
            return  # A backwards clock must not produce negative/overlapping intervals.
        initial = previous is None or previous["status"] in INACTIVE | {"gap"}
        if (previous is not None and previous["status"] not in INACTIVE | {"gap"}
                and ts - previous["last_at"] > gap_after):
            self.conn.execute("UPDATE history SET ended_at=last_at WHERE id=?", (previous["id"],))
            self._insert(node_id, name, target, "gap", previous["last_at"], ts, ts, False,
                         "В этот период измерений не было")
            previous, initial = None, True
        if (previous is not None and previous["status"] == status and previous["node_name"] == name
                and (status != "paused" or previous["detail"] == detail)):
            ident = previous["id"]
            if detail != previous["detail"]:
                # The history row retains the latest detail. Seed the first change
                # with the baseline so an older window never sees future details.
                self.conn.execute("INSERT OR IGNORE INTO history_detail VALUES (?,?,?)",
                                  (ident, previous["started_at"], previous["detail"]))
                self.conn.execute("""INSERT INTO history_detail VALUES (?,?,?)
                    ON CONFLICT(history_id, observed_at) DO UPDATE SET detail=excluded.detail""",
                                  (ident, ts, detail))
            self.conn.execute("UPDATE history SET last_at=?, detail=? WHERE id=?", (ts, detail, ident))
            return
        if previous is not None:
            self.conn.execute("UPDATE history SET ended_at=? WHERE id=?", (ts, previous["id"]))
        self._insert(node_id, name, target, status, ts, ts, None, initial, detail)

    @staticmethod
    def topology_state(node, target, previous_addresses):
        if node is None or not node.addresses or (target and target not in node.addresses):
            return "unmonitored"
        if not node.enabled:
            return "paused"
        if not target and not previous_addresses.intersection(node.addresses):
            return "unknown"
        return None

    def topology_changed(self, previous, graph, ts: float, gap_after: float):
        """Pause/removal closes monitored intervals without erasing earlier observations."""
        nodes = {node.id: node for node in graph.nodes}
        prior = {node.id: node for node in previous.nodes}
        for ident in prior.keys() | nodes.keys():
            old, new = prior.get(ident), nodes.get(ident)
            if old and new and (old.name, old.site) == (new.name, new.site):
                continue
            self.conn.execute("INSERT INTO node_context VALUES (?,?,?,?,?,?)",
                              (self.map_id, ident, ts, new.name if new else None, new.site if new else None, int(old is None)))
        prior_targets = {node.id: set(node.addresses) for node in previous.nodes}
        period_changed = previous.settings.interval != graph.settings.interval
        for row in self.conn.execute("SELECT * FROM history WHERE map_id=? AND ended_at IS NULL",
                                     (self.map_id,)).fetchall():
            node = nodes.get(row["node_id"])
            if row["status"] == "paused" and row["detail"] in MAP_PAUSES.values():
                continue
            status = self.topology_state(node, row["target"], prior_targets.get(row["node_id"], set()))
            if status is None:
                if row["status"] in {"paused", "unmonitored"} and row["detail"] not in MAP_PAUSES.values():
                    status = "unknown"
                else:
                    if (period_changed and row["status"] not in INACTIVE | {"gap"}
                            and ts - row["last_at"] > gap_after):
                        self.conn.execute("UPDATE history SET ended_at=last_at WHERE id=?", (row["id"],))
                        self._insert(node.id, node.name, row["target"], "gap", row["last_at"], row["last_at"],
                                     None, False, "Нет измерений после последнего замера")
                    continue
            self.record(row["node_id"], node.name if node else row["node_name"], row["target"],
                        status, max(ts, row["last_at"]), gap_after)

    def archive_changed(self, archived, ts, gap_after):
        self.pause_changed(archived, ts, gap_after, "Карта в архиве")

    def pause_changed(self, paused, ts, gap_after, reason):
        from .model import stored_graph
        nodes = {}
        if not paused:
            graph = self.conn.execute("SELECT body FROM topology WHERE id=?", (self.map_id,)).fetchone()
            if graph is None:
                raise ValueError("Map does not exist")
            nodes = {node.id: node for node in stored_graph(graph[0]).nodes}
        for row in self.conn.execute("SELECT * FROM history WHERE map_id=? AND ended_at IS NULL",
                                     (self.map_id,)).fetchall():
            if row["status"] == "unmonitored" or (paused and row["detail"] == reason):
                continue
            if not paused and row["detail"] not in MAP_PAUSES.values():
                continue
            status = "paused" if paused else self.topology_state(nodes.get(row["node_id"]), row["target"], set()) or "unknown"
            self.record(row["node_id"], row["node_name"], row["target"],
                        status, max(ts, row["last_at"]), gap_after,
                        reason if paused else "")

    def prune(self, before):
        # Keep the last site/name at the boundary, even if it is older than the retention window.
        self.conn.execute("""DELETE FROM history WHERE id IN (SELECT id FROM history
            WHERE map_id=? AND ended_at<? LIMIT 500)""", (self.map_id, before))
        self.conn.execute("""DELETE FROM maintenance_windows WHERE id IN (SELECT id FROM maintenance_windows
            WHERE map_id=? AND until<? LIMIT 500)""", (self.map_id, before))
        self.conn.execute("""DELETE FROM node_context WHERE rowid IN (SELECT c.rowid FROM node_context c
            WHERE c.map_id=? AND c.changed_at<? AND c.rowid<>(SELECT b.rowid FROM node_context b
            WHERE b.map_id=c.map_id AND b.node_id=c.node_id AND b.changed_at<=?
            ORDER BY b.changed_at DESC,b.rowid DESC LIMIT 1) LIMIT 500)""", (self.map_id, before, before))

    def since(self) -> float | None:
        return self.conn.execute("SELECT MIN(started_at) FROM history WHERE map_id=?", (self.map_id,)).fetchone()[0]

    def search(self, text, cursor=None):
        text = text.casefold()
        before, ident = self._cursor(cursor) if cursor else (None, None)
        rows = self.conn.execute("""WITH matched AS (
            SELECT id, node_id, node_name, target, started_at, ended_at, last_at,
                   row_number() OVER (PARTITION BY node_id, target ORDER BY
                       (instr(casefold(node_name), ?) > 0 AND target='') DESC, started_at DESC, id DESC) AS position
            FROM history WHERE map_id=? AND (instr(casefold(target), ?) > 0
                OR (target='' AND (instr(casefold(node_name), ?) > 0 OR instr(casefold(node_id), ?) > 0
                    OR node_id IN (SELECT node_id FROM node_context WHERE map_id=? AND name IS NOT NULL
                                   AND instr(casefold(name), ?) > 0))))
        ) SELECT id, node_id, node_name, target, started_at, ended_at, last_at
          FROM matched WHERE position=1 AND (? IS NULL OR (started_at, id) < (?, ?))
          ORDER BY started_at DESC, id DESC LIMIT 51
        """, (text, self.map_id, text, text, text, self.map_id, text, before, before, ident)).fetchall()
        return {"items": [dict(row) for row in rows[:50]],
                "next_cursor": self.cursor_for(rows[49]) if len(rows) > 50 else None}

    @staticmethod
    def cursor_for(row):
        return base64.urlsafe_b64encode(
            json.dumps([row["started_at"], row["id"]]).encode()).decode().rstrip("=")

    @staticmethod
    def _cursor(value):
        try:
            ts, ident = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
            if (type(ts) not in (int, float) or not math.isfinite(ts) or abs(ts) >= 2**63
                    or type(ident) is not int or not -(2**63) <= ident < 2**63 or ident == 0):
                raise ValueError
            return ts, ident
        except (ValueError, TypeError, UnicodeError, OverflowError) as exc:
            raise ValueError("Некорректная страница истории") from exc

    def _rows(self, *, since: float, until: float, now: float, stale_after: float,
              node_id: str | None = None, target: str | None = None, level="address",
              problems=False, cursor: str | None = None, limit=200, node_ids: list[str] | None = None,
              status=None, bounded=False):
        if not all(math.isfinite(v) for v in (since, until, now)) or since >= until:
            raise ValueError("Начало периода должно быть раньше конца")
        where = ["((started_at < ? AND COALESCE(ended_at,?) > max(started_at,?)) OR "
                 "(last_at=started_at AND COALESCE(ended_at,?)=started_at AND started_at BETWEEN ? AND ? "
                 "AND started_at<? AND status IN ('up','down','partial','error')))"]
        params = [min(until, now), now, since, now, since, now, until]
        if node_id:
            where.append("node_id=?"); params.append(node_id)
        elif node_ids is not None:
            if not node_ids or len(node_ids) > 200 or any(len(n) > 100 for n in node_ids):
                raise ValueError("Нужен список от 1 до 200 узлов")
            where.append("node_id IN (" + ",".join("?" for _ in node_ids) + ")")
            params.extend(node_ids)
        if level == "node":
            where.append("target=''")
        else:
            where.append("target<>''")
        if target is not None:
            where.append("target=?"); params.append(target)
        if problems:
            where.append("status IN ('down','partial','error','gap','stale')")
        if status is not None:
            where.append("status=?"); params.append(status)
        if cursor:
            before_ts, before_id = self._cursor(cursor)
            where.append("(started_at<? OR (started_at=? AND id<?))")
            params.extend([before_ts, before_ts, before_id])
        # A stopped collector cannot append rows. Project its unobserved tail as a gap,
        # without mutating the database or claiming that the last observed state continued.
        index = "history_end"
        restrict = ""
        selected = []
        if node_id or node_ids:
            index = "history_node_end" if target or level == "node" else "history_node_time"
            selected = [node_id] if node_id else node_ids
            restrict = " AND node_id IN (" + ",".join("?" for _ in selected) + ")"
        if target is not None or level == "node":
            if target and not selected:
                index = "history_target_time"
            restrict += " AND target=?"
            selected = [*selected, target if target is not None else ""]
        return self.conn.execute(f"""
            WITH observations AS (
                SELECT *, 0 AS interrupted FROM history INDEXED BY {index}
                WHERE map_id=? AND ended_at>=? AND started_at<=?{restrict}
                UNION ALL
                SELECT *, (status NOT IN ('paused','unmonitored','unknown','gap') AND last_at<?) AS interrupted
                FROM history INDEXED BY history_open WHERE map_id=? AND ended_at IS NULL AND started_at<=?{restrict}
            ), intervals AS (
                SELECT id,node_id,node_name,target,status,started_at,last_at,
                       CASE WHEN interrupted THEN last_at ELSE ended_at END AS ended_at,
                       initial,detail,interrupted FROM observations
                UNION ALL
                SELECT -id,node_id,node_name,target,'gap',last_at,?,NULL,0,
                       'Нет измерений после последнего замера',0 FROM observations WHERE interrupted
            )
            SELECT intervals.*, CASE WHEN interrupted THEN 'gap'
                    WHEN id > 0 AND ended_at IS NOT NULL THEN (
                        SELECT h.status FROM history h WHERE h.map_id=? AND h.node_id=intervals.node_id
                        AND h.target=intervals.target AND h.started_at=intervals.ended_at
                        AND h.id>intervals.id ORDER BY h.id LIMIT 1
                    ) END AS next_status
            FROM intervals WHERE """ + " AND ".join(where)
            + " ORDER BY started_at DESC,id DESC LIMIT ?",
            [self.map_id, since, min(until, now), *selected, now - stale_after, self.map_id,
             min(until, now), *selected, now, self.map_id, *params, (limit if bounded else MAX_ROWS) + 1],
        )

    @staticmethod
    def _visible_bounds(row, since, until, now):
        end = row["ended_at"] if row["ended_at"] is not None else now
        return max(row["started_at"], since), min(end, until, now)

    def _items(self, rows, since, until, now):
        while batch := rows.fetchmany(500):
            yield from self._render(batch, since, until, now)

    def _render(self, rows, since, until, now):
        items = []
        by_id = {}
        for row in rows:
            item = dict(row)
            stale = bool(row["interrupted"])
            end = row["ended_at"] if row["ended_at"] is not None else now
            display_start, display_end = self._visible_bounds(row, since, until, now)
            item.update(stale=stale, ongoing=row["ended_at"] is None and not stale,
                        duration=max(0, end - row["started_at"]),
                        display_start=display_start, display_end=display_end,
                        display_duration=max(0, display_end - display_start), detail_changes=[])
            items.append(item)
            by_id[row["id"]] = item
        if by_id:
            ids = ",".join("?" for _ in by_id)
            baseline = self.conn.execute(f"""SELECT h.id,
                (SELECT detail FROM history_detail d WHERE d.history_id=h.id
                 AND d.observed_at<=max(h.started_at,?) ORDER BY observed_at DESC LIMIT 1)
                FROM history h WHERE h.id IN ({ids})""", [since, *by_id])
            for ident, detail in baseline:
                if detail is not None:
                    by_id[ident]["detail"] = detail
            changes = self.conn.execute(f"""SELECT history_id, observed_at, detail FROM history_detail
                WHERE history_id IN ({ids}) AND observed_at>? AND observed_at<? AND observed_at<=?
                ORDER BY history_id, observed_at LIMIT 5001""", [*by_id, since, until, now])
            for index, change in enumerate(changes):
                if index == 5000 or len(by_id[change["history_id"]]["detail_changes"]) >= 500:
                    raise ValueError(TOO_MANY)
                item = by_id[change["history_id"]]
                ts, detail = change["observed_at"], change["detail"]
                if ts <= item["display_start"]:
                    item["detail"] = detail
                else:
                    item["detail_changes"].append({"observed_at": ts, "detail": detail})
        return items

    def _metadata(self, since, until, now):
        return {"since": since, "until": until, "server_time": now, "recorded_since": self.since()}

    def query(self, *, node_id=None, target=None, level="address", limit=200, cursor=None, **query):
        filters = dict(query, node_id=node_id, target=target, level=level)
        rows = self._rows(limit=limit, cursor=cursor, bounded=True, **filters).fetchall()
        since, until, now = (query[key] for key in ("since", "until", "now"))
        items = self._render(rows[:limit], since, until, now)
        summary = None
        display = {}
        if not cursor and node_id and (level == "node" or target):
            summary = self.coverage(display=display, **(filters | {"problems": False, "status": None}))
        next_cursor = None
        if len(rows) > limit:
            next_cursor = self.cursor_for(rows[limit - 1])
        return {"items": items, "next_cursor": next_cursor, "summary": summary,
                **display, **self._metadata(since, until, now)}

    def work_spans(self, node_id, since, end):
        site_row = self.conn.execute("""SELECT json_extract(node.value, '$.site') FROM topology,
            json_each(topology.body, '$.nodes') node WHERE topology.id=? AND json_extract(node.value, '$.id')=?""",
                                     (self.map_id, node_id)).fetchone()
        changes = list(self.conn.execute("""SELECT changed_at,site,added FROM node_context
            WHERE map_id=? AND node_id=? ORDER BY changed_at,rowid LIMIT 10001""", (self.map_id, node_id)))
        if len(changes) > MAX_ROWS:
            raise ValueError(TOO_MANY)
        # A map migrated from a schema without membership history has only its current site.
        spans = []
        legacy = False
        for left, right, site in self.conn.execute("""SELECT since, until, site FROM maintenance_windows
            WHERE map_id=? AND (node_id=? OR site IS NOT NULL) AND since<? AND until>?""",
                                                   (self.map_id, node_id, end, since)):
            left, right = max(left, since), min(right, end)
            if not site:
                spans.append((left, right))
                continue
            first = changes[0][0] if changes else end
            if left < first and (not changes or not changes[0]["added"]) and site_row and site_row[0] == site:
                legacy = True
                spans.append((left, min(first, right)))
            for i, (start, name, _) in enumerate(changes):
                if start >= right:
                    break
                stop = changes[i+1][0] if i+1 < len(changes) else end
                if name == site and stop > max(start, left):
                    spans.append((max(start, left), min(stop, right)))
                    if len(spans) > MAX_ROWS:
                        raise ValueError(TOO_MANY)
        windows = []
        for left, right in sorted(spans):
            if windows and left <= windows[-1][1]:
                windows[-1][1] = max(right, windows[-1][1])
            else:
                windows.append([left, right])
        return windows, legacy

    def coverage(self, *, since, until, now, node_id, display, **query):
        end = max(since, min(until, now))
        windows, legacy = self.work_spans(node_id, since, end) if end > since else ([], False)
        timeline = []
        display.update(timeline=timeline, work_spans=windows, legacy_site=legacy)
        remaining = deque(reversed(windows))
        durations = {}
        maintenance = sum(right - left for left, right in windows)
        during_work = {}
        rows = self._rows(since=since, until=until, now=now, node_id=node_id, **query)
        for index, row in enumerate(rows):
            if index >= MAX_ROWS:
                raise ValueError(TOO_MANY)
            left, right = self._visible_bounds(row, since, until, now)
            if left >= right:
                continue
            status = row["status"]
            timeline.append([left, right, status, row["id"]])
            durations[status] = durations.get(status, 0) + right - left
            while remaining and remaining[0][0] >= right:
                remaining.popleft()
            for work_left, work_right in remaining:
                if work_right <= left:
                    break
                overlap = max(0, min(right, work_right) - max(left, work_left))
                during_work[status] = during_work.get(status, 0) + overlap
        return {"duration": end - since, "states": durations,
                "observed": sum(durations.get(state, 0) for state in ("up", "down", "partial")),
                "maintenance": maintenance, "states_during_maintenance": during_work}
