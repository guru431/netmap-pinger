"""Export one map and its measurements, or restore it as an archived personal map."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import math
import os
import time
from pathlib import Path
import sqlite3
import tempfile

from .accounts import Accounts
from .history import History, MAP_PAUSES, STATES
from .model import Graph, address
from .statistics import HISTOGRAM_SCALE, RETENTION, histogram_code
from .store import Store, SCHEMA_VERSION, writer_lock

VERSION = 3
CONTEXT = ("node_id", "changed_at", "name", "site", "added")
WORK = ("node_id", "site", "since", "until", "reason")
HISTORY = ("id", "map_id", "node_id", "node_name", "target", "status", "started_at",
           "last_at", "ended_at", "initial", "detail")
DETAIL = ("history_id", "observed_at", "detail")
STATISTICS = ("map_id", "target", "resolution", "bucket", "sent", "received", "errors",
              "minimum", "maximum", "total", "squares", "histogram", "first_at", "last_at")


def read_only(path):
    conn = sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn


def select(conn, table, columns):
    return conn.execute(f"SELECT {','.join(columns)} FROM {table}")


def export_backup(database, map_id, output, *, clock=time.time):
    if not output.parent.is_dir():
        raise NotADirectoryError(f"Expected an existing backup directory at {output.parent}")
    if output.exists():
        raise FileExistsError(output)
    with closing(read_only(database)) as source, tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        source.execute("BEGIN")
        row = source.execute("SELECT body FROM topology WHERE id=?", (map_id,)).fetchone()
        if row is None:
            raise ValueError("Map does not exist")
        graph = Graph.model_validate_json(row["body"])
        graph.settings.netwatch_recipient = ""
        staged = Path(scratch) / "map.sqlite"
        with closing(sqlite3.connect(staged)) as archive, archive:
            archive.execute("CREATE TABLE map_data (version, map_id, graph, captured_at)")
            latest = source.execute("""SELECT MAX(t) FROM (
                SELECT max(coalesce(ended_at,last_at)) t FROM history WHERE map_id=?
                UNION ALL SELECT max(last_at) FROM probe_statistics WHERE map_id=?)""", (map_id, map_id)).fetchone()[0]
            captured = max(clock(), latest if latest is not None else -math.inf)
            archive.execute("INSERT INTO map_data VALUES (?,?,?,?)", (VERSION, map_id, graph.model_dump_json(), captured))
            for table, columns in (("node_context", CONTEXT), ("maintenance_windows", WORK)):
                archive.execute(f"CREATE TABLE {table} ({','.join(columns)})")
                if source.execute("SELECT 1 FROM sqlite_schema WHERE name=?", (table,)).fetchone():
                    sql = f"SELECT {','.join(columns)} FROM {table} WHERE map_id=?"
                    rows = (source.execute(sql + " AND until<=?", (map_id, captured))
                            if table == "maintenance_windows" else source.execute(sql + " ORDER BY rowid", (map_id,)))
                    archive.executemany(f"INSERT INTO {table} VALUES ({','.join('?' for _ in columns)})", rows)
            has_bindings = source.execute("SELECT 1 FROM sqlite_schema WHERE name='probe_bindings'").fetchone()
            bindings = source.execute("""SELECT node_id,target,bound_at FROM probe_bindings
                WHERE map_id=?""", (map_id,)).fetchall() if has_bindings else []
            if bindings:
                archive.execute("CREATE TABLE probe_bindings (node_id,target,bound_at)")
                archive.executemany("INSERT INTO probe_bindings VALUES (?,?,?)", bindings)
            for table, columns, where in (
                ("history", HISTORY, "map_id=? ORDER BY id"),
                ("history_detail", DETAIL, "history_id IN (SELECT id FROM history WHERE map_id=?)"),
                ("probe_statistics", STATISTICS, "map_id=?"),
            ):
                archive.execute(f"CREATE TABLE {table} ({','.join(columns)})")
                rows = source.execute(f"SELECT {','.join(columns)} FROM {table} WHERE {where}", (map_id,))
                archive.executemany(f"INSERT INTO {table} VALUES ({','.join('?' for _ in columns)})", rows)
        staged.chmod(0o600)
        # Exclusive publication on the same filesystem leaves an existing backup intact.
        output.hardlink_to(staged)


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def valid_target(value):
    return isinstance(value, str) and address(value) == value


def restore_history(archive, conn, source_id, map_id, captured_at):
    identifiers = {}
    for row in archive.execute(f"SELECT {','.join(HISTORY)} FROM history ORDER BY id"):
        ident, source, node, name, target, status, start, last, end, initial, detail = tuple(row)
        if (type(ident) is not int or ident <= 0 or ident in identifiers or type(source) is not int or source != source_id
                or not isinstance(node, str) or not node or not isinstance(name, str)
                or (target != "" and not valid_target(target)) or status not in STATES
                or not all(map(number, (start, last))) or last < start
                or (end is not None and (not number(end) or end < last))
                or (captured_at is not None and (last if end is None else end) > captured_at)
                or type(initial) is not int or initial not in (0, 1) or not isinstance(detail, str)):
            raise ValueError("Invalid history interval")
        dest = conn.execute("""INSERT INTO history
            (map_id,node_id,node_name,target,status,started_at,last_at,ended_at,initial,detail)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", (map_id, node, name, target, status, start, last, end, initial, detail))
        identifiers[ident] = (dest.lastrowid, start, last)
    overlap = conn.execute("""WITH periods AS (
        SELECT started_at, max(coalesce(ended_at, 1e999)) OVER (
            PARTITION BY node_id, target
            ORDER BY started_at, id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS previous_end FROM history WHERE map_id=?
    ) SELECT 1 FROM periods WHERE started_at < previous_end LIMIT 1""", (map_id,)).fetchone()
    if overlap:
        raise ValueError("Overlapping history intervals")
    for ident, observed, detail in select(archive, "history_detail", DETAIL):
        if type(ident) is not int or ident not in identifiers or not number(observed) or not isinstance(detail, str):
            raise ValueError("Invalid history detail reference")
        dest, start, last = identifiers[ident]
        if not start <= observed <= last:
            raise ValueError("History detail is outside its interval")
        conn.execute("INSERT INTO history_detail VALUES (?,?,?)", (dest, observed, detail))


def restore_statistics(archive, conn, source_id, map_id, captured_at):
    for row in select(archive, "probe_statistics", STATISTICS):
        source, target, step, bucket, sent, received, errors, lo, hi, total, squares, packed, first, last = tuple(row)
        if (type(source) is not int or source != source_id or not valid_target(target) or type(step) is not int or step not in RETENTION
                or type(bucket) is not int or bucket % step
                or not all(type(count) is int and count >= 0 for count in (sent, received, errors))
                or sent + errors == 0 or received > sent or not all(map(number, (first, last, total, squares)))
                or (captured_at is not None and last > captured_at)
                or not bucket <= first <= last < bucket + step or min(total, squares) < 0
                or not isinstance(packed, str)):
            raise ValueError("Invalid ICMP statistics bucket")
        histogram = json.loads(packed)
        if (not isinstance(histogram, dict)
                or any(not code.isascii() or not code.isdigit() or len(code) > 5 or int(code) > 11356 or str(int(code)) != code
                       or type(count) is not int or count <= 0 for code, count in histogram.items())
                or sum(histogram.values()) > received
                or (histogram and (not number(lo) or not number(hi) or not 0 <= lo <= hi))
                or (not histogram and (lo is not None or hi is not None or total or squares))):
            raise ValueError("Invalid ICMP latency histogram")
        count = sum(histogram.values())
        if count:
            codes = sorted((int(code), amount) for code, amount in histogram.items())
            if codes[0][0] != histogram_code(lo) or codes[-1][0] != histogram_code(hi):
                raise ValueError("ICMP latency histogram disagrees with the observed range")
            # Bound moments using the quantized bucket ranges, intersected with extrema.
            boundaries = [(max(lo, math.expm1((code - .5) / HISTOGRAM_SCALE)) if code else lo,
                           min(hi, math.expm1((code + .5) / HISTOGRAM_SCALE)), amount)
                          for code, amount in codes]
            low_total = sum(left * amount for left, _, amount in boundaries)
            high_total = sum(right * amount for _, right, amount in boundaries)
            low_squares = sum(left * left * amount for left, _, amount in boundaries)
            high_squares = sum(right * right * amount for _, right, amount in boundaries)
            if any(not low <= value <= high and not math.isclose(value, low, rel_tol=1e-8)
                   and not math.isclose(value, high, rel_tol=1e-8)
                   for value, low, high in ((total, low_total, high_total), (squares, low_squares, high_squares))):
                raise ValueError("ICMP latency sums disagree with the histogram")
            mean = total / count
            mean_square = squares / count
            # Normalize the comparisons to the observed range to allow for floating-point sums.
            low_square, high_square = lo * lo, hi * hi
            if not all(map(math.isfinite, (low_square, high_square))):
                raise ValueError("Invalid ICMP latency range")
            low_mean, high_mean = lo + (hi - lo) / count, hi - (hi - lo) / count
            low_moment = max(mean * mean, low_square + (high_square - low_square) / count)
            high_moment = high_square - (high_square - low_square) / count
            if ((mean < low_mean and not math.isclose(mean, low_mean, rel_tol=1e-8)) or
                    (mean > high_mean and not math.isclose(mean, high_mean, rel_tol=1e-8)) or
                    (mean_square < low_moment and not math.isclose(mean_square, low_moment, rel_tol=1e-8)) or
                    (mean_square > high_moment and not math.isclose(mean_square, high_moment, rel_tol=1e-8))):
                raise ValueError("ICMP latency sums disagree with the observed range")
        conn.execute("INSERT INTO probe_statistics VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (map_id, *tuple(row)[1:]))


def destination_owner(conn, username):
    tables = {row["name"] for row in conn.execute("PRAGMA main.table_list") if row["type"] == "table"}
    if ("map_data" in tables or conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION
            or not {"topology", "probes", "history", "history_detail", "probe_statistics", "probe_bindings",
                    "users", "admin_audit", "personal_usage", "node_context", "maintenance_windows",
                    "sessions", "map_users", "map_groups", "group_members", "user_groups", "map_owners",
                    "map_archives", "map_probe_policy", "personal_probe_defaults", "probe_memberships",
                    "topology_backups", "released_bindings"} <= tables):
        raise ValueError("Destination must be an initialized Netmap database with the current schema")
    owner = Accounts(conn, initialize=False).user(username)
    if owner is None or owner["disabled"]:
        raise ValueError("Choose an existing active owner")
    return owner


def restore_archive(database, archive, username):
    tables = {row["name"] for row in archive.execute("PRAGMA main.table_list") if row["type"] == "table"}
    if not {"map_data", "history", "history_detail", "probe_statistics"} <= tables:
        raise ValueError("Not a map backup")
    header, = select(archive, "map_data", ("version", "map_id", "graph")).fetchmany(2)
    version, source_id, raw_graph = tuple(header)
    if type(version) is not int or version not in (1, 2, VERSION) or type(source_id) is not int or source_id <= 0:
        raise ValueError("Unsupported map backup version")
    if version >= 3 and not {"node_context", "maintenance_windows"} <= tables:
        raise ValueError("Incomplete map backup")
    captured_at = archive.execute("SELECT captured_at FROM map_data").fetchone()[0] if version >= 2 else None
    if version >= 2 and not number(captured_at):
        raise ValueError("Invalid map backup snapshot time")
    graph = Graph.model_validate_json(raw_graph)
    revision = graph.revision
    graph.revision = 0
    graph.settings.netwatch_recipient = ""
    with closing(read_only(Path(database))) as conn:
        destination_owner(conn, username)
    destination = Path(database).resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(destination, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA foreign_keys=ON")
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            owner = destination_owner(conn, username)
            accounts = Accounts(conn, initialize=False)
            map_id = accounts.insert_map(graph, owner["id"])
            conn.execute("INSERT INTO map_archives VALUES (?)", (map_id,))
            accounts.check_storage(owner["id"])
            accounts.audit({"username": "cli"}, "restore_map_backup", map_id=map_id)
            restore_history(archive, conn, source_id, map_id, captured_at)
            if version >= 3:
                for node, ts, name, site, added in select(archive, "node_context", CONTEXT):
                    if (not isinstance(node, str) or not node or not number(ts) or type(added) is not int or added not in (0, 1)
                            or not ((name is None and site is None) or (isinstance(name, str) and isinstance(site, str)))):
                        raise ValueError("Invalid node context")
                    conn.execute("INSERT INTO node_context VALUES (?,?,?,?,?,?)", (map_id, node, ts, name, site, added))
                for node, site, start, end, reason in select(archive, "maintenance_windows", WORK):
                    if (not number(start) or not number(end) or not start < end <= captured_at
                            or (node is None) == (site is None) or not isinstance(node or site, str)
                            or not (node or site) or not isinstance(reason, str) or not reason.strip()):
                        raise ValueError("Invalid completed maintenance")
                    conn.execute("""INSERT INTO maintenance_windows (map_id,node_id,site,since,until,reason,suppress_mail)
                                    VALUES (?,?,?,?,?,?,0)""", (map_id, node, site, start, end, reason))
            restore_statistics(archive, conn, source_id, map_id, captured_at)
            if "probe_bindings" in tables:
                addresses = {(node.id, target) for node in graph.nodes for target in node.addresses}
                for node_id, target, bound_at in select(archive, "probe_bindings", ("node_id", "target", "bound_at")):
                    if (node_id, target) not in addresses or not number(bound_at):
                        raise ValueError("Invalid address binding")
                    conn.execute("INSERT INTO probe_bindings VALUES (?,?,?,?)", (map_id, node_id, target, bound_at))
            last = conn.execute("SELECT max(last_at) FROM history WHERE map_id=?", (map_id,)).fetchone()[0]
            if last is not None:
                pause_at = max(last, captured_at) if captured_at is not None else last
                history = History(conn, map_id)
                for row in conn.execute("SELECT * FROM history WHERE map_id=? AND ended_at IS NULL", (map_id,)).fetchall():
                    if row["status"] == "unmonitored" or (row["status"] == "paused" and row["detail"] in MAP_PAUSES.values()):
                        continue
                    history.record(row["node_id"], row["node_name"], row["target"], "paused",
                                   pause_at, graph.settings.interval * 3, MAP_PAUSES["archived"])
    return map_id, source_id, revision


def restore_backup(database, input_file, username, *, allow_owner_mismatch=False):
    database = Path(database).resolve(strict=True)
    if os.name == "posix" and not allow_owner_mismatch and database.stat().st_uid != os.geteuid():
        raise PermissionError("Run as the database owner or use --allow-owner-mismatch")
    with writer_lock(database), closing(read_only(input_file)) as archive:
        if Path(str(database) + ".deploying").exists():
            raise ValueError("Deployment in progress")
        archive.execute("BEGIN")
        map_id, _, _ = restore_archive(database, archive, username)
        return map_id


def verify_backup(input_file):
    with tempfile.TemporaryDirectory() as scratch, closing(read_only(input_file)) as archive:
        database = Path(scratch) / "verify.sqlite"
        with closing(Store(database)) as store:
            Accounts(store.conn).create_initial_admin("verification", "verification")
        archive.execute("BEGIN")
        map_id, source_id, revision = restore_archive(database, archive, "verification")
        history = archive.execute("SELECT count(*), min(started_at), max(last_at) FROM history").fetchone()
        pauses = archive.execute("SELECT count(*) FROM history WHERE status='paused'").fetchone()[0]
        with closing(read_only(database)) as verified:
            graph = Graph.model_validate_json(verified.execute(
                "SELECT body FROM topology WHERE id=?", (map_id,)).fetchone()[0])
            restored = verified.execute("SELECT count(*) FROM history WHERE status='paused' AND map_id=?", (map_id,)).fetchone()[0]
            work = verified.execute("SELECT count(*) FROM maintenance_windows WHERE map_id=?", (map_id,)).fetchone()[0]
            statistics = verified.execute("""SELECT count(*), min(first_at), max(last_at)
                FROM probe_statistics WHERE map_id=?""", (map_id,)).fetchone()
            return {"verified": True, "name": graph.name, "source_map_id": source_id,
                    "source_revision": revision, "nodes": len(graph.nodes),
                    "added_pauses": restored - pauses, "completed_maintenance": work,
                    "excluded": ["accounts", "permissions", "policies", "live_probes", "topology_versions",
                                 "mail_recipient", "mail_queue", "mail_pauses", "ongoing_and_future_maintenance"],
                    "history": dict(zip(("intervals", "first_at", "last_at"), history)),
                    "statistics": dict(zip(("buckets", "first_at", "last_at"), statistics))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=os.environ.get("NETMAP_DB"), help="Database (default NETMAP_DB)")
    subcommands = parser.add_subparsers(dest="action", required=True)
    export = subcommands.add_parser("export")
    export.add_argument("--map-id", type=int, required=True)
    export.add_argument("--output", type=Path, required=True)
    restore = subcommands.add_parser("restore")
    restore.add_argument("--input", type=Path, required=True)
    restore.add_argument("--owner", required=True)
    restore.add_argument("--allow-owner-mismatch", action="store_true")
    verify = subcommands.add_parser("verify")
    verify.add_argument("--input", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "verify":
            print(json.dumps(verify_backup(args.input), ensure_ascii=False))
            return
        if args.db is None:
            parser.error("--db is required for export and restore")
        database = args.db.resolve(strict=True)
        if args.action == "export":
            export_backup(database, args.map_id, args.output)
        else:
            if database.samefile(args.input):
                raise ValueError("The backup and destination database must be separate files")
            restored = restore_backup(database, args.input, args.owner, allow_owner_mismatch=args.allow_owner_mismatch)
            print(f"Restored archived map {restored}")
    except (OSError, sqlite3.Error, ValueError, OverflowError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
