"""Export one map and its measurements, or restore it as an archived personal map."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import math
from pathlib import Path
import sqlite3
import tempfile

from .accounts import Accounts
from .history import STATES
from .model import Graph, address
from .statistics import RETENTION
from .store import Store

VERSION = 1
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


def export_backup(database, map_id, output):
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
            archive.execute("CREATE TABLE map_data (version, map_id, graph)")
            archive.execute("INSERT INTO map_data VALUES (?,?,?)", (VERSION, map_id, graph.model_dump_json()))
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


def restore_history(archive, conn, source_id, map_id):
    identifiers = {}
    for row in archive.execute(f"SELECT {','.join(HISTORY)} FROM history ORDER BY id"):
        ident, source, node, name, target, status, start, last, end, initial, detail = tuple(row)
        if (type(ident) is not int or ident <= 0 or ident in identifiers or source != source_id
                or not isinstance(node, str) or not node or not isinstance(name, str)
                or (target != "" and not valid_target(target)) or status not in STATES
                or not all(map(number, (start, last))) or last < start
                or (end is not None and (not number(end) or end < last))
                or initial not in (0, 1) or not isinstance(detail, str)):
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
        if ident not in identifiers or not number(observed) or not isinstance(detail, str):
            raise ValueError("Invalid history detail reference")
        dest, start, last = identifiers[ident]
        if not start <= observed <= last:
            raise ValueError("History detail is outside its interval")
        conn.execute("INSERT INTO history_detail VALUES (?,?,?)", (dest, observed, detail))


def restore_statistics(archive, conn, source_id, map_id):
    for row in select(archive, "probe_statistics", STATISTICS):
        source, target, step, bucket, sent, received, errors, lo, hi, total, squares, packed, first, last = tuple(row)
        if (source != source_id or not valid_target(target) or step not in RETENTION
                or type(bucket) is not int or bucket % step
                or not all(type(count) is int and count >= 0 for count in (sent, received, errors))
                or received > sent or not all(map(number, (first, last, total, squares)))
                or not bucket <= first <= last < bucket + step or min(total, squares) < 0
                or not isinstance(packed, str)):
            raise ValueError("Invalid ICMP statistics bucket")
        histogram = json.loads(packed)
        if (not isinstance(histogram, dict)
                or any(not code.isascii() or not code.isdigit() or len(code) > 5 or int(code) > 11356
                       or type(count) is not int or count <= 0 for code, count in histogram.items())
                or sum(histogram.values()) > received
                or (histogram and (not number(lo) or not number(hi) or not 0 <= lo <= hi))
                or (not histogram and (lo is not None or hi is not None or total or squares))):
            raise ValueError("Invalid ICMP latency histogram")
        count = sum(histogram.values())
        if count:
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


def restore_archive(database, archive, username):
    tables = {row["name"] for row in archive.execute("PRAGMA main.table_list") if row["type"] == "table"}
    if not {"map_data", "history", "history_detail", "probe_statistics"} <= tables:
        raise ValueError("Not a map backup")
    header, = select(archive, "map_data", ("version", "map_id", "graph")).fetchmany(2)
    version, source_id, raw_graph = tuple(header)
    if version != VERSION or type(source_id) is not int or source_id <= 0:
        raise ValueError("Unsupported map backup version")
    graph = Graph.model_validate_json(raw_graph)
    revision = graph.revision
    graph.revision = 0
    graph.settings.netwatch_recipient = ""
    with closing(Store(database)) as store:
        accounts = Accounts(store.conn)
        with store.conn:
            store.conn.execute("BEGIN IMMEDIATE")
            owner = accounts.user(username)
            if owner is None or owner["disabled"]:
                raise ValueError("Choose an existing active owner")
            map_id = accounts.insert_map(graph, owner["id"])
            store.conn.execute("INSERT INTO map_archives VALUES (?)", (map_id,))
            restore_history(archive, store.conn, source_id, map_id)
            restore_statistics(archive, store.conn, source_id, map_id)
            if "probe_bindings" in tables:
                addresses = {(node.id, target) for node in graph.nodes for target in node.addresses}
                for node_id, target, bound_at in select(archive, "probe_bindings", ("node_id", "target", "bound_at")):
                    if (node_id, target) not in addresses or not number(bound_at):
                        raise ValueError("Invalid address binding")
                    store.conn.execute("INSERT INTO probe_bindings VALUES (?,?,?,?)", (map_id, node_id, target, bound_at))
    return map_id, source_id, revision


def restore_backup(database, input_file, username):
    with closing(read_only(input_file)) as archive:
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
        with closing(read_only(database)) as verified:
            graph = Graph.model_validate_json(verified.execute(
                "SELECT body FROM topology WHERE id=?", (map_id,)).fetchone()[0])
            history = verified.execute("""SELECT count(*), min(started_at), max(last_at)
                FROM history WHERE map_id=?""", (map_id,)).fetchone()
            statistics = verified.execute("""SELECT count(*), min(first_at), max(last_at)
                FROM probe_statistics WHERE map_id=?""", (map_id,)).fetchone()
            return {"verified": True, "name": graph.name, "source_map_id": source_id,
                    "source_revision": revision, "nodes": len(graph.nodes),
                    "history": dict(zip(("intervals", "first_at", "last_at"), history)),
                    "statistics": dict(zip(("buckets", "first_at", "last_at"), statistics))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path)
    subcommands = parser.add_subparsers(dest="action", required=True)
    export = subcommands.add_parser("export")
    export.add_argument("--map-id", type=int, required=True)
    export.add_argument("--output", type=Path, required=True)
    restore = subcommands.add_parser("restore")
    restore.add_argument("--input", type=Path, required=True)
    restore.add_argument("--owner", required=True)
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
            print(f"Restored archived map {restore_backup(database, args.input, args.owner)}")
    except (OSError, sqlite3.Error, ValueError, OverflowError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
