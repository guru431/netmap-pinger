//! Portable single-map archives. Only the data columns below cross the database boundary.
mod statistics;
#[cfg(test)]
mod tests;

use crate::{
    accounts::{self, Audit},
    model::{Graph, address},
    store::{self, Map, Store, has_table, rows},
    wall,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params_from_iter,
    types::ToSqlOutput,
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    path::{Path, PathBuf},
};

const VERSION: i64 = 3;
const HISTORY: &str =
    "id,map_id,node_id,node_name,target,status,started_at,last_at,ended_at,initial,detail";
const DETAIL: &str = "history_id,observed_at,detail";
const STATISTICS: &str = "map_id,target,resolution,bucket,sent,received,errors,minimum,maximum,total,squares,histogram,first_at,last_at";
const CONTEXT: &str = "node_id,changed_at,name,site,added";
const WORK: &str = "node_id,site,since,until,reason";
const BINDINGS: &str = "node_id,target,bound_at";

#[derive(clap::Args)]
pub struct Command {
    /// Full database path for export or restore (default NETMAP_DB).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Export one map and its measurements to a new SQLite file.
    Export {
        #[arg(long)]
        map_id: i64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Restore in an isolated temporary database and print a JSON report.
    Verify {
        #[arg(long)]
        input: PathBuf,
    },
    /// Restore into a stopped account database as a new archived personal map.
    Restore {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        allow_owner_mismatch: bool,
    },
}

impl Command {
    pub fn run(self) -> Result<()> {
        let database = || {
            self.db
                .or_else(|| {
                    env::var_os("NETMAP_DB")
                        .filter(|p| !p.is_empty())
                        .map(PathBuf::from)
                })
                .context("Укажите --db или NETMAP_DB")
        };
        match self.action {
            Action::Export { map_id, output } => export(&database()?, map_id, &output, wall),
            Action::Verify { input } => {
                println!("{}", verify(&input)?);
                Ok(())
            }
            Action::Restore {
                input,
                owner,
                allow_owner_mismatch,
            } => {
                let id = restore(&database()?, &input, &owner, allow_owner_mismatch)?;
                println!("Restored archived map {id}");
                Ok(())
            }
        }
    }
}

fn read_only(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path.canonicalize()?, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "trusted_schema", false)?;
    Ok(db)
}

fn export(database: &Path, id: i64, output: &Path, clock: fn() -> f64) -> Result<()> {
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure!(
            parent.is_dir(),
            "Expected an existing backup directory at {}",
            parent.display()
        );
    }
    let mut source = read_only(database)?;
    let db = source.transaction()?;
    // Export the stored document itself, as netmap.map_backup does. The
    // server's compatibility reader can omit addresses from old maps.
    let body: String = db
        .query_row(
            "SELECT CAST(body AS TEXT) FROM topology WHERE id=?",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .context("Map does not exist")?;
    let mut graph =
        Graph::strict_saved(body.as_bytes()).context("Invalid source map for backup")?;
    graph.settings.netwatch_recipient.clear();
    let latest: Option<f64> = db.query_row(
        "SELECT max(t) FROM (
            SELECT max(coalesce(ended_at,last_at)) t FROM history WHERE map_id=?1
            UNION ALL SELECT max(last_at) FROM probe_statistics WHERE map_id=?1)",
        [id],
        |r| r.get(0),
    )?;
    let captured = clock().max(latest.unwrap_or(f64::NEG_INFINITY));
    store::publish(output, |staged| {
        store::private_file(staged)?;
        let mut archive = Connection::open(staged)?;
        let tx = archive.transaction()?;
        tx.execute_batch("CREATE TABLE map_data (version,map_id,graph,captured_at)")?;
        tx.execute(
            "INSERT INTO map_data VALUES (?,?,?,?)",
            (VERSION, id, serde_json::to_string(&graph)?, captured),
        )?;
        for (table, fields, filter) in [
            ("node_context", CONTEXT, "map_id=? ORDER BY rowid"),
            ("maintenance_windows", WORK, "map_id=? AND until<=?"),
            ("probe_bindings", BINDINGS, "map_id=?"),
            ("history", HISTORY, "map_id=? ORDER BY id"),
            (
                "history_detail",
                DETAIL,
                "history_id IN (SELECT id FROM history WHERE map_id=?)",
            ),
            ("probe_statistics", STATISTICS, "map_id=?"),
        ] {
            if table == "probe_bindings"
                && (!has_table(&db, table)?
                    || !db
                        .prepare("SELECT 1 FROM probe_bindings WHERE map_id=?")?
                        .exists([id])?)
            {
                continue;
            }
            tx.execute_batch(&format!("CREATE TABLE {table} ({fields})"))?;
            if matches!(table, "node_context" | "maintenance_windows") && !has_table(&db, table)? {
                continue;
            }
            let mut select = db.prepare(&format!("SELECT {fields} FROM {table} WHERE {filter}"))?;
            let count = select.column_count();
            let placeholders = vec!["?"; count].join(",");
            let mut insert = tx.prepare(&format!("INSERT INTO {table} VALUES ({placeholders})"))?;
            let mut data = if table == "maintenance_windows" {
                select.query((id, captured))?
            } else {
                select.query([id])?
            };
            while let Some(row) = data.next()? {
                insert.execute(params_from_iter(
                    (0..count).map(|i| ToSqlOutput::Borrowed(row.get_ref_unwrap(i))),
                ))?;
            }
        }
        tx.commit()?;
        Ok(())
    })
}

fn tables(db: &Connection) -> Result<HashSet<String>> {
    let mut query = db.prepare("PRAGMA main.table_list")?;
    let mut result = HashSet::new();
    let mut data = query.query([])?;
    while let Some(row) = data.next()? {
        if row.get::<_, String>("type")? == "table" {
            result.insert(row.get("name")?);
        }
    }
    Ok(result)
}

fn destination_owner(db: &Connection, username: &str) -> Result<i64> {
    let names = tables(db)?;
    let required = [
        "topology",
        "probes",
        "history",
        "history_detail",
        "probe_statistics",
        "probe_bindings",
        "users",
        "admin_audit",
        "personal_usage",
        "node_context",
        "maintenance_windows",
        "sessions",
        "map_users",
        "map_groups",
        "group_members",
        "user_groups",
        "map_owners",
        "map_archives",
        "map_probe_policy",
        "personal_probe_defaults",
        "probe_memberships",
        "topology_backups",
        "released_bindings",
    ];
    ensure!(
        !names.contains("map_data")
            && db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 2
            && required.iter().all(|&name| names.contains(name)),
        "Destination must be an initialized Netmap database with the current schema"
    );
    db.query_row(
        "SELECT id FROM users WHERE username=? AND disabled=0",
        [username],
        |r| r.get(0),
    )
    .optional()?
    .context("Choose an existing active owner")
}

fn restore(
    database: &Path,
    input: &Path,
    username: &str,
    allow_owner_mismatch: bool,
) -> Result<i64> {
    let database = database.canonicalize()?;
    ensure!(
        !same_file::is_same_file(&database, input)?,
        "The backup and destination database must be separate files"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            allow_owner_mismatch
                || database.metadata()?.uid() == rustix::process::geteuid().as_raw(),
            "Run as the database owner or use --allow-owner-mismatch"
        );
    }
    #[cfg(not(unix))]
    let _ = allow_owner_mismatch;
    let _lock = store::writer_lock(&database)?;
    let mut guard = database.as_os_str().to_owned();
    guard.push(".deploying");
    ensure!(!Path::new(&guard).try_exists()?, "Deployment in progress");
    let mut archive = read_only(input)?;
    let snapshot = archive.transaction()?;
    destination_owner(&read_only(&database)?, username)?;
    // No CREATE flag, schema upgrades or journal changes on the restore destination.
    let mut db = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(restore_archive(&mut db, &snapshot, username, wall)?.id)
}

struct Restored {
    id: i64,
    source_id: i64,
    revision: i64,
}

fn restore_archive(
    db: &mut Connection,
    archive: &Connection,
    username: &str,
    clock: fn() -> f64,
) -> Result<Restored> {
    let names = tables(archive)?;
    ensure!(
        ["map_data", "history", "history_detail", "probe_statistics"]
            .iter()
            .all(|&t| names.contains(t)),
        "Not a map backup"
    );
    let mut header =
        archive.prepare("SELECT version,map_id,CAST(graph AS TEXT) FROM map_data LIMIT 2")?;
    let mut data = header.query([])?;
    let row = data.next()?.context("Missing map backup header")?;
    let version: i64 = row.get(0)?;
    let source_id: i64 = row.get(1)?;
    let raw: String = row.get(2)?;
    ensure!(
        data.next()?.is_none() && (1..=VERSION).contains(&version) && source_id > 0,
        "Invalid map backup header"
    );
    let captured = if version >= 2 {
        let ts: f64 = archive.query_row("SELECT captured_at FROM map_data", [], |r| r.get(0))?;
        ensure!(ts.is_finite(), "Invalid map backup snapshot time");
        Some(ts)
    } else {
        None
    };
    let mut graph = Graph::strict_saved(raw.as_bytes())?;
    let revision = graph.revision;
    graph.revision = 0;
    graph.settings.netwatch_recipient.clear();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let owner = destination_owner(&tx, username)?;
    let id = accounts::insert_map(&tx, &graph, Some(owner))?;
    tx.execute("INSERT INTO map_archives VALUES (?)", [id])?;
    accounts::check_storage(&tx, owner, 0)?;
    accounts::audit(
        &tx,
        "cli",
        clock(),
        "restore_map_backup",
        Audit {
            map_id: Some(id),
            ..Default::default()
        },
    )?;
    let map = Map { db: &tx, id };
    restore_history(archive, map, source_id, captured)?;
    if version >= 3 {
        ensure!(
            names.contains("node_context") && names.contains("maintenance_windows"),
            "Incomplete map backup"
        );
        restore_context(archive, map, captured.context("Missing snapshot time")?)?;
    }
    statistics::restore(archive, map, source_id, captured)?;
    if names.contains("probe_bindings") {
        let addresses = graph.bindings(false);
        let mut select = archive.prepare(&format!("SELECT {BINDINGS} FROM probe_bindings"))?;
        let mut data = select.query([])?;
        while let Some(row) = data.next()? {
            let node: String = row.get(0)?;
            let target: String = row.get(1)?;
            let bound: f64 = row.get(2)?;
            ensure!(
                addresses.contains(&(node.as_str(), target.as_str())) && bound.is_finite(),
                "Invalid address binding"
            );
            tx.prepare_cached("INSERT INTO probe_bindings VALUES (?,?,?,?)")?
                .execute((id, node, target, bound))?;
        }
    }
    pause_open_intervals(map, captured, graph.settings.interval * 3.)?;
    tx.commit()?;
    Ok(Restored {
        id,
        source_id,
        revision,
    })
}

fn valid_target(target: &str) -> bool {
    address(target).is_ok_and(|clean| clean == target)
        || target
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|v| v.to_ipv4_mapped().is_some() && v.to_string() == target)
}

fn restore_history(
    archive: &Connection,
    map: Map,
    source_id: i64,
    captured: Option<f64>,
) -> Result<()> {
    // Merge both ordered cursors so remapping interval IDs does not require a history-sized hash map.
    let mut intervals = archive.prepare(&format!("SELECT {HISTORY} FROM history ORDER BY id"))?;
    let mut details = archive.prepare(&format!(
        "SELECT {DETAIL} FROM history_detail ORDER BY history_id"
    ))?;
    let mut data = intervals.query([])?;
    let mut details = details.query([])?;
    let mut next = details.next()?;
    let mut insert = map.db.prepare(
        "INSERT INTO history
        (map_id,node_id,node_name,target,status,started_at,last_at,ended_at,initial,detail)
        VALUES (?,?,?,?,?,?,?,?,?,?)",
    )?;
    let mut append = map
        .db
        .prepare("INSERT INTO history_detail VALUES (?,?,?)")?;
    let mut previous = 0;
    while let Some(row) = data.next()? {
        let ident: i64 = row.get(0)?;
        let node: String = row.get(2)?;
        let name: String = row.get(3)?;
        let target: String = row.get(4)?;
        let status: String = row.get(5)?;
        let start: f64 = row.get(6)?;
        let last: f64 = row.get(7)?;
        let end: Option<f64> = row.get(8)?;
        let initial: i64 = row.get(9)?;
        let detail: String = row.get(10)?;
        ensure!(
            ident > previous
                && row.get::<_, i64>(1)? == source_id
                && !node.is_empty()
                && (target.is_empty() || valid_target(&target))
                && matches!(
                    status.as_str(),
                    "up" | "down"
                        | "partial"
                        | "error"
                        | "unknown"
                        | "stale"
                        | "gap"
                        | "paused"
                        | "unmonitored"
                )
                && start.is_finite()
                && last.is_finite()
                && start <= last
                && end.is_none_or(|t| t.is_finite() && last <= t)
                && captured.is_none_or(|t| end.unwrap_or(last) <= t)
                && matches!(initial, 0 | 1),
            "Invalid history interval"
        );
        previous = ident;
        let dest = insert.insert((
            map.id, node, name, target, status, start, last, end, initial, detail,
        ))?;
        while let Some(entry) = next {
            let reference: i64 = entry.get(0)?;
            ensure!(reference >= ident, "Invalid history detail reference");
            if reference > ident {
                break;
            }
            let ts: f64 = entry.get(1)?;
            ensure!(
                (start..=last).contains(&ts),
                "History detail is outside its interval"
            );
            append.execute((dest, ts, entry.get::<_, String>(2)?))?;
            next = details.next()?;
        }
    }
    ensure!(next.is_none(), "Invalid history detail reference");
    let overlap = map
        .db
        .prepare(
            "WITH periods AS (
        SELECT started_at, max(coalesce(ended_at, 1e999)) OVER (
            PARTITION BY node_id, target
            ORDER BY started_at, id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS previous_end FROM history WHERE map_id=?
    ) SELECT 1 FROM periods WHERE started_at < previous_end LIMIT 1",
        )?
        .exists([map.id])?;
    ensure!(!overlap, "Overlapping history intervals");
    Ok(())
}

fn restore_context(archive: &Connection, map: Map, captured: f64) -> Result<()> {
    let mut select = archive.prepare(&format!(
        "SELECT {CONTEXT} FROM node_context ORDER BY rowid"
    ))?;
    let mut data = select.query([])?;
    let mut insert = map
        .db
        .prepare("INSERT INTO node_context VALUES (?,?,?,?,?,?)")?;
    while let Some(row) = data.next()? {
        let node: String = row.get(0)?;
        let ts: f64 = row.get(1)?;
        let name: Option<String> = row.get(2)?;
        let site: Option<String> = row.get(3)?;
        let added: i64 = row.get(4)?;
        ensure!(
            !node.is_empty()
                && ts.is_finite()
                && name.is_some() == site.is_some()
                && matches!(added, 0 | 1),
            "Invalid node context"
        );
        insert.execute((map.id, node, ts, name, site, added))?;
    }
    let mut select = archive.prepare(&format!("SELECT {WORK} FROM maintenance_windows"))?;
    let mut data = select.query([])?;
    let mut insert = map.db.prepare(
        "INSERT INTO maintenance_windows (map_id,node_id,site,since,until,reason,suppress_mail)
        VALUES (?,?,?,?,?,?,0)",
    )?;
    while let Some(row) = data.next()? {
        let node: Option<String> = row.get(0)?;
        let site: Option<String> = row.get(1)?;
        let start: f64 = row.get(2)?;
        let end: f64 = row.get(3)?;
        let reason: String = row.get(4)?;
        ensure!(
            start.is_finite()
                && start < end
                && end <= captured
                && node
                    .as_ref()
                    .xor(site.as_ref())
                    .is_some_and(|s| !s.is_empty())
                && !reason.trim().is_empty(),
            "Invalid completed maintenance"
        );
        insert.execute((map.id, node, site, start, end, reason))?;
    }
    Ok(())
}

fn pause_open_intervals(map: Map, captured: Option<f64>, gap: f64) -> Result<()> {
    let last: Option<f64> = map.db.query_row(
        "SELECT max(last_at) FROM history WHERE map_id=?",
        [map.id],
        |r| r.get(0),
    )?;
    let Some(last) = last else { return Ok(()) };
    let pause_at = captured.unwrap_or(last).max(last);
    for row in rows(
        map.db,
        "SELECT node_id,node_name,target FROM history WHERE map_id=? AND ended_at IS NULL
        AND status <> 'unmonitored' AND NOT (status='paused' AND detail IN
            ('Карта в архиве','Владелец отключён','Превышена квота опроса'))",
        [map.id],
    )? {
        let key = (
            row["node_id"].as_str().unwrap(),
            row["node_name"].as_str().unwrap(),
            row["target"].as_str().unwrap(),
        );
        map.record(key, "paused", pause_at, gap, "Карта в архиве")?;
    }
    Ok(())
}

fn verify(input: &Path) -> Result<Value> {
    let mut archive = read_only(input)?;
    let snapshot = archive.transaction()?;
    let scratch = tempfile::tempdir()?;
    let mut store = Store::open(&scratch.path().join("verify.sqlite"))?;
    let db = &mut store.db;
    accounts::init_at(db, 0.)?;
    db.execute(
        "INSERT INTO users (username,password_hash,admin) VALUES ('verification','verification',1)",
        [],
    )?;
    let Restored {
        id,
        source_id,
        revision,
    } = restore_archive(db, &snapshot, "verification", || 0.)?;
    let graph = Map { db, id }.graph()?;
    let history = snapshot.query_row("SELECT count(*),min(started_at),max(last_at) FROM history", [], |r| {
        Ok(json!({"intervals":r.get::<_, i64>(0)?, "first_at":r.get::<_, Option<f64>>(1)?, "last_at":r.get::<_, Option<f64>>(2)?}))
    })?;
    let statistics = db.query_row("SELECT count(*),min(first_at),max(last_at) FROM probe_statistics WHERE map_id=?", [id], |r| {
        Ok(json!({"buckets":r.get::<_, i64>(0)?, "first_at":r.get::<_, Option<f64>>(1)?, "last_at":r.get::<_, Option<f64>>(2)?}))
    })?;
    let before: i64 = snapshot.query_row(
        "SELECT count(*) FROM history WHERE status='paused'",
        [],
        |r| r.get(0),
    )?;
    let after: i64 = db.query_row(
        "SELECT count(*) FROM history WHERE status='paused' AND map_id=?",
        [id],
        |r| r.get(0),
    )?;
    let work: i64 = db.query_row(
        "SELECT count(*) FROM maintenance_windows WHERE map_id=?",
        [id],
        |r| r.get(0),
    )?;
    Ok(json!({
        "verified":true, "name":graph.name, "source_map_id":source_id, "source_revision":revision,
        "nodes":graph.nodes.len(), "added_pauses":after-before, "completed_maintenance":work,
        "excluded":["accounts","permissions","policies","live_probes","topology_versions",
            "mail_recipient","mail_queue","mail_pauses","ongoing_and_future_maintenance"],
        "history":history, "statistics":statistics,
    }))
}
