//! Rehearse the SQLite part of release.py preflight. Never start the service or open the input for writes.
use crate::{
    accounts, admin, migrations,
    model::Graph,
    monitor::Policy,
    store::{Map, Store, has_table, private_file},
};
use anyhow::{Context, Result, ensure};
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::{
    fmt::Write,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

#[cfg(test)]
mod tests;

pub fn run(path: &Path) -> Result<()> {
    // Error chains from SQLite, serde and the policy parser can contain private values.
    let result = report(path, crate::wall()).map_err(|err| anyhow::anyhow!(err.to_string()))?;
    println!("{result}");
    ensure!(
        result["contents"]["differences"] == json!([]),
        "Database contents changed during rehearsal"
    );
    Ok(())
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn fingerprint(path: &Path) -> Result<Option<(u64, SystemTime)>> {
    let info = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    ensure!(info.is_file(), "Expected a regular SQLite file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            info.uid() == rustix::process::geteuid().as_raw() && info.nlink() == 1,
            "Run as the database owner and use regular files without hard links"
        );
    }
    Ok(Some((info.len(), info.modified()?)))
}

fn snapshot(path: &Path, scratch: &Path) -> Result<Connection> {
    let input = std::path::absolute(path)?;
    for parent in input.ancestors().skip(1) {
        ensure!(
            !parent.symlink_metadata()?.is_symlink(),
            "SQLite directory cannot be a symlink"
        );
    }
    let wal = sidecar(&input, "-wal");
    let shm = sidecar(&input, "-shm");
    let journal = sidecar(&input, "-journal");
    let original = fingerprint(&input)?.context("Missing SQLite database")?;
    let log = fingerprint(&wal)?;
    let shared = fingerprint(&shm)?;
    let rollback = fingerprint(&journal)?;
    let mut header = [0; 20];
    fs::File::open(&input)?.read_exact(&mut header)?;
    ensure!(
        &header[..16] == b"SQLite format 3\0",
        "Expected an SQLite database"
    );
    // A read-only connection can create -wal and -shm beside an offline WAL-mode backup.
    // Stage such files first. For a live database always use SQLite's own pinned read snapshot.
    let source = if (header[18] == 2 || header[19] == 2 || log.is_some())
        && (shared.is_none() || log.is_none())
    {
        ensure!(rollback.is_none(), "Unfinished SQLite transaction");
        let staged = scratch.join("offline.sqlite");
        io::copy(&mut fs::File::open(&input)?, &mut private_file(&staged)?)?;
        if log.is_some() {
            io::copy(
                &mut fs::File::open(&wal)?,
                &mut private_file(&sidecar(&staged, "-wal"))?,
            )?;
        }
        ensure!(
            fingerprint(&input)? == Some(original)
                && fingerprint(&wal)? == log
                && fingerprint(&shm)? == shared
                && fingerprint(&journal)?.is_none(),
            "SQLite database changed while staging the backup"
        );
        staged
    } else {
        input
    };
    let mut db = Connection::open_with_flags(
        source,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.pragma_update(None, "query_only", true)?;
    let tx = db.transaction()?;
    tx.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))?;
    let dest = scratch.join("verify.sqlite");
    private_file(&dest)?;
    tx.backup("main", &dest, None)?;
    let copy = Connection::open_with_flags(dest, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    copy.pragma_update(None, "trusted_schema", false)?;
    copy.pragma_update(None, "foreign_keys", true)?;
    copy.pragma_update(None, "journal_mode", "DELETE")?;
    Store::register(&copy)?;
    Ok(copy)
}

pub(crate) fn check(db: &Connection) -> Result<()> {
    ensure!(
        db.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))? == "ok",
        "SQLite quick_check failed"
    );
    ensure!(
        !db.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "SQLite foreign_key_check failed"
    );
    Ok(())
}

pub(crate) fn schema(db: &Connection) -> Result<String> {
    // Match hashlib.sha256(json.dumps([user_version, rows]).encode()) for the same SQLite file,
    // including Python's spaces after commas and ASCII escaping of SQL identifiers.
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let mut data = format!("[{version}, [");
    let mut query = db.prepare(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema
        WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type,name",
    )?;
    let mut rows = query.query([])?;
    let mut separator = "";
    while let Some(row) = rows.next()? {
        data.push_str(separator);
        separator = ", ";
        data.push('[');
        for i in 0..4 {
            if i != 0 {
                data.push_str(", ");
            }
            for unit in serde_json::to_string(&row.get::<_, String>(i)?)?.encode_utf16() {
                if unit <= 126 {
                    data.push(unit as u8 as char);
                } else {
                    write!(data, "\\u{unit:04x}")?;
                }
            }
        }
        data.push(']');
    }
    data.push_str("]]");
    let mut hash = String::new();
    for byte in digest(&SHA256, data.as_bytes()).as_ref() {
        write!(hash, "{byte:02x}")?;
    }
    Ok(hash)
}

fn measurements(db: &Connection, table: &str, first_column: &str, maps: &Value) -> Result<Value> {
    let mut parts = json!({});
    let mut count = 0i64;
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    if has_table(db, table)? {
        let map = if db
            .prepare("SELECT 1 FROM pragma_table_info(?) WHERE name='map_id'")?
            .exists([table])?
        {
            "map_id"
        } else {
            "CAST(1 AS INTEGER)"
        };
        let mut query = db.prepare(&format!(
            "SELECT {map},count(*),min({first_column}),max(last_at)
            FROM {table} GROUP BY {map}"
        ))?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let n: i64 = row.get(1)?;
            let start: f64 = row.get(2)?;
            let end: f64 = row.get(3)?;
            ensure!(
                !maps[id.to_string()].is_null()
                    && start.is_finite()
                    && end.is_finite()
                    && start <= end,
                "Invalid {table} range or map reference"
            );
            parts[id.to_string()] = json!({"count":n,"first_at":start,"last_at":end});
            count += n;
            first = Some(first.map_or(start, |t| t.min(start)));
            last = Some(last.map_or(end, |t| t.max(end)));
        }
    }
    Ok(json!({"count":count,"first_at":first,"last_at":last,"by_map":parts}))
}

fn contents(db: &Connection) -> Result<Value> {
    ensure!(
        !has_table(db, "map_data")? && has_table(db, "topology")? && has_table(db, "probes")?,
        "Expected a complete Netmap database, including topology and probes"
    );
    let mut maps = json!({});
    let mut nodes = 0;
    let mut query = db.prepare("SELECT id, revision, body FROM topology ORDER BY id")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let revision: i64 = row.get(1)?;
        let graph: Value = serde_json::from_str(&row.get::<_, String>(2)?)
            .with_context(|| format!("Invalid topology JSON for map {id}"))?;
        let (Some(devices), Some(edges)) = (graph["nodes"].as_array(), graph["edges"].as_array())
        else {
            anyhow::bail!("Invalid topology for map {id}");
        };
        ensure!(
            id > 0 && (0..i64::MAX).contains(&revision),
            "Invalid map ID or revision"
        );
        maps[id.to_string()] =
            json!({"revision":revision,"nodes":devices.len(),"edges":edges.len()});
        nodes += devices.len();
    }
    ensure!(
        !maps["1"].is_null(),
        "Complete Netmap database is missing its original map"
    );
    let history = measurements(db, "history", "started_at", &maps)?;
    let statistics = measurements(db, "probe_statistics", "first_at", &maps)?;
    Ok(
        json!({"maps":maps.as_object().unwrap().len(),"nodes":nodes,"topologies":maps,
        "history":history,"statistics":statistics}),
    )
}

fn validate_maps(db: &Connection) -> Result<()> {
    admin::current(db, None).context("Invalid default probe policy")?;
    let mut ids = db.prepare("SELECT id FROM topology")?;
    for row in ids.query_map([], |r| r.get::<_, i64>(0))? {
        let id = row?;
        let map = Map { db, id };
        map.graph()
            .with_context(|| format!("Invalid topology for map {id}"))?;
        let policy_error = || format!("Invalid probe policy for map {id}");
        admin::current(db, Some(id)).with_context(policy_error)?;
        Policy::load(map).with_context(policy_error)?;
    }
    let mut versions = db.prepare("SELECT id,body FROM topology_backups")?;
    let mut rows = versions.query([])?;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        Graph::stored(row.get::<_, String>(1)?.as_bytes())
            .with_context(|| format!("Invalid topology snapshot {id}"))?;
    }
    Ok(())
}

fn report(path: &Path, now: f64) -> Result<Value> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("netmap-rehearsal-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = builder.tempdir()?;
    let mut db =
        snapshot(path, scratch.path()).context("Could not take a private SQLite snapshot")?;
    check(&db)?;
    let before = schema(&db)?;
    let original = contents(&db)?;
    migrations::initialize(&mut db, now).context("Netmap schema migration failed")?;
    accounts::init_at(&mut db, now).context("Netmap account migration failed")?;
    check(&db)?;
    validate_maps(&db)?;
    let after = schema(&db)?;
    let migrated = contents(&db)?;
    let differences: Vec<_> = ["maps", "nodes", "topologies", "history", "statistics"]
        .into_iter()
        .filter(|&key| migrated[key] != original[key])
        .collect();
    Ok(json!({"before":before,"after":after,"guarded":true,
        "contents":{"before":original,"after":migrated,"differences":differences}}))
}
