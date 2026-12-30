use crate::{
    api::conflict,
    model::{Graph, Node},
    monitor::Sample,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Params,
    backup::{Backup, StepResult},
    functions::FunctionFlags,
    params,
    types::ValueRef,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    path::Path,
};
use unicode_casefold::UnicodeCaseFold;

#[cfg(test)]
mod tests;

pub struct Store {
    pub db: Connection,
    _lock: Option<File>,
    next_optimize: f64,
}

pub fn casefold(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    // The full folding tables predate Georgian Mtavruli and other newer
    // uppercase letters. Apply Unicode 16 simple pairs before full expansions.
    s.chars()
        .map(|c| {
            unicode_case_mapping::case_folded(c)
                .and_then(|code| char::from_u32(code.get()))
                .unwrap_or(c)
        })
        .case_fold()
        .collect()
}

pub fn private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.write(true).create_new(true).open(path)?)
}

fn data_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)?;
    Ok(())
}

pub fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}
pub(crate) fn writer_lock(path: &Path) -> Result<File> {
    let mut filename = path.canonicalize()?.into_os_string();
    filename.push(".lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(filename)?;
    file.try_lock()
        .context("База занята другим процессом Netmap")?;
    Ok(file)
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if path != Path::new(":memory:") {
            let mut guard = path.as_os_str().to_owned();
            guard.push(".deploying");
            ensure!(
                !Path::new(&guard).try_exists()?,
                "Идёт проверка новой версии"
            );
        }
        Self::open_service(path)
    }

    // The socket-activated service starts while a release is being checked.
    // Its HTTP boundary and workers still enforce the deployment guard.
    pub fn open_service(path: &Path) -> Result<Self> {
        let mut lock = None;
        if path != Path::new(":memory:") {
            if let Some(dir) = path.parent() {
                data_directory(dir)?;
            }
            if !path.try_exists()? {
                private_file(path)?;
            }
            lock = Some(writer_lock(path)?);
        }
        let mut db = Connection::open(path)?;
        db.pragma_update(None, "trusted_schema", false)?;
        db.pragma_update(None, "foreign_keys", true)?;
        crate::migrations::initialize(&mut db, crate::wall())?;
        Self::register(&db)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        let mut store = Self {
            db,
            _lock: lock,
            next_optimize: 0.,
        };
        store.optimize(crate::wall())?;
        Ok(store)
    }

    /// Pin the authorized revision before releasing the writer mutex. A private
    /// in-memory database has no WAL reader, so give the report its own copy.
    pub fn report_reader(&self, id: i64, revision: i64) -> Result<Connection> {
        let reader = if let Some(path) = self.db.path().filter(|s| !s.is_empty()) {
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
        } else {
            let mut reader = Connection::open_in_memory()?;
            ensure!(
                matches!(
                    Backup::new(&self.db, &mut reader)?.step(-1)?,
                    StepResult::Done
                ),
                "Не удалось создать снимок базы для отчёта"
            );
            reader
        };
        reader.pragma_update(None, "trusted_schema", false)?;
        reader.pragma_update(None, "query_only", true)?;
        Self::register(&reader)?;
        reader.execute_batch("BEGIN")?;
        let current: i64 =
            reader.query_row("SELECT revision FROM topology WHERE id=?", [id], |r| {
                r.get(0)
            })?;
        ensure!(current == revision, conflict());
        Ok(reader)
    }

    pub fn file_size(&self, suffix: &str) -> u64 {
        self.db
            .path()
            .filter(|s| !s.is_empty())
            .and_then(|path| fs::metadata(format!("{path}{suffix}")).ok())
            .map_or(0, |m| m.len())
    }

    pub fn optimize(&mut self, now: f64) -> Result<()> {
        if now < self.next_optimize {
            return Ok(());
        }
        self.next_optimize = now + 86400.;
        self.db.execute_batch("PRAGMA optimize")?;
        if self.file_size("-wal") > 64 * 1024 * 1024 {
            let timeout: i64 = self
                .db
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
            self.db.pragma_update(None, "busy_timeout", 25)?;
            let result = self
                .db
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
            self.db.pragma_update(None, "busy_timeout", timeout)?;
            result?;
        }
        Ok(())
    }

    pub fn register(db: &Connection) -> Result<()> {
        let flags = FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_UTF8;
        db.create_scalar_function("casefold", 1, flags, |ctx| {
            Ok(casefold(&ctx.get::<String>(0)?))
        })?;
        db.create_scalar_function(
            "merge_rtt_histograms",
            2,
            flags,
            crate::statistics::merge_histograms,
        )?;
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.db.is_autocommit() {
            let _ = self.db.execute_batch("PRAGMA optimize");
        }
    }
}

// Publish only a complete file. A hard link cannot replace an existing destination.
pub fn publish(dest: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    data_directory(parent)?;
    ensure!(!dest.try_exists()?, "Файл уже существует");
    let dir = tempfile::tempdir_in(parent)?;
    let staged = dir.path().join("map");
    write(&staged)?;
    fs::hard_link(staged, dest)?;
    Ok(())
}

pub fn backup(source: &Path, dest: &Path) -> Result<()> {
    let db = Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    ensure!(has_table(&db, "topology")?, "Нет таблицы карт Netmap");
    publish(dest, |staged| {
        private_file(staged)?;
        db.backup("main", staged, None)?;
        let copy = Connection::open_with_flags(staged, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        copy.pragma_update(None, "trusted_schema", false)?;
        let mode: String = copy.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        ensure!(mode == "delete", "SQLite backup still uses a journal");
        ensure!(
            copy.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok"
                && !copy.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "Ошибка проверки резервной копии"
        );
        Ok(())
    })
}

#[derive(Clone, Copy)]
pub struct Map<'a> {
    pub db: &'a Connection,
    pub id: i64,
}

pub fn rows(db: &Connection, sql: &str, args: impl Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare_cached(sql)?;
    let names: Vec<_> = stmt.column_names().into_iter().map(str::to_owned).collect();
    let mut result = vec![];
    let mut it = stmt.query(args)?;
    while let Some(row) = it.next()? {
        result.push(row_json(row, &names)?);
    }
    Ok(result)
}

pub(crate) fn row_json(row: &rusqlite::Row, names: &[String]) -> Result<Value> {
    let mut obj = serde_json::Map::new();
    for (i, key) in names.iter().enumerate() {
        let v = match row.get_ref(i)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => json!(n),
            ValueRef::Real(n) => json!(n),
            ValueRef::Text(s) => json!(std::str::from_utf8(s)?),
            ValueRef::Blob(_) => anyhow::bail!("unexpected database field"),
        };
        obj.insert(key.clone(), v);
    }
    Ok(Value::Object(obj))
}

pub(crate) fn topology_status(
    node: Option<&&Node>,
    target: &str,
    old: Option<&&Node>,
) -> Option<&'static str> {
    let Some(n) = node else {
        return Some("unmonitored");
    };
    if n.addresses.is_empty() || (!target.is_empty() && !n.addresses.iter().any(|a| a == target)) {
        return Some("unmonitored");
    }
    if !n.enabled {
        return Some("paused");
    }
    if target.is_empty()
        && !old.is_some_and(|o| o.addresses.iter().any(|a| n.addresses.contains(a)))
    {
        return Some("unknown");
    }
    None
}

impl Map<'_> {
    pub fn graph(self) -> Result<Graph> {
        // Python accepts UTF-8 bytes as well as strings. Treat a JSON BLOB
        // as text on read without rewriting the saved document or revision.
        let (revision, body): (i64, String) = self.db.query_row(
            "SELECT revision,CAST(body AS TEXT) FROM topology WHERE id=?",
            [self.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut graph = Graph::stored(body.as_bytes()).context("Не удалось прочитать карту")?;
        graph.revision = revision;
        Ok(graph)
    }
    pub fn latest(self) -> Result<Option<f64>> {
        Ok(self.db.query_row("SELECT max(t) FROM (
            SELECT MAX(checked_at) t FROM probes WHERE map_id=?1
            UNION ALL SELECT MAX(started_at) FROM history WHERE map_id=?1
            UNION ALL SELECT MAX(last_at) FROM history WHERE map_id=?1 AND ended_at IS NULL
            UNION ALL SELECT MAX(last_at) FROM probe_statistics WHERE map_id=?1 AND resolution=86400)",[self.id],|r|r.get(0))?)
    }

    /// Record one address once, with its history for every eligible owner.
    /// Collector batches and offline imports may already own the transaction.
    pub(crate) fn sample(
        self,
        target: &str,
        s: &Sample,
        nodes: &[&Node],
        gap: f64,
    ) -> Result<bool> {
        let db = self.db;
        let owned = db
            .is_autocommit()
            .then(|| db.unchecked_transaction())
            .transpose()?;
        // A map edit or pause clears live probes. Daily buckets still carry
        // the high-water mark, including for times before the Unix epoch.
        let day = crate::statistics::bucket(s.checked_at, 86400)?;
        let saved = db.prepare_cached(
            "INSERT INTO probes SELECT ?1,?2,?3,?4,?5,?6
             WHERE NOT EXISTS (SELECT 1 FROM probe_statistics
               WHERE map_id=?1 AND target=?2 AND resolution=86400 AND bucket>=?7 AND last_at>=?4)
             ON CONFLICT(map_id,target) DO UPDATE SET status=excluded.status,checked_at=excluded.checked_at,
               rtt_ms=excluded.rtt_ms,detail=excluded.detail WHERE excluded.checked_at>probes.checked_at",
        )?.execute(params![self.id, target, s.status, s.checked_at, s.rtt_ms, s.detail, day])?;
        if saved == 0 {
            return Ok(false);
        }
        self.aggregate(target, &s.status, s.checked_at, s.rtt_ms)?;
        let mut membership = db.prepare_cached(
            "UPDATE probe_memberships SET observed_at=? WHERE map_id=? AND node_id=? AND target=?",
        )?;
        for n in nodes {
            membership.execute((s.checked_at, self.id, &n.id, target))?;
            self.record(
                (&n.id, &n.name, target),
                &s.status,
                s.checked_at,
                gap,
                &s.detail,
            )?;
        }
        if let Some(tx) = owned {
            tx.commit()?;
        }
        Ok(true)
    }

    fn has_stats(self, target: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM probe_statistics WHERE map_id=? AND target=? LIMIT 1")?
            .exists((self.id, target))?)
    }
    // A preview runs the same transition rules as save without touching the database.
    pub fn transition(
        self,
        old: &Graph,
        new: &Graph,
        now: f64,
        gap: f64,
        apply: bool,
    ) -> Result<Value> {
        let db = self.db;
        let id = self.id;
        let prior = old.index();
        let next = new.index();
        let before = old.bindings(false);
        let after = new.bindings(false);
        let mut bindings = vec![];
        let mut history = vec![];
        let mut alerts = vec![];
        let mut removed = std::collections::HashMap::<_, Vec<_>>::new();
        for &(node, target) in before.difference(&after) {
            if apply {
                let bound = self.boundary(node, target)?.unwrap_or(0.);
                db.execute(
                    "INSERT OR REPLACE INTO released_bindings VALUES (?,?,?,?)",
                    (id, target, node, bound),
                )?;
                db.execute(
                    "DELETE FROM probe_bindings WHERE map_id=? AND node_id=? AND target=?",
                    (id, node, target),
                )?;
            } else {
                removed.entry(target).or_default().push(&prior[node].name)
            }
        }
        for names in removed.values_mut() {
            names.sort()
        }
        for &(node, target) in after.difference(&before) {
            let existing = self.has_stats(target)?;
            if apply {
                let bound:Option<f64>=db.query_row("DELETE FROM released_bindings WHERE map_id=? AND target=? AND node_id=? RETURNING bound_at",(id,target,node),|r|r.get(0)).optional()?;
                db.execute(
                    "INSERT INTO probe_bindings VALUES(?,?,?,?)",
                    (
                        id,
                        node,
                        target,
                        bound.unwrap_or(if existing { now } else { 0. }),
                    ),
                )?;
            } else {
                bindings.push(json!({"node":next[node].name,"target":target,"former_nodes":removed.get(target).cloned().unwrap_or_default(),"rebind":existing}));
            }
        }
        if apply {
            for &(_, t) in after.difference(&before) {
                db.execute(
                    "DELETE FROM released_bindings WHERE map_id=? AND target=?",
                    (id, t),
                )?;
            }
            for &key in prior.keys().chain(next.keys()).collect::<BTreeSet<_>>() {
                let info = |n: &&Node| (n.name.clone(), n.site.clone());
                let (a, b) = (prior.get(key), next.get(key));
                if a.map(info) != b.map(info) {
                    db.execute(
                        "INSERT INTO node_context VALUES (?,?,?,?,?,?)",
                        params![
                            id,
                            key,
                            now,
                            b.map(|n| &n.name),
                            b.map(|n| &n.site),
                            a.is_none()
                        ],
                    )?;
                }
            }
        }
        let changed = old.settings.interval != new.settings.interval;
        for row in rows(
            db,
            "SELECT * FROM history WHERE map_id=? AND ended_at IS NULL",
            [id],
        )? {
            let key = row["node_id"].as_str().unwrap();
            let target = row["target"].as_str().unwrap();
            let prev = row["status"].as_str().unwrap();
            let inactive = matches!(prev, "paused" | "unmonitored" | "unknown");
            if prev == "paused"
                && matches!(
                    row["detail"].as_str(),
                    Some("Карта в архиве" | "Владелец отключён" | "Превышена квота опроса")
                )
            {
                continue;
            }
            let status = topology_status(next.get(key), target, prior.get(key));
            if !apply {
                if let Some(s) = status.filter(|_| !inactive) {
                    history.push(
                        json!({"node":row["node_name"],"target":target,"before":prev,"after":s}),
                    );
                }
                continue;
            }
            let last = row["last_at"].as_f64().unwrap();
            let name = next
                .get(key)
                .map(|n| n.name.as_str())
                .unwrap_or(row["node_name"].as_str().unwrap());
            if let Some(s) =
                status.or_else(|| matches!(prev, "paused" | "unmonitored").then_some("unknown"))
            {
                self.record((key, name, target), s, now.max(last), gap, "")?;
            } else if changed && !inactive && prev != "gap" && now - last > gap {
                self.record(
                    (key, name, target),
                    "gap",
                    last,
                    gap,
                    "Нет измерений после последнего замера",
                )?;
            }
        }
        if id == 1 {
            for n in old.nodes.iter().filter(|n| n.watched()) {
                let addresses = next
                    .get(n.id.as_str())
                    .filter(|n| n.watched())
                    .map(|n| n.addresses.as_slice())
                    .unwrap_or_default();
                if addresses.len() == n.addresses.len()
                    && addresses.iter().all(|t| n.addresses.contains(t))
                {
                    continue;
                }
                let keep = addresses.iter().any(|t| n.addresses.contains(t));
                if apply {
                    db.execute(
                        "DELETE FROM netwatch_outages WHERE node_id=? AND (announced=0 OR ?=0)",
                        (&n.id, keep),
                    )?;
                } else if let Some(announced) = db
                    .query_row(
                        "SELECT announced FROM netwatch_outages WHERE node_id=?",
                        [&n.id],
                        |r| r.get::<_, bool>(0),
                    )
                    .optional()?
                {
                    alerts.push(
                        json!({"node":n.name,"announced":announced,"continues":keep && announced}),
                    );
                }
            }
        }
        Ok(json!({"bindings":bindings,"history":history,"netwatch":alerts}))
    }

    pub fn save(self, old: &Graph, new: &Graph, now: f64, gap: f64, snapshot: bool) -> Result<()> {
        self.save_as(old, new, now, gap, snapshot, None)
    }

    pub fn save_as(
        self,
        old: &Graph,
        new: &Graph,
        now: f64,
        gap: f64,
        snapshot: bool,
        user: Option<&crate::auth::User>,
    ) -> Result<()> {
        let db = self.db;
        let id = self.id;
        // A caller importing several related records owns its transaction.
        // Direct edits reserve the writer before changing the topology.
        let owned = db
            .is_autocommit()
            .then(|| {
                rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)
            })
            .transpose()?;
        if !(0..i64::MAX).contains(&new.revision)
            || old.revision.checked_add(1) != Some(new.revision)
            || db.execute(
                "UPDATE topology SET revision=?,body=? WHERE id=? AND revision=?",
                (new.revision, serde_json::to_string(new)?, id, old.revision),
            )? != 1
        {
            return Err(conflict());
        }
        if snapshot {
            db.execute(
                "INSERT INTO topology_backups(map_id,revision,created_at,body) VALUES(?,?,?,?)",
                (id, old.revision, now, serde_json::to_string(old)?),
            )?;
            db.execute("DELETE FROM topology_backups WHERE map_id=?1 AND id NOT IN (SELECT id FROM topology_backups WHERE map_id=?1 ORDER BY id DESC LIMIT 5)",[id])?;
        }
        self.transition(old, new, now, gap, true)?;
        if new.settings.interval != old.settings.interval {
            db.execute(
                "DELETE FROM probes WHERE map_id=? AND checked_at<?",
                (id, now - gap),
            )?;
            if id == 1 {
                db.execute(
                    "DELETE FROM netwatch_outages WHERE announced=0 AND last_down_at<?",
                    [now - gap],
                )?;
            }
        }
        let a = old.bindings(true);
        let b = new.bindings(true);
        for &(node, target) in a.difference(&b) {
            db.prepare_cached(
                "DELETE FROM probe_memberships WHERE map_id=? AND node_id=? AND target=?",
            )?
            .execute((id, node, target))?;
        }
        for &(node, target) in b.difference(&a) {
            db.prepare_cached("INSERT INTO probe_memberships VALUES(?,?,?,?,NULL)")?
                .execute((id, node, target, new.revision))?;
        }
        // Include probes inherited from older maps, even if the previous
        // topology no longer mentions them. One parameter covers all targets.
        db.execute(
            "DELETE FROM probes WHERE map_id=? AND target NOT IN (SELECT value FROM json_each(?))",
            (id, serde_json::to_string(&new.targets())?),
        )?;
        if id != 1 && has_table(db, "personal_usage")? {
            crate::accounts::saved(self, new, now, gap)?;
        }
        if let Some(user) = user {
            crate::accounts::audit(
                db,
                &user.username,
                now,
                if snapshot { "import" } else { "edit_map" },
                crate::accounts::Audit {
                    map_id: Some(id),
                    revisions: Some((old.revision, new.revision)),
                    ..Default::default()
                },
            )?;
        }
        if let Some(tx) = owned {
            tx.commit()?;
        }
        Ok(())
    }
}
