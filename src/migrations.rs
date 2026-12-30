//! Upgrade historical single-map databases without losing measurements or changing map revisions.
use crate::{
    model::Graph,
    store::{Map, has_table},
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

const SCHEMA: &str = include_str!("schema.sql");

#[cfg(test)]
mod tests;

fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db
        .prepare_cached("SELECT 1 FROM pragma_table_info(?) WHERE name=?")?
        .exists((table, column))?)
}

fn definition(db: &Connection, table: &str) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT upper(sql) FROM sqlite_schema WHERE type='table' AND name=?",
            [table],
            |row| row.get(0),
        )
        .optional()?)
}

fn recognize(db: &Connection, version: i64) -> Result<()> {
    ensure!(
        (0..=2).contains(&version),
        "Неподдерживаемая версия базы Netmap"
    );
    if version == 0 && !db.prepare("SELECT 1 FROM sqlite_schema")?.exists([])? {
        return Ok(());
    }
    ensure!(
        has_table(db, "topology")?
            && has_column(db, "topology", "revision")?
            && has_column(db, "topology", "body")?
            && db
                .prepare("SELECT 1 FROM pragma_table_info('topology') WHERE name='id' AND pk=1")?
                .exists([])?
            && db
                .prepare("SELECT 1 FROM topology WHERE id=1")?
                .exists([])?,
        "Это не база Netmap"
    );
    if version == 2 {
        ensure!(
            has_table(db, "users")? && has_table(db, "map_probe_policy")?,
            "Неполная схема аккаунтов"
        );
    }
    if version == 0 {
        // Do not mistake unrelated SQLite files or map backup archives for old databases.
        ensure!(
            db.prepare(
                "SELECT 1 FROM topology WHERE id=1 AND json_type(body,'$.nodes')='array'
                   AND json_type(body,'$.name')='text'"
            )?
            .exists([])?,
            "Это не база Netmap"
        );
        (Map { db, id: 1 }).graph()?;
    }
    Ok(())
}

pub fn initialize(db: &mut Connection, now: f64) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    recognize(&tx, version)?;
    let initial_schema: i64 = tx.query_row("PRAGMA schema_version", [], |row| row.get(0))?;
    let topology = definition(&tx, "topology")?.is_some_and(|sql| sql.contains("CHECK"));
    let windows =
        definition(&tx, "maintenance_windows")?.is_some_and(|sql| !sql.contains("AUTOINCREMENT"));
    let probes = has_table(&tx, "probes")? && !has_column(&tx, "probes", "map_id")?;
    let stats =
        has_table(&tx, "probe_statistics")? && !has_column(&tx, "probe_statistics", "map_id")?;
    let context = !has_table(&tx, "node_context")?;
    let events = tx.query_row(
        "SELECT count(*)=1 FROM pragma_table_info('netwatch_delivery_events') WHERE pk>0",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if topology {
        // Remove the old CHECK(id=1). Recreate the parent under its original name
        // so that SQLite does not rewrite child foreign keys to refer to a temporary table.
        ensure!(
            !tx.prepare(
                "SELECT 1 FROM sqlite_schema s,pragma_foreign_key_list(s.name) f
            WHERE s.type='table' AND f.[table]='topology' AND f.on_delete<>'NO ACTION'"
            )?
            .exists([])?,
            "Неподдерживаемые внешние ключи старой карты"
        );
        tx.execute_batch(
            "PRAGMA defer_foreign_keys=ON;
            CREATE TEMP TABLE old_topology AS SELECT * FROM topology;
            DROP TABLE topology;",
        )?;
    }
    for (migrate, table) in [
        (windows, "maintenance_windows"),
        (probes, "probes"),
        (stats, "probe_statistics"),
        (events, "netwatch_delivery_events"),
    ] {
        if migrate {
            tx.execute(&format!("ALTER TABLE {table} RENAME TO {table}_legacy"), [])?;
        }
    }
    if has_table(&tx, "history")? && !has_column(&tx, "history", "map_id")? {
        tx.execute_batch(
            "ALTER TABLE history ADD COLUMN map_id INTEGER NOT NULL DEFAULT 1;
             DROP INDEX IF EXISTS history_open;
             DROP INDEX IF EXISTS history_node_time;
             DROP INDEX IF EXISTS history_target_time;
             DROP INDEX IF EXISTS history_time;
             DROP INDEX IF EXISTS history_end;
             DROP INDEX IF EXISTS history_node_end;",
        )?;
    }

    tx.execute_batch(SCHEMA)?;
    if topology {
        tx.execute_batch(
            "INSERT INTO topology SELECT * FROM temp.old_topology;
                          DROP TABLE temp.old_topology;",
        )?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO topology VALUES(1,0,?)",
        [serde_json::to_string(&Graph::default())?],
    )?;
    if windows {
        let version = if has_column(&tx, "maintenance_windows_legacy", "version")? {
            ""
        } else {
            ",0"
        };
        tx.execute(
            &format!(
                "INSERT INTO maintenance_windows SELECT *{version} FROM maintenance_windows_legacy"
            ),
            [],
        )?;
        // Stale tabs can still hold identifiers that were deleted before migration.
        tx.execute_batch(
            "DROP TABLE maintenance_windows_legacy;
            UPDATE sqlite_sequence SET seq=max(seq,1099511627776) WHERE name='maintenance_windows';
            INSERT INTO sqlite_sequence SELECT 'maintenance_windows',1099511627776
            WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name='maintenance_windows');",
        )?;
    }
    for (migrate, table) in [(probes, "probes"), (stats, "probe_statistics")] {
        if migrate {
            tx.execute_batch(&format!(
                "INSERT INTO {table} SELECT 1,* FROM {table}_legacy;
                                      DROP TABLE {table}_legacy;"
            ))?;
        }
    }
    if context {
        // Earlier sites cannot be inferred. Record only the membership at migration time.
        tx.execute(
            "INSERT INTO node_context
            SELECT t.id,json_extract(n.value,'$.id'),?,json_extract(n.value,'$.name'),
                   coalesce(json_extract(n.value,'$.site'),''),0
            FROM topology t,json_each(t.body,'$.nodes') n",
            [now],
        )?;
    }
    if events {
        let mut fields = String::from("message_id,node_id,node_name,event,queued_at,delivered_at");
        for name in ["attempts", "failure"] {
            if has_column(&tx, "netwatch_delivery_events_legacy", name)? {
                fields.push(',');
                fields.push_str(name);
            }
        }
        tx.execute_batch(&format!(
            "INSERT INTO netwatch_delivery_events ({fields})
             SELECT {fields} FROM netwatch_delivery_events_legacy;
             DROP TABLE netwatch_delivery_events_legacy;"
        ))?;
    }
    for (table, column, ty) in [
        (
            "maintenance_windows",
            "version",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("netwatch_outages", "elapsed", "REAL"),
        ("netwatch_outbox", "queued_at", "REAL"),
        ("netwatch_outbox", "attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("netwatch_outbox", "retry_at", "REAL NOT NULL DEFAULT 0"),
        (
            "netwatch_delivery_events",
            "attempts",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("netwatch_delivery_events", "failure", "TEXT"),
    ] {
        if !has_column(&tx, table, column)? {
            tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"), [])?;
        }
    }
    if windows || stats || events {
        // Index names formerly attached to renamed tables become available only after DROP.
        tx.execute_batch(SCHEMA)?;
    }
    tx.prepare("SELECT version FROM maintenance_windows LIMIT 0")?;
    tx.prepare("SELECT generation,observed_at FROM probe_memberships LIMIT 0")?;
    let final_schema: i64 = tx.query_row("PRAGMA schema_version", [], |row| row.get(0))?;
    if final_schema != initial_schema {
        ensure!(
            !tx.prepare("PRAGMA foreign_key_check")?.exists([])?,
            "Нарушена целостность базы Netmap"
        );
    }
    if version == 0 {
        tx.pragma_update(None, "user_version", 1)?;
    }
    tx.commit()?;
    Ok(())
}
