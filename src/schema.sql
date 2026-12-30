-- SQLite user_version 1, same core tables and indexes as netmap.store.Store.
CREATE TABLE IF NOT EXISTS topology (
    id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, body TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS topology_backups (
    id INTEGER PRIMARY KEY, map_id INTEGER NOT NULL REFERENCES topology(id),
    revision INTEGER NOT NULL, created_at REAL NOT NULL, body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS topology_backups_map ON topology_backups(map_id, id);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT, map_id INTEGER NOT NULL REFERENCES topology(id),
    node_id TEXT, site TEXT, since REAL NOT NULL, until REAL NOT NULL, reason TEXT NOT NULL,
    suppress_mail INTEGER NOT NULL, version INTEGER NOT NULL DEFAULT 0,
    CHECK(since<until), CHECK((node_id IS NULL)<>(site IS NULL))
);
CREATE INDEX IF NOT EXISTS maintenance_map_time ON maintenance_windows(map_id, until, since);

CREATE TABLE IF NOT EXISTS probes (
    map_id INTEGER NOT NULL REFERENCES topology(id), target TEXT NOT NULL,
    status TEXT NOT NULL, checked_at REAL NOT NULL, rtt_ms REAL, detail TEXT NOT NULL,
    PRIMARY KEY (map_id, target)
);

CREATE TABLE IF NOT EXISTS probe_memberships (
    map_id INTEGER NOT NULL REFERENCES topology(id),
    node_id TEXT NOT NULL, target TEXT NOT NULL, generation INTEGER NOT NULL, observed_at REAL,
    PRIMARY KEY(map_id, node_id, target)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS node_context (
    map_id INTEGER NOT NULL, node_id TEXT NOT NULL, changed_at REAL NOT NULL,
    name TEXT, site TEXT, added INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS node_context_time ON node_context(map_id,node_id,changed_at);

CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL, node_name TEXT NOT NULL, target TEXT NOT NULL,
    status TEXT NOT NULL, started_at REAL NOT NULL, last_at REAL NOT NULL,
    ended_at REAL, initial INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
    map_id INTEGER NOT NULL DEFAULT 1,
    CHECK(last_at >= started_at), CHECK(ended_at IS NULL OR ended_at >= started_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS history_open ON history(map_id, node_id, target)

    WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS history_node_time ON history(map_id, node_id, target, started_at);
CREATE INDEX IF NOT EXISTS history_target_time ON history(map_id, target, started_at, node_id);
CREATE INDEX IF NOT EXISTS history_time ON history(map_id, started_at, id);
CREATE INDEX IF NOT EXISTS history_end ON history(map_id, ended_at);
CREATE INDEX IF NOT EXISTS history_node_end ON history(map_id,node_id,target,ended_at,started_at);

CREATE TABLE IF NOT EXISTS history_detail (
    history_id INTEGER NOT NULL REFERENCES history(id) ON DELETE CASCADE,
    observed_at REAL NOT NULL, detail TEXT NOT NULL,
    PRIMARY KEY (history_id, observed_at)
);

CREATE TABLE IF NOT EXISTS probe_statistics (
    map_id INTEGER NOT NULL REFERENCES topology(id),
    target TEXT NOT NULL, resolution INTEGER NOT NULL, bucket INTEGER NOT NULL,
    sent INTEGER NOT NULL, received INTEGER NOT NULL, errors INTEGER NOT NULL,
    minimum REAL, maximum REAL, total REAL NOT NULL, squares REAL NOT NULL,
    histogram TEXT NOT NULL, first_at REAL NOT NULL, last_at REAL NOT NULL,
    PRIMARY KEY (map_id, target, resolution, bucket)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS probe_statistics_expiry

    ON probe_statistics(map_id, resolution, bucket);

CREATE TABLE IF NOT EXISTS probe_bindings (
    map_id INTEGER NOT NULL REFERENCES topology(id), node_id TEXT NOT NULL, target TEXT NOT NULL,
    bound_at REAL NOT NULL, PRIMARY KEY(map_id, node_id, target)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS released_bindings (
    map_id INTEGER NOT NULL, target TEXT NOT NULL, node_id TEXT NOT NULL, bound_at REAL NOT NULL,
    PRIMARY KEY(map_id, target, node_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS statistics_last ON probe_statistics(map_id,last_at) WHERE resolution=86400;

CREATE TABLE IF NOT EXISTS netwatch_outages (
    node_id TEXT PRIMARY KEY, started_at REAL NOT NULL, last_down_at REAL NOT NULL,
    announced INTEGER NOT NULL DEFAULT 0, elapsed REAL
);

CREATE TABLE IF NOT EXISTS netwatch_outbox (
    id INTEGER PRIMARY KEY, message_id TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
    queued_at REAL,
    attempts INTEGER NOT NULL DEFAULT 0, retry_at REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS netwatch_delivery (
    id INTEGER PRIMARY KEY CHECK(id=1), last_delivered REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS netwatch_delivery_events (
    message_id TEXT NOT NULL, node_id TEXT NOT NULL, node_name TEXT NOT NULL,
    event TEXT NOT NULL, queued_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, delivered_at REAL,
    failure TEXT, PRIMARY KEY(message_id,node_id)
);
CREATE INDEX IF NOT EXISTS netwatch_outbox_message ON netwatch_outbox(message_id);
CREATE INDEX IF NOT EXISTS netwatch_events_node ON netwatch_delivery_events(node_id, queued_at DESC);
