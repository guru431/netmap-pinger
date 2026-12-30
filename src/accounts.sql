-- Version 2 extends the shared SQLite schema in netmap.accounts.Accounts.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL, admin INTEGER NOT NULL CHECK(admin IN (0, 1)),
    disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0, 1))
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at REAL NOT NULL, created_at REAL, last_seen_at REAL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS user_groups (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE
);
CREATE TABLE IF NOT EXISTS group_members (
    group_id INTEGER NOT NULL REFERENCES user_groups(id), user_id INTEGER NOT NULL REFERENCES users(id),
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS group_members_user ON group_members(user_id, group_id);
CREATE TABLE IF NOT EXISTS map_owners (
    map_id INTEGER PRIMARY KEY REFERENCES topology(id), owner_id INTEGER NOT NULL REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS map_archives (
    map_id INTEGER PRIMARY KEY REFERENCES map_owners(map_id)
);
CREATE TABLE IF NOT EXISTS personal_probe_defaults (
    id INTEGER PRIMARY KEY CHECK(id=1), networks TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS map_users (
    map_id INTEGER NOT NULL REFERENCES topology(id), user_id INTEGER NOT NULL REFERENCES users(id),
    access INTEGER NOT NULL CHECK(access IN (1, 2)), PRIMARY KEY (map_id, user_id)
);
CREATE TABLE IF NOT EXISTS map_groups (
    map_id INTEGER NOT NULL REFERENCES topology(id), group_id INTEGER NOT NULL REFERENCES user_groups(id),
    access INTEGER NOT NULL CHECK(access IN (1, 2)), PRIMARY KEY (map_id, group_id)
);
CREATE TABLE IF NOT EXISTS map_probe_policy (
    map_id INTEGER PRIMARY KEY REFERENCES topology(id), networks TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_audit (
    id INTEGER PRIMARY KEY, actor TEXT NOT NULL, occurred_at REAL NOT NULL,
    action TEXT NOT NULL, map_id INTEGER, subject_id INTEGER, related_id INTEGER,
    from_revision INTEGER, to_revision INTEGER, outcome TEXT NOT NULL, source TEXT
);
CREATE INDEX IF NOT EXISTS audit_action_map ON admin_audit(action,map_id,id);
CREATE INDEX IF NOT EXISTS audit_age ON admin_audit(occurred_at);
CREATE TABLE IF NOT EXISTS personal_usage (
    map_id INTEGER PRIMARY KEY REFERENCES map_owners(map_id), targets INTEGER NOT NULL,
    bytes INTEGER NOT NULL, name TEXT NOT NULL, guard_local INTEGER NOT NULL DEFAULT 1
);
