"""Account credentials, sessions and per-map access in the local SQLite database."""
from __future__ import annotations

import argparse
from contextlib import closing
from getpass import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time

import bcrypt

from .history import History, MAP_PAUSES
from .model import Graph, stored_graph
from .store import Conflict, SCHEMA_VERSION, Store

SESSION_AGE = 12 * 60 * 60
LOGIN_PATTERN = r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$"
BCRYPT_PATTERN = r"\$2[aby]\$(?:0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}"
HASH_ROUNDS = 600_000
FAKE_HASH = f"{HASH_ROUNDS}$" + "00" * 48
PERSONAL_MAPS = 5
PERSONAL_TARGETS = 500
ARCHIVE_LIMIT = 20
STORAGE_MIB = 128


class QuotaExceeded(ValueError):
    def __init__(self, message, limit):
        super().__init__(message.format(limit))
        self.detail = {"message": message, "params": [limit]}


def password_bytes(password: object, *, new=False) -> bytes:
    if not isinstance(password, str) or not password or any(ch in password for ch in "\x00\r\n"):
        raise ValueError("Пароль должен занимать до 72 байт и не содержать переносов строк")
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Пароль должен занимать до 72 байт и не содержать переносов строк") from None
    if len(encoded) > 72:
        raise ValueError("Пароль должен занимать до 72 байт и не содержать переносов строк")
    if new and len(password) < 12:
        raise ValueError("Введите пароль длиной не менее 12 символов")
    return encoded


def hash_password(password: bytes, salt: bytes | None = None, rounds: int | None = None) -> str:
    salt = secrets.token_bytes(16) if salt is None else salt
    rounds = HASH_ROUNDS if rounds is None else rounds
    digest = hashlib.pbkdf2_hmac("sha256", password, salt, rounds)
    return f"{rounds}${(salt + digest).hex()}"


def verify_password(password: bytes, stored: str) -> bool:
    if not isinstance(stored, str):
        return False
    if stored.startswith("$2"):
        try:
            return bcrypt.checkpw(password, stored.encode("ascii"))
        except ValueError:
            return False
    match = re.fullmatch(r"([1-9][0-9]*)\$([0-9a-f]{32})[0-9a-f]{64}", stored)
    if not match or len(match[1]) > len(str(HASH_ROUNDS)) or int(match[1]) > HASH_ROUNDS:
        return False
    return hmac.compare_digest(hash_password(password, bytes.fromhex(match[2]), int(match[1])), stored)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def read_htpasswd_hash(path: Path, username: str) -> str:
    matches = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        name, separator, digest = line.partition(":")
        if separator and name == username:
            matches.append(digest)
    if len(matches) != 1 or not re.fullmatch(BCRYPT_PATTERN, matches[0]):
        raise ValueError("The htpasswd file must contain one bcrypt entry for the selected username")
    return matches[0]


class Accounts:
    def __init__(self, conn, *, initialize=True):
        self.conn = conn
        if not initialize:
            return
        with conn:
            conn.executescript("""BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL, admin INTEGER NOT NULL CHECK(admin IN (0, 1)),
                disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0, 1))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at REAL NOT NULL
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
                from_revision INTEGER, to_revision INTEGER, outcome TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS audit_action_map ON admin_audit(action,map_id,id);
            CREATE INDEX IF NOT EXISTS audit_age ON admin_audit(occurred_at);
            CREATE TABLE IF NOT EXISTS personal_usage (
                map_id INTEGER PRIMARY KEY REFERENCES map_owners(map_id), targets INTEGER NOT NULL,
                bytes INTEGER NOT NULL, name TEXT NOT NULL, guard_local INTEGER NOT NULL DEFAULT 1
            );
            """)
            for column in ("created_at", "last_seen_at"):
                if column not in {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}:
                    conn.execute(f"ALTER TABLE sessions ADD COLUMN {column} REAL")
                    conn.execute(f"UPDATE sessions SET {column}=expires_at-?", (SESSION_AGE,))
            if "source" not in {row[1] for row in conn.execute("PRAGMA table_info(admin_audit)")}:
                conn.execute("ALTER TABLE admin_audit ADD COLUMN source TEXT")
            for row in conn.execute("""SELECT t.id,t.body FROM topology t JOIN map_owners o ON o.map_id=t.id
                    LEFT JOIN personal_usage p ON p.map_id=t.id WHERE p.map_id IS NULL"""):
                self.update_usage(row["id"], stored_graph(row["body"]), new=False)
            if "disabled" not in {row[1] for row in conn.execute("PRAGMA table_info(users)")}:
                conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0, 1))")

            if conn.execute("PRAGMA user_version").fetchone()[0] == 1:
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def enabled(self) -> bool:
        return self.conn.execute("SELECT EXISTS(SELECT 1 FROM users WHERE admin=1)").fetchone()[0] == 1

    def user(self, username):
        return self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def create_user(self, username, password_hash, *, actor=None):
        with self.conn:
            user_id = self.conn.execute("INSERT INTO users(username,password_hash,admin) VALUES (?,?,0)",
                                        (username.lower(), password_hash)).lastrowid
            if actor is not None:
                self.audit(actor, "create_user", subject_id=user_id)
            return user_id

    def create_initial_admin(self, username, password_hash):
        with self.conn:
            return self.conn.execute("""INSERT INTO users(username,password_hash,admin)
                SELECT ?, ?, 1 WHERE NOT EXISTS (SELECT 1 FROM users WHERE admin=1)""",
                (username.lower(), password_hash)).rowcount == 1

    def start_session(self, user, now):
        token = secrets.token_urlsafe(32)
        with self.conn:
            self.conn.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
            created = self.conn.execute("""INSERT INTO sessions
                SELECT ?, id, ?, ?, ? FROM users WHERE id=? AND password_hash=? AND disabled=0""",
                (token_digest(token), now + SESSION_AGE, now, now, user["id"], user["password_hash"])).rowcount
            # Insertion order survives a backwards wall clock without evicting the new session.
            self.conn.execute("""DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions
                WHERE user_id=? ORDER BY rowid DESC LIMIT -1 OFFSET 20)""", (user["id"],))
        return token if created else None

    def session_user(self, token, now):
        if token and len(token) == 43:
            user = self.conn.execute("""SELECT u.*, s.last_seen_at FROM users u JOIN sessions s ON s.user_id=u.id
                WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0""", (token_digest(token), now)).fetchone()
            if user and now - user["last_seen_at"] >= 600:
                with self.conn:
                    self.conn.execute("UPDATE sessions SET last_seen_at=? WHERE token_hash=?", (now, token_digest(token)))
            return user
        return None

    def revoke(self, actor, user_id, keep=""):
        with self.conn:
            self.conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user_id, token_digest(keep)))
            self.audit(actor, "revoke_sessions", subject_id=user_id)

    def end_session(self, token):
        if token and len(token) == 43:
            with self.conn:
                self.conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))

    def change_password(self, user, password_hash):
        with self.conn:
            changed = self.conn.execute("UPDATE users SET password_hash=? WHERE id=? AND password_hash=? AND disabled=0",
                                        (password_hash, user["id"], user["password_hash"])).rowcount
            if changed:
                self.conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        return changed

    def personal_maps(self, owner_id, *, include_archived=False):
        return self.conn.execute("""SELECT t.id,p.targets FROM topology t JOIN personal_usage p ON p.map_id=t.id
            JOIN map_owners o ON o.map_id=t.id LEFT JOIN map_archives a ON a.map_id=t.id
            WHERE o.owner_id=? AND (? OR a.map_id IS NULL)""", (owner_id, include_archived)).fetchall()

    @staticmethod
    def target_count(graph):
        return len({a for node in graph.nodes if node.enabled for a in node.addresses})

    def update_usage(self, map_id, graph, *, new=True):
        self.conn.execute("""INSERT INTO personal_usage(map_id,targets,bytes,name,guard_local)
            SELECT id,?,length(CAST(body AS BLOB)) + (SELECT coalesce(sum(length(CAST(body AS BLOB))),0)
                FROM topology_backups WHERE map_id=?),?,? FROM topology WHERE id=?
            ON CONFLICT(map_id) DO UPDATE SET targets=excluded.targets,bytes=excluded.bytes,name=excluded.name""",
                          (self.target_count(graph), map_id, graph.name, new, map_id))

    def check_storage(self, owner, *, previous=0):
        archived, size = self.conn.execute("""SELECT count(a.map_id), coalesce(sum(p.bytes),0)
            FROM map_owners o JOIN personal_usage p USING(map_id) LEFT JOIN map_archives a USING(map_id)
            WHERE o.owner_id=?""", (owner,)).fetchone()
        if archived > ARCHIVE_LIMIT:
            raise QuotaExceeded("Допускается до {0} архивных карт", ARCHIVE_LIMIT)
        if size > max(previous, STORAGE_MIB * 1024 * 1024):
            raise QuotaExceeded("Объём личных карт и версий ограничен {0} МиБ", STORAGE_MIB)

    def quota(self, owner_id, *, graph=None, map_id=None, extra=()):
        maps = [*self.personal_maps(owner_id), *extra]
        counts = {row["id"]: row["targets"] for row in maps}
        before = sum(counts.values())
        archived = map_id is not None and self.archived(map_id)
        planned = self.target_count(graph) if graph is not None else 0
        after = before if archived else before - counts.get(map_id, 0) + planned
        return {"maps": len(maps), "map_limit": PERSONAL_MAPS, "targets": before, "target_limit": PERSONAL_TARGETS,
                "after": after, "archived": archived, "map_targets": planned,
                "blocked": not archived and after > PERSONAL_TARGETS and (map_id is None or after > before)}

    def check_quota(self, owner_id, *, graph=None, map_id=None, extra=()):
        usage = self.quota(owner_id, graph=graph, map_id=map_id, extra=extra)
        if map_id is None and usage["maps"] + int(graph is not None) > PERSONAL_MAPS:
            raise QuotaExceeded("Одному владельцу доступно до {0} активных личных карт", PERSONAL_MAPS)
        if usage["blocked"]:
            raise QuotaExceeded("Личные карты владельца могут опрашивать до {0} целей", PERSONAL_TARGETS)

    def archived(self, map_id):
        return self.conn.execute("SELECT 1 FROM map_archives WHERE map_id=?", (map_id,)).fetchone() is not None

    def set_archived(self, actor, map_id, archived, *, observed_at=None, gap_after=45):
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            owner = self.conn.execute("SELECT owner_id FROM map_owners WHERE map_id=?", (map_id,)).fetchone()
            if owner is None or owner["owner_id"] != actor["id"]:
                raise LookupError("Карта не найдена")
            if self.archived(map_id) == archived:
                return
            before = self.monitor_maps()
            if archived:
                self.conn.execute("INSERT INTO map_archives VALUES (?)", (map_id,))
                self.check_storage(actor["id"])
            else:
                self.conn.execute("DELETE FROM map_archives WHERE map_id=?", (map_id,))
                self.check_quota(actor["id"])
            self.sync_pauses(before, lambda mid: (observed_at, gap_after) if observed_at is not None else None)
            self.audit(actor, "archive_private_map" if archived else "restore_private_map", map_id=map_id)

    def monitor_maps(self):
        rows = self.conn.execute("""WITH excess AS (
            SELECT owner_id FROM map_owners JOIN personal_usage USING(map_id)
            LEFT JOIN map_archives a USING(map_id) WHERE a.map_id IS NULL
            GROUP BY owner_id HAVING COUNT(*)>? OR SUM(targets)>?
        ) SELECT t.id, u.disabled, a.map_id IS NOT NULL AS archived, e.owner_id IS NOT NULL AS over_quota
            FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id
            LEFT JOIN users u ON u.id=o.owner_id LEFT JOIN map_archives a ON a.map_id=t.id
            LEFT JOIN excess e ON e.owner_id=o.owner_id
            WHERE t.id<>1 ORDER BY t.id""", (PERSONAL_MAPS, PERSONAL_TARGETS))
        return {row["id"]: ("archived" if row["archived"] else
                            "owner" if row["disabled"] else "quota" if row["over_quota"] else None) for row in rows}

    def active_map_ids(self):
        return [map_id for map_id, reason in self.monitor_maps().items() if reason is None]

    def set_disabled(self, actor, user_id, disabled, transfer_to=None, *, observation=None):
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            user = self.conn.execute("SELECT id,admin FROM users WHERE id=?", (user_id,)).fetchone()
            if user is None:
                raise LookupError("Аккаунт не найден")
            if user["admin"]:
                raise ValueError("Аккаунт администратора нельзя отключить")
            before = self.monitor_maps()
            if transfer_to is not None:
                recipient = self.conn.execute("SELECT disabled FROM users WHERE id=?", (transfer_to,)).fetchone()
                if not disabled or transfer_to == user_id or recipient is None or recipient["disabled"]:
                    raise ValueError("Выберите другого активного владельца")
                transferred = self.personal_maps(user_id, include_archived=True)
                active = [row for row in transferred if not self.archived(row["id"])]
                # A legacy owner can transfer their existing load to a recipient
                # with no other active maps. Collection stays paused above quota.
                if active and self.personal_maps(transfer_to):
                    self.check_quota(transfer_to, extra=active)
                self.conn.execute("UPDATE map_owners SET owner_id=? WHERE owner_id=?", (transfer_to, user_id))
                self.check_storage(transfer_to)
                for row in transferred:
                    self.audit(actor, "transfer_private_map", map_id=row["id"],
                               subject_id=transfer_to, related_id=user_id)
            self.conn.execute("UPDATE users SET disabled=? WHERE id=?", (disabled, user_id))
            if disabled:
                self.conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            self.sync_pauses(before, observation)
            self.audit(actor, "disable_user" if disabled else "enable_user", subject_id=user_id)

    def sync_pauses(self, before, observation=None):
        for map_id, current in self.monitor_maps().items():
            if before is None:
                rows = self.conn.execute("""SELECT DISTINCT detail FROM history
                    WHERE map_id=? AND ended_at IS NULL AND status='paused'""", (map_id,))
                previous = next((key for (detail,) in rows for key, text in MAP_PAUSES.items() if detail == text), None)
            else:
                previous = before.get(map_id)
            if previous == current:
                continue
            stamp = observation(map_id) if observation else None
            if stamp is None:
                interval = self.conn.execute("""SELECT coalesce(json_extract(body,'$.settings.interval'),15)
                    FROM topology WHERE id=?""", (map_id,)).fetchone()[0]
                stamp = time.time(), interval * 3
            History(self.conn, map_id).pause_changed(current is not None, *stamp, MAP_PAUSES[current or previous])
            self.conn.execute("DELETE FROM probes WHERE map_id=?", (map_id,))

    def audit(self, actor, action, *, map_id=None, subject_id=None, related_id=None, revisions=(None, None),
              outcome="applied", source=None):
        self.conn.execute("""INSERT INTO admin_audit
            (actor, occurred_at, action, map_id, subject_id, related_id, from_revision, to_revision, outcome, source)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
                          (actor["username"], time.time(), action, map_id, subject_id, related_id, *revisions, outcome, source))

    def prune(self, before):
        with self.conn:
            self.conn.execute("""DELETE FROM admin_audit WHERE id IN (SELECT id FROM admin_audit
                WHERE occurred_at<? AND id NOT IN (SELECT max(id) FROM admin_audit
                    WHERE action IN ('probe_policy','default_probe_policy') GROUP BY action,map_id)
                ORDER BY occurred_at LIMIT 500)""", (before,))

    def audit_entries(self, before=None, action=None, actor=None, map_id=None, security=False):
        rows = self.conn.execute("""SELECT a.*, u.username AS subject_user,
            g.name AS subject_group, r.username AS related_user, rg.name AS related_group
            FROM admin_audit a LEFT JOIN users u ON u.id=a.subject_id
            LEFT JOIN user_groups g ON g.id=a.subject_id LEFT JOIN users r ON r.id=a.related_id
            LEFT JOIN user_groups rg ON rg.id=a.related_id
            WHERE (? IS NULL OR a.id<?) AND (? IS NULL OR a.action=?) AND (? IS NULL OR a.actor=?)
              AND (? IS NULL OR a.map_id=?) AND (NOT ? OR a.action<>'edit_map')
            ORDER BY a.id DESC LIMIT 100""", (before, before, action, action, actor, actor, map_id, map_id, security))
        results = []
        for raw in rows:
            row = dict(raw)
            action = row["action"]
            user, group, related, related_group = (row.pop(key) for key in
                                                     ("subject_user", "subject_group", "related_user", "related_group"))
            is_group = action.startswith("grant_group_") or action == "create_group"
            row["subject_kind"] = ("group" if is_group else "user") if row["subject_id"] is not None else None
            row["subject_name"] = group if is_group else user
            row["related_kind"] = ("group" if action.startswith("group_member_") else "user") if row["related_id"] is not None else None
            row["related_name"] = related_group if row["related_kind"] == "group" else related
            results.append(row)
        return results

    def create_map(self, name, owner_id, actor=None):
        graph = Graph(name=name)
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            if owner_id is not None:
                self.check_quota(owner_id, graph=graph)
            map_id = self.insert_map(graph, owner_id)
            if actor is not None:
                self.audit(actor, "create_map", map_id=map_id)
        return map_id

    def insert_map(self, graph, owner_id):
        """Create a map and its initial policy within the caller's transaction."""
        map_id = self.conn.execute("INSERT INTO topology(revision,body) VALUES (0,?)",
                                   (graph.model_dump_json(),)).lastrowid
        if owner_id is not None:
            self.conn.execute("INSERT INTO map_owners VALUES (?,?)", (map_id, owner_id))
            self.update_usage(map_id, graph)
            self.check_storage(owner_id)
            defaults = self.default_probe_policy()
            if defaults is not None:
                self.conn.execute("INSERT INTO map_probe_policy VALUES (?,?)", (map_id, json.dumps(defaults)))
        return map_id

    def default_probe_policy(self):
        row = self.conn.execute("SELECT networks FROM personal_probe_defaults WHERE id=1").fetchone()
        return json.loads(row["networks"]) if row else []

    def probe_policy_revision(self, map_id):
        action = "default_probe_policy" if map_id is None else "probe_policy"
        row = self.conn.execute("""SELECT id FROM admin_audit WHERE action=? AND map_id IS ?
            ORDER BY id DESC LIMIT 1""", (action, map_id)).fetchone()
        return row[0] if row else 0

    def save_default_probe_policy(self, actor, networks):
        return self.save_probe_policy(actor, None, networks, self.probe_policy_revision(None))

    def save_probe_policy(self, actor, map_id, networks, revision):
        with self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            if revision != self.probe_policy_revision(map_id):
                raise Conflict("Политика опроса изменилась. Проверьте актуальные сети.")
            if map_id is None:
                self.conn.execute("""INSERT INTO personal_probe_defaults VALUES (1,?)
                        ON CONFLICT(id) DO UPDATE SET networks=excluded.networks""", (json.dumps(networks),))
            elif networks is None:
                self.conn.execute("DELETE FROM map_probe_policy WHERE map_id=?", (map_id,))
            else:
                self.conn.execute("""INSERT INTO map_probe_policy VALUES (?,?)
                    ON CONFLICT(map_id) DO UPDATE SET networks=excluded.networks""", (map_id, json.dumps(networks)))
            self.audit(actor, "default_probe_policy" if map_id is None else "probe_policy", map_id=map_id)
            return self.probe_policy_revision(map_id)

    def shared(self, map_id):
        return self.conn.execute("""SELECT t.id FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id
            WHERE t.id=? AND o.owner_id IS NULL""", (map_id,)).fetchone() is not None

    def map_access(self, user, map_id=None, *, names=False):
        # An owner is the only principal eligible for a personal map. On a shared
        # map, the strongest direct or inherited grant wins.
        name_column = ", coalesce(p.name, json_extract(t.body, '$.name')) AS name" if names else ""
        restrict_map = "WHERE t.id=:map" if map_id is not None else ""
        return self.conn.execute(f"""
            WITH available AS (
                SELECT t.id, o.owner_id IS NOT NULL AS personal, a.map_id IS NOT NULL AS archived,
                    CASE WHEN o.owner_id IS NOT NULL THEN (o.owner_id=:user)*2
                    WHEN :admin THEN 2 ELSE max(coalesce(u.access,0), coalesce((
                        SELECT max(g.access) FROM map_groups g JOIN group_members m USING(group_id)
                        WHERE g.map_id=t.id AND m.user_id=:user),0)) END AS access
                    {name_column}
                FROM topology t LEFT JOIN map_owners o ON o.map_id=t.id
                LEFT JOIN personal_usage p ON p.map_id=t.id
                LEFT JOIN map_archives a ON a.map_id=t.id
                LEFT JOIN map_users u ON u.map_id=t.id AND u.user_id=:user
                {restrict_map}
            ) SELECT * FROM available WHERE access>0 ORDER BY archived, id
        """, {"user": user["id"], "admin": user["admin"], "map": map_id})

    def inherited_grants(self, map_id, user_id):
        return [dict(row) for row in self.conn.execute("""SELECT u.name, g.access
            FROM map_groups g JOIN group_members m USING (group_id) JOIN user_groups u ON u.id=g.group_id
            WHERE g.map_id=? AND m.user_id=? ORDER BY u.name, u.id""", (map_id, user_id))]

    def directory(self):
        return {
            "users": [dict(row) for row in self.conn.execute(
                "SELECT id, username, admin, disabled FROM users ORDER BY username")],
            "groups": [dict(row) for row in self.conn.execute("SELECT id, name FROM user_groups ORDER BY name")],
            "members": [dict(row) for row in self.conn.execute("SELECT group_id, user_id FROM group_members")],
        }

    def create_group(self, name, *, actor=None):
        with self.conn:
            group_id = self.conn.execute("INSERT INTO user_groups(name) VALUES (?)", (name,)).lastrowid
            if actor is not None:
                self.audit(actor, "create_group", subject_id=group_id)
            return group_id

    def membership(self, group_id, user_id, member, *, actor=None):
        with self.conn:
            if member:
                changed = self.conn.execute("INSERT OR IGNORE INTO group_members VALUES (?,?)", (group_id, user_id))
            else:
                changed = self.conn.execute("DELETE FROM group_members WHERE group_id=? AND user_id=?", (group_id, user_id))
            if actor is not None and changed.rowcount:
                self.audit(actor, "group_member_added" if member else "group_member_removed",
                           subject_id=user_id, related_id=group_id)

    def grants(self, map_id):
        return [dict(row) for row in self.conn.execute("""
            SELECT 'user' AS kind, user_id AS principal_id, access FROM map_users WHERE map_id=?
            UNION ALL SELECT 'group', group_id, access FROM map_groups WHERE map_id=?
            ORDER BY kind, principal_id
        """, (map_id, map_id))]

    def grant(self, map_id, kind, principal_id, access, *, actor=None):
        table, column = ("map_users", "user_id") if kind == "user" else ("map_groups", "group_id")
        with self.conn:
            if access is None:
                changed = self.conn.execute(f"DELETE FROM {table} WHERE map_id=? AND {column}=?", (map_id, principal_id))
            else:
                changed = self.conn.execute(f"""INSERT INTO {table} VALUES (?,?,?)
                    ON CONFLICT(map_id,{column}) DO UPDATE SET access=excluded.access
                    WHERE access<>excluded.access""",
                    (map_id, principal_id, access))
            if actor is not None and changed.rowcount:
                action = {None: "revoke", 1: "view", 2: "edit"}[access]
                self.audit(actor, f"grant_{kind}_{action}", map_id=map_id, subject_id=principal_id)


def main():
    parser = argparse.ArgumentParser(description="Create the initial Netmap Pinger administrator")
    default_db = Path(__file__).resolve().parent.parent / "var" / "netmap.sqlite"
    parser.add_argument("--db", type=Path, help="SQLite path (NETMAP_DB or var/netmap.sqlite)", default=Path(os.environ.get("NETMAP_DB", default_db)))
    parser.add_argument("--username", default="admin")
    parser.add_argument("--from-htpasswd", type=Path, help="Import the existing bcrypt password for this username")
    args = parser.parse_args()
    if not re.fullmatch(LOGIN_PATTERN, args.username):
        parser.error("Use 1–64 ASCII letters, digits, dots, underscores or hyphens for the username")
    try:
        if args.db.exists():
            with closing(sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
                if (conn.execute("SELECT 1 FROM sqlite_schema WHERE name='users'").fetchone()
                        and Accounts(conn, initialize=False).enabled()):
                    parser.error("An administrator already exists")
    except sqlite3.Error as exc:
        parser.error(str(exc))
    try:
        if args.from_htpasswd:
            digest = read_htpasswd_hash(args.from_htpasswd, args.username)
        else:
            password = getpass("Password: ")
            if password != getpass("Repeat password: "):
                parser.error("Passwords do not match")
            digest = hash_password(password_bytes(password, new=True))
    except (OSError, EOFError, UnicodeError):
        parser.error("Could not read the htpasswd file" if args.from_htpasswd else "Could not read the password")
    except ValueError as exc:
        parser.error(str(exc))
    try:
        args.db.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
        with tempfile.TemporaryDirectory(dir=args.db.parent) as scratch:
            path = args.db if args.db.exists() else Path(scratch) / "new.sqlite"
            with closing(Store(path)) as store:
                accounts = Accounts(store.conn)
                if not accounts.create_initial_admin(args.username, digest):
                    parser.error("An administrator already exists")
            if path != args.db:
                args.db.hardlink_to(path)
    except (OSError, sqlite3.Error) as exc:
        parser.error(str(exc))
    print(f"Administrator {args.username.lower()} created. Restart Netmap Pinger to enable accounts.")


if __name__ == "__main__":
    main()
