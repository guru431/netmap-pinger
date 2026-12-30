//! Resolve the map before a write body is read, and again under the writer lock.
use crate::{
    App, Core, accounts,
    api::{bad, fail, unavailable},
    auth::{self, User},
    model::{Graph, Settings},
};
use anyhow::{Result, ensure};
use axum::http::HeaderMap;
use serde_json::{Value, json};

#[derive(Clone)]
pub struct Access {
    pub headers: HeaderMap,
    pub requested: Option<i64>,
}

pub struct Scope {
    pub user: Option<User>,
    pub id: i64,
    pub level: i64,
    pub personal: bool,
}

impl Access {
    pub fn resolve(&self, c: &mut Core, method: &str, path: &str) -> Result<Scope> {
        let db = &c.store.db;
        let global = matches!(
            path,
            "/api/operations" | "/api/netwatch/test" | "/api/netwatch/skip"
        );
        let public = matches!(
            path,
            "/api/health" | "/api/metrics" | "/api/login" | "/api/logout" | "/api/password"
        );
        let management = path.starts_with("/api/admin/")
            || path.starts_with("/api/account/")
            || path == "/api/maps"
            || path.starts_with("/api/maps/");
        if management && !c.accounts {
            return Err(fail(404, "Учётные записи не включены"));
        }
        let user = if c.accounts && !public {
            let user = auth::user(db, &self.headers, (c.clock)())?;
            if path.starts_with("/api/admin/") || path.starts_with("/api/netwatch/") {
                ensure!(user.admin, fail(403, "Требуются права администратора"));
            }
            Some(user)
        } else {
            None
        };
        let (id, level, personal) = if global || public || management {
            (1, 2, false)
        } else if let Some(user) = &user {
            match accounts::map_access(db, user, self.requested)? {
                Some(entry) => (
                    entry["id"].as_i64().ok_or_else(bad)?,
                    entry["access"].as_i64().ok_or_else(bad)?,
                    entry["personal"] == true,
                ),
                None if self.requested.is_none() && method == "GET" && path == "/api/state" => {
                    (0, 0, false)
                }
                None => return Err(unavailable()),
            }
        } else {
            ensure!(self.requested.is_none_or(|id| id == 1), unavailable());
            (1, 2, false)
        };
        let edit = (!matches!(method, "GET" | "HEAD") && path != "/api/export/diagram")
            || path == "/api/map/versions"
            || path.starts_with("/api/map/versions/");
        ensure!(
            !edit || level == 2,
            fail(403, "Карта доступна только для просмотра")
        );
        if matches!(
            path,
            "/api/poll" | "/api/diagnostics" | "/api/map/target-check"
        ) {
            ensure!(
                !c.paused.contains_key(&id),
                fail(409, "Опрос карты приостановлен")
            );
        }
        if id != 0 {
            c.select(id)?;
        }
        Ok(Scope {
            user,
            id,
            level,
            personal,
        })
    }
}
impl Scope {
    pub fn actor(&self) -> i64 {
        self.user.as_ref().map_or(0, |u| u.id)
    }
    pub fn netwatch(&self) -> bool {
        self.id == 1 && self.user.as_ref().is_none_or(|u| u.admin)
    }

    pub fn preserve(&self, proposed: &mut Graph, current: &Graph) {
        if self.netwatch() {
            return;
        }
        let defaults = Settings::default();
        let settings = if self.id == 1 {
            &current.settings
        } else {
            &defaults
        };
        proposed
            .settings
            .netwatch_recipient
            .clone_from(&settings.netwatch_recipient);
        proposed.settings.netwatch_minutes = settings.netwatch_minutes;
        let nodes = current.index();
        for n in &mut proposed.nodes {
            n.netwatch = self.id == 1 && nodes.get(n.id.as_str()).is_none_or(|n| n.netwatch);
        }
    }

    pub fn payload(&self, g: &Graph) -> Value {
        let mut out = json!(g);
        if !self.netwatch() {
            out["settings"]["netwatch_recipient"] = json!("");
        }
        out
    }

    pub fn state(&self, app: &App, core: &Core, out: &mut Value) {
        out["generation"] = json!(app.generation.as_ref());
        out["timezone"] = json!(app.zone.name());
        let Some(user) = &self.user else {
            out["password_change"] = json!(app.proxy && app.auth.password_change());
            return;
        };
        out["account"] = json!({"username":user.username,"admin":user.admin});
        out["map_id"] = json!((self.id != 0).then_some(self.id));
        out["access"] = match self.level {
            1 => json!("view"),
            2 => json!("edit"),
            _ => Value::Null,
        };
        out["personal"] = json!(self.personal);
        out["monitoring_paused"] = json!(core.paused.get(&self.id));
        out["netwatch_settings"] = json!(self.netwatch());
        let state = core.maps.get(&self.id);
        out["probe_blocked"] = json!(state.is_some_and(|s| s.policy.blocked()));
        out["probe_restricted"] = json!(state.is_some_and(|s| !s.policy.unrestricted()));
        out["watch_navigation"] = json!(self.id == 1 && app.watch.is_some());
        if !self.netwatch() && out["graph"].is_object() {
            out["graph"]["settings"]["netwatch_recipient"] = json!("");
        }
    }
}
