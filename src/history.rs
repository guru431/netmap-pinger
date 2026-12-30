use crate::{
    api::{Query, bad, fail},
    model::Graph,
    store::{Map, rows},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

fn overflow() -> anyhow::Error {
    fail(400, "Слишком много событий. Сократите период.")
}
fn cursor(value: Option<&str>) -> Result<(Option<f64>, i64)> {
    let Some(s) = value else { return Ok((None, 0)) };
    let (ts, id) = BASE64
        .decode(s.trim_end_matches('='))
        .ok()
        .and_then(|v| serde_json::from_slice::<(f64, i64)>(&v).ok())
        .filter(|(ts, id)| ts.abs() < i64::MAX as f64 && *id != 0)
        .ok_or_else(|| fail(400, "Некорректная страница истории"))?;
    Ok((Some(ts), id))
}
fn paginate(items: &mut Vec<Value>, limit: usize) -> Value {
    if items.len() <= limit {
        return Value::Null;
    }
    items.truncate(limit);
    let last = &items[limit - 1];
    json!(BASE64.encode(json!([last["started_at"], last["id"]]).to_string()))
}

impl Map<'_> {
    pub fn prune_history(self, before: f64) -> Result<()> {
        self.db.execute(
            "DELETE FROM history WHERE id IN (SELECT id FROM history
            WHERE map_id=? AND ended_at<? LIMIT 500)",
            (self.id, before),
        )?;
        self.db.execute(
            "DELETE FROM maintenance_windows WHERE id IN (SELECT id FROM maintenance_windows
            WHERE map_id=? AND until<? LIMIT 500)",
            (self.id, before),
        )?;
        // Retain the last known site at the boundary, even when it predates the window.
        self.db.execute(
            "DELETE FROM node_context WHERE rowid IN (SELECT c.rowid FROM node_context c
            WHERE c.map_id=?1 AND c.changed_at<?2 AND c.rowid<>(SELECT b.rowid FROM node_context b
            WHERE b.map_id=c.map_id AND b.node_id=c.node_id AND b.changed_at<=?2
            ORDER BY b.changed_at DESC,b.rowid DESC LIMIT 1) LIMIT 500)",
            (self.id, before),
        )?;
        Ok(())
    }

    pub fn record(
        self,
        (node, name, target): (&str, &str, &str),
        status: &str,
        ts: f64,
        gap: f64,
        detail: &str,
    ) -> Result<()> {
        let db = self.db;
        let old=db.prepare_cached("SELECT id,node_name,status,started_at,last_at,detail FROM history WHERE map_id=? AND node_id=? AND target=? AND ended_at IS NULL")?
            .query_row((self.id,node,target),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,f64>(3)?,r.get::<_,f64>(4)?,r.get::<_,String>(5)?))).optional()?;
        let mut initial = true;
        if let Some((id, old_name, state, start, last, prior)) = old {
            if ts < last {
                return Ok(());
            }
            initial = matches!(state.as_str(), "unknown" | "paused" | "unmonitored" | "gap");
            if !initial && ts - last > gap {
                db.execute("UPDATE history SET ended_at=last_at WHERE id=?", [id])?;
                db.execute("INSERT INTO history(map_id,node_id,node_name,target,status,started_at,last_at,ended_at,detail)
                    VALUES(?,?,?,?,'gap',?,?,?,'В этот период измерений не было')",(self.id,node,name,target,last,ts,ts))?;
                initial = true;
            } else if state == status && old_name == name && (status != "paused" || prior == detail)
            {
                if prior != detail {
                    db.execute(
                        "INSERT OR IGNORE INTO history_detail VALUES(?,?,?)",
                        (id, start, prior),
                    )?;
                    db.execute(
                        "INSERT OR REPLACE INTO history_detail VALUES(?,?,?)",
                        (id, ts, detail),
                    )?;
                }
                db.prepare_cached("UPDATE history SET last_at=?,detail=? WHERE id=?")?
                    .execute((ts, detail, id))?;
                return Ok(());
            } else {
                db.execute("UPDATE history SET ended_at=? WHERE id=?", (ts, id))?;
            }
        }
        db.prepare_cached("INSERT INTO history(map_id,node_id,node_name,target,status,started_at,last_at,initial,detail) VALUES(?,?,?,?,?,?,?,?,?)")?
            .execute((self.id,node,name,target,status,ts,ts,initial,detail))?;
        Ok(())
    }

    pub fn since(self) -> Result<Option<f64>> {
        Ok(self.db.query_row(
            "SELECT min(started_at) FROM history WHERE map_id=?",
            [self.id],
            |r| r.get(0),
        )?)
    }

    pub fn search(self, q: &Query, now: f64) -> Result<Value> {
        let s = q.get("q").unwrap_or("");
        ensure!((2..=253).contains(&s.chars().count()), bad());
        let s = s.trim().to_lowercase();
        let (before, id) = cursor(q.get("cursor"))?;
        let mut items = if s.chars().count() < 2 {
            vec![]
        } else {
            rows(self.db,"WITH matched AS (
            SELECT id, node_id, node_name, target, started_at, ended_at, last_at,
                   row_number() OVER (PARTITION BY node_id, target ORDER BY
                       (instr(casefold(node_name), ?) > 0 AND target='') DESC, started_at DESC, id DESC) AS position
            FROM history WHERE map_id=? AND (instr(casefold(target), ?) > 0
                OR (target='' AND (instr(casefold(node_name), ?) > 0 OR instr(casefold(node_id), ?) > 0
                    OR node_id IN (SELECT node_id FROM node_context WHERE map_id=? AND name IS NOT NULL
                                   AND instr(casefold(name), ?) > 0))))
        ) SELECT id, node_id, node_name, target, started_at, ended_at, last_at
          FROM matched WHERE position=1 AND (? IS NULL OR (started_at, id) < (?, ?))
          ORDER BY started_at DESC, id DESC LIMIT 51",params![s,self.id,s,s,s,self.id,s,before,before,id])?
        };
        let next = paginate(&mut items, 50);
        Ok(json!({"server_time":now,"items":items,"next_cursor":next}))
    }

    pub fn history(
        self,
        q: &Query,
        g: &Graph,
        now: f64,
        stale: f64,
        sites: bool,
        zone: &str,
    ) -> Result<Value> {
        let until = q.number("until", now)?;
        let since = q.number("since", until - 86400.)?;
        ensure!(
            until.is_finite() && since.is_finite() && since < until && (until - since).is_finite(),
            fail(400, "Начало периода должно быть раньше конца")
        );
        let download = !sites && q.flag("download")?;
        let level = if sites {
            "node"
        } else {
            q.get("level").unwrap_or("address")
        };
        let node = q.get("node_id");
        let target = q.get("target");
        let ids = q.all("node_ids");
        let status = q.get("status");
        let max = 10000;
        let limit = if sites || download {
            max
        } else {
            q.number("limit", 200usize)?
        };
        ensure!(
            matches!(level, "node" | "address")
                && (sites || download || (1..=500).contains(&limit))
                && ids.len() <= 200
                && ids.iter().all(|n| n.len() <= 100)
                && matches!(status, None | Some("down" | "gap" | "error")),
            bad()
        );
        let filter = if ids.is_empty() || node.is_some() {
            None
        } else {
            Some(serde_json::to_string(&ids)?)
        };
        let (before, ident) = cursor(if download { None } else { q.get("cursor") })?;
        let problems = sites || q.flag("problems")?;
        let select = |summary: bool| -> Result<Vec<Value>> {
            let result = rows(
                self.db,
                include_str!("intervals.sql"),
                params![
                    self.id,
                    now,
                    stale,
                    since,
                    until,
                    node,
                    filter,
                    level,
                    target,
                    !summary && problems,
                    if summary { None } else { status },
                    before,
                    ident,
                    if summary { max + 1 } else { limit + 1 }
                ],
            )?;
            ensure!(!(summary || sites) || result.len() <= max, overflow());
            Ok(result)
        };
        let mut items = select(false)?;
        if sites {
            return Ok(coincident(g, items));
        }
        let next = paginate(&mut items, limit);
        let mut out =
            json!({"since":since,"until":until,"server_time":now,"recorded_since":self.since()?});
        let mut bytes = 0;
        let mut count = 0;
        for (i, item) in items.iter_mut().enumerate() {
            let id = item["id"].as_i64().unwrap();
            item["stale"] = json!(item["interrupted"] == 1);
            item["ongoing"] = json!(item["ended_at"].is_null() && item["stale"] == false);
            if id > 0 {
                let left = item["display_start"].as_f64().unwrap();
                if let Some(detail)=self.db.prepare_cached("SELECT detail FROM history_detail WHERE history_id=? AND observed_at<=? ORDER BY observed_at DESC LIMIT 1")?
                    .query_row((id,left),|r|r.get::<_,String>(0)).optional()?{item["detail"]=json!(detail);}
                let changes = rows(
                    self.db,
                    "SELECT observed_at,detail FROM history_detail WHERE history_id=? AND observed_at>? AND observed_at<? AND observed_at<=? ORDER BY observed_at LIMIT 501",
                    (id, left, until, now),
                )?;
                ensure!(changes.len() <= 500, overflow());
                item["detail_changes"] = Value::Array(changes);
            } else {
                item["detail_changes"] = json!([]);
            }
            bytes += serde_json::to_vec(&item)?.len() + 1;
            if bytes > crate::model::MAX_BODY - 1024 {
                ensure!(download, overflow());
                break;
            }
            count = i + 1;
        }
        if download {
            out["timezone"] = json!(zone);
            if !next.is_null() || count < items.len() {
                out["truncated"] = json!(true);
                items.truncate(count);
            }
        } else {
            out["next_cursor"] = next;
            out["summary"] = Value::Null;
            if let Some(n) =
                node.filter(|_| before.is_none() && (level == "node" || target.is_some()))
            {
                let end = until.min(now).max(since);
                let (spans, legacy) = self.work_spans(n, g, since, end)?;
                let mut timeline = vec![];
                let mut durations = BTreeMap::<String, f64>::new();
                let mut during = BTreeMap::<String, f64>::new();
                for row in select(true)? {
                    let left = row["display_start"].as_f64().unwrap();
                    let right = row["display_end"].as_f64().unwrap();
                    if left >= right {
                        continue;
                    }
                    let state = row["status"].as_str().unwrap();
                    timeline.push(json!([left, right, state, row["id"]]));
                    *durations.entry(state.into()).or_default() += right - left;
                    for &(a, b) in &spans[spans.partition_point(|&(_, b)| b <= left)..] {
                        if a >= right {
                            break;
                        }
                        *during.entry(state.into()).or_default() += right.min(b) - left.max(a);
                    }
                }
                let observed = ["up", "down", "partial"]
                    .iter()
                    .filter_map(|s| durations.get(*s))
                    .sum::<f64>();
                let maintenance = spans.iter().map(|(a, b)| b - a).sum::<f64>();
                out["summary"] = json!({"duration":end-since,"states":durations,"observed":observed,"maintenance":maintenance,"states_during_maintenance":during});
                out["timeline"] = Value::Array(timeline);
                out["work_spans"] = json!(spans);
                out["legacy_site"] = json!(legacy);
            }
        }
        out["items"] = Value::Array(items);
        Ok(out)
    }

    fn work_spans(
        self,
        id: &str,
        g: &Graph,
        since: f64,
        end: f64,
    ) -> Result<(Vec<(f64, f64)>, bool)> {
        let current = g.index().get(id).map(|n| n.site.as_str());
        let changes = rows(
            self.db,
            "SELECT changed_at,site,added FROM node_context WHERE map_id=? AND node_id=? ORDER BY changed_at,rowid LIMIT 10001",
            (self.id, id),
        )?;
        ensure!(changes.len() <= 10000, overflow());
        let time = |i: usize| {
            changes
                .get(i)
                .and_then(|c| c["changed_at"].as_f64())
                .unwrap_or(end)
        };
        let mut spans = vec![];
        let mut legacy = false;
        for w in rows(
            self.db,
            "SELECT since,until,site FROM maintenance_windows WHERE map_id=? AND (node_id=? OR site IS NOT NULL) AND since<? AND until>?",
            (self.id, id, end, since),
        )? {
            let left = since.max(w["since"].as_f64().unwrap());
            let right = end.min(w["until"].as_f64().unwrap());
            if left >= right {
                continue;
            }
            if w["site"].is_null() {
                spans.push((left, right));
                continue;
            }
            if left < time(0)
                && (changes.is_empty() || changes[0]["added"] == 0)
                && w["site"].as_str() == current
            {
                legacy = true;
                spans.push((left, right.min(time(0))));
            }
            for (i, change) in changes.iter().enumerate() {
                if time(i) >= right {
                    break;
                }
                let a = left.max(time(i));
                let b = right.min(time(i + 1));
                if change["site"] == w["site"] && a < b {
                    spans.push((a, b));
                    ensure!(spans.len() <= 10000, overflow());
                }
            }
        }
        spans.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut merged = Vec::<(f64, f64)>::new();
        for (a, b) in spans {
            if let Some(last) = merged.last_mut().filter(|x| x.1 >= a) {
                last.1 = last.1.max(b)
            } else {
                merged.push((a, b))
            }
        }
        Ok((merged, legacy))
    }
}

fn coincident(g: &Graph, items: Vec<Value>) -> Value {
    let index = g.index();
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for row in items {
        let Some(n) = index.get(row["node_id"].as_str().unwrap()) else {
            continue;
        };
        if n.site.is_empty() || !matches!(row["status"].as_str(), Some("down" | "error" | "gap")) {
            continue;
        }
        let (a, b) = (
            row["display_start"].as_f64().unwrap(),
            row["display_end"].as_f64().unwrap(),
        );
        if a < b {
            groups
                .entry((&n.site, row["status"].as_str().unwrap().to_owned()))
                .or_default()
                .push((a, b, row));
        }
    }
    let mut combined = vec![];
    for ((site, status), mut list) in groups {
        list.sort_by(|a, b| {
            a.0.total_cmp(&b.0)
                .then(a.1.total_cmp(&b.1))
                .then(a.2["id"].as_i64().cmp(&b.2["id"].as_i64()))
        });
        let mut left = 0;
        while left < list.len() {
            let mut end = list[left].1;
            let mut right = left + 1;
            while right < list.len() && list[right].0 < end {
                end = end.max(list[right].1);
                right += 1;
            }
            let mut events = vec![];
            let mut members = vec![];
            for (a, b, v) in &list[left..right] {
                let id = v["node_id"].as_str().unwrap();
                events.extend([(*a, 1, id), (*b, -1, id)]);
                members.push(json!({"id":v["id"],"node_id":id,"node_name":v["node_name"],"started_at":v["started_at"],"last_at":v["last_at"],"display_start":a,"display_end":b}));
            }
            events.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            let mut active = HashMap::new();
            let mut peak = 0;
            let mut overlap = 0.;
            let mut prev = list[left].0;
            for (ts, delta, id) in events {
                if active.len() >= 2 {
                    overlap += ts - prev
                }
                let cnt = active.entry(id).or_insert(0);
                *cnt += delta;
                if *cnt == 0 {
                    active.remove(id);
                }
                peak = peak.max(active.len());
                prev = ts;
            }
            if peak > 1 {
                combined.push(json!({"site":site,"status":status,"since":list[left].0,"until":end,"members":members,"overlap_seconds":overlap,"peak_nodes":peak}));
            }
            left = right;
        }
    }
    combined.sort_by(|a, b| {
        b["since"]
            .as_f64()
            .unwrap()
            .total_cmp(&a["since"].as_f64().unwrap())
    });
    json!({"items":combined})
}
