use crate::{
    api::{Query, bad, fail},
    model::Graph,
    store::{Map, casefold, row_json, rows},
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

mod download;
#[cfg(test)]
mod tests;
pub use download::stream;

const MAX_ROWS: usize = 10_000;
const BATCH: usize = 500;

#[derive(Clone, Copy)]
enum Report {
    Events,
    Summary,
    Sites,
}

// Limit both branches before SQLite materializes the observations shared
// by the real intervals and virtual gaps. Only static fragments enter the SQL.
fn intervals(node: bool, group: bool, target: bool, level: &str, report: Report) -> String {
    let index = match (node || group, target, level) {
        (true, true, _) | (true, _, "node") => "history_node_end",
        (true, false, _) => "history_node_time",
        (false, true, _) => "history_target_time",
        _ => "history_end",
    };
    let by_node = if node {
        " AND node_id=?6"
    } else if group {
        " AND node_id IN (SELECT value FROM json_each(?7))"
    } else {
        ""
    };
    let by_target = if target {
        " AND target=?9"
    } else if level == "node" {
        " AND target=''"
    } else {
        " AND target<>''"
    };
    include_str!("intervals.sql")
        .replace("/*closed_index*/", index)
        .replace("/*objects*/", &format!("{by_node}{by_target}"))
        .replace("/*report*/", match report {
            Report::Events => include_str!("history/events.sql"),
            Report::Summary => "SELECT id,status,display_start,display_end FROM page ORDER BY started_at DESC,id DESC",
            Report::Sites => "SELECT p.id,p.node_id,p.started_at,p.last_at,p.status,p.display_start,p.display_end,h.node_name
                              FROM page p JOIN history h ON h.id=abs(p.id) AND h.map_id=?1",
        })
}

fn overflow() -> anyhow::Error {
    fail(400, "Слишком много событий. Сократите период.")
}
fn cursor(value: Option<&str>) -> Result<(Option<f64>, i64)> {
    let Some(s) = value.filter(|s| !s.is_empty()) else {
        return Ok((None, 0));
    };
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

pub(crate) struct Search {
    text: String,
    before: Option<f64>,
    id: i64,
}

impl Search {
    pub fn new(q: &Query) -> Result<Self> {
        q.lengths(&[("cursor", 200)])?;
        let text = q.get("q").unwrap_or("");
        ensure!((2..=253).contains(&text.chars().count()), bad());
        let trimmed = text.trim();
        if trimmed.chars().count() < 2 {
            return Ok(Self {
                text: String::new(),
                before: None,
                id: 0,
            });
        }
        let (before, id) = cursor(q.get("cursor"))?;
        Ok(Self {
            text: casefold(trimmed),
            before,
            id,
        })
    }
}

pub(crate) struct Filters<'a> {
    since: f64,
    until: f64,
    open_end: bool,
    sites: bool,
    download: bool,
    level: &'a str,
    node: Option<&'a str>,
    target: Option<&'a str>,
    filter: Option<String>,
    problems: bool,
    status: Option<&'a str>,
    before: Option<f64>,
    ident: i64,
    limit: usize,
}

impl<'a> Filters<'a> {
    pub(crate) fn new(q: &'a Query, now: f64, sites: bool) -> Result<Self> {
        ensure!(
            !sites || (q.get("since").is_some() && q.get("until").is_some()),
            bad()
        );
        let until = q.timestamp("until", now)?;
        let since = q.timestamp("since", until - 86400.)?;
        ensure!(
            until.is_finite() && since.is_finite() && since < until && (until - since).is_finite(),
            fail(400, "Начало периода должно быть раньше конца")
        );
        // The site report always covers the entire map for the requested period.
        if sites {
            return Ok(Self {
                since,
                until,
                open_end: false,
                sites,
                download: false,
                level: "node",
                node: None,
                target: None,
                filter: None,
                problems: true,
                status: None,
                before: None,
                ident: 0,
                limit: MAX_ROWS,
            });
        }
        q.lengths(&[("node_id", 100), ("target", 253), ("cursor", 200)])?;
        let download = q.flag("download")?;
        let level = q.get("level").unwrap_or("address");
        let node = q.get("node_id").filter(|s| !s.is_empty());
        let target = q.get("target");
        let ids = q.all("node_ids");
        let status = q.get("status");
        let page_size = q.count("limit", 200)?;
        ensure!((1..=500).contains(&page_size), bad());
        let limit = if download { MAX_ROWS } else { page_size };
        ensure!(
            matches!(level, "node" | "address")
                && ids.len() <= 200
                && matches!(status, None | Some("down" | "gap" | "error")),
            bad()
        );
        let filter = if ids.is_empty() || node.is_some() {
            None
        } else {
            ensure!(
                ids.iter().all(|n| n.chars().count() <= 100),
                fail(400, "Нужен список от 1 до 200 узлов")
            );
            Some(serde_json::to_string(&ids)?)
        };
        let (before, ident) = cursor(if download { None } else { q.get("cursor") })?;
        let problems = q.flag("problems")?;

        Ok(Self {
            since,
            until,
            open_end: q.get("until").is_none(),
            sites,
            download,
            level,
            node,
            target,
            filter,
            problems,
            status,
            before,
            ident,
            limit,
        })
    }

    // Keep the requested start fixed when the pinned snapshot contains
    // observations newer than the clock sampled during authorization.
    fn at_snapshot(mut self, now: f64) -> Self {
        if self.open_end {
            self.until = now;
        }
        self
    }

    fn summary_node(&self) -> Option<&'a str> {
        self.node.filter(|_| {
            self.before.is_none()
                && (self.level == "node" || self.target.is_some_and(|s| !s.is_empty()))
        })
    }

    fn query<T>(
        &self,
        map: Map,
        now: f64,
        stale: f64,
        report: Report,
        read: impl FnOnce(&[String], rusqlite::Rows<'_>) -> Result<T>,
    ) -> Result<T> {
        let sql = intervals(
            self.node.is_some(),
            self.filter.is_some(),
            self.target.is_some(),
            self.level,
            report,
        );
        let summary = matches!(report, Report::Summary);
        let mut stmt = map.db.prepare_cached(&sql)?;
        let names = stmt
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let count = if summary {
            MAX_ROWS + 1
        } else {
            self.limit + 1
        };
        let rows = stmt.query(params![
            map.id,
            now,
            stale,
            self.since,
            self.until,
            self.node,
            self.filter,
            self.level,
            self.target,
            !summary && self.problems,
            if summary { None } else { self.status },
            self.before,
            self.ident,
            count
        ])?;
        read(&names, rows)
    }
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
        ensure!(
            ts.is_finite()
                && matches!(
                    status,
                    "up" | "down"
                        | "partial"
                        | "error"
                        | "unknown"
                        | "stale"
                        | "gap"
                        | "paused"
                        | "unmonitored"
                ),
            "Invalid history state or timestamp"
        );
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

    pub fn search(self, search: Search, now: f64) -> Result<Value> {
        let Search {
            text: s,
            before,
            id,
        } = search;
        if s.is_empty() {
            return Ok(json!({"server_time":now,"items":[],"next_cursor":null}));
        }
        let mut items = rows(self.db,"WITH matched AS (
            SELECT id, node_id, node_name, target, started_at, ended_at, last_at,
                   row_number() OVER (PARTITION BY node_id, target ORDER BY
                       (instr(casefold(node_name), ?) > 0 AND target='') DESC, started_at DESC, id DESC) AS position
            FROM history WHERE map_id=? AND (instr(casefold(target), ?) > 0
                OR (target='' AND (instr(casefold(node_name), ?) > 0 OR instr(casefold(node_id), ?) > 0
                    OR node_id IN (SELECT node_id FROM node_context WHERE map_id=? AND name IS NOT NULL
                                   AND instr(casefold(name), ?) > 0))))
        ) SELECT id, node_id, node_name, target, started_at, ended_at, last_at
          FROM matched WHERE position=1 AND (? IS NULL OR (started_at, id) < (?, ?))
          ORDER BY started_at DESC, id DESC LIMIT 51",params![s,self.id,s,s,s,self.id,s,before,before,id])?;
        let next = paginate(&mut items, 50);
        Ok(json!({"server_time":now,"items":items,"next_cursor":next}))
    }

    // At most two detail queries per 500 intervals. A baseline change at
    // display_start belongs to the interval itself, not its later changes.
    fn details(self, batch: &mut [Value], since: f64, until: f64, now: f64) -> Result<bool> {
        let mut positions = HashMap::new();
        for (index, item) in batch.iter_mut().enumerate() {
            item["stale"] = json!(item["interrupted"] == 1);
            item["ongoing"] = json!(item["ended_at"].is_null() && item["stale"] == false);
            item["detail_changes"] = json!([]);
            let id = item["id"].as_i64().unwrap();
            if id > 0 {
                positions.insert(id, index);
            }
        }
        if positions.is_empty() {
            return Ok(true);
        }
        let ids = serde_json::to_string(&positions.keys().collect::<Vec<_>>())?;
        let mut baseline = self.db.prepare_cached(
            "SELECT h.id,(SELECT detail FROM history_detail d WHERE d.history_id=h.id
               AND d.observed_at<=max(h.started_at,?2) ORDER BY observed_at DESC LIMIT 1)
             FROM history h NOT INDEXED WHERE h.id IN (SELECT value FROM json_each(?1))",
        )?;
        let mut rows = baseline.query((&ids, since))?;
        while let Some(row) = rows.next()? {
            if let Some(detail) = row.get::<_, Option<String>>(1)? {
                batch[positions[&row.get::<_, i64>(0)?]]["detail"] = Value::String(detail);
            }
        }
        let mut changes = self.db.prepare_cached(
            "SELECT history_id,observed_at,detail FROM history_detail
             WHERE history_id IN (SELECT value FROM json_each(?1)) AND observed_at>?2
               AND observed_at<?3 AND observed_at<=?4 ORDER BY history_id,observed_at LIMIT 5001",
        )?;
        let mut rows = changes.query((&ids, since, until, now))?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            let item = &mut batch[positions[&row.get::<_, i64>(0)?]];
            let ts = row.get::<_, f64>(1)?;
            let detail = row.get::<_, String>(2)?;
            let left = item["display_start"].as_f64().unwrap();
            let changes = item["detail_changes"].as_array_mut().unwrap();
            if count > 5000 || changes.len() >= 500 {
                return Ok(false);
            }
            if ts <= left {
                item["detail"] = Value::String(detail);
            } else {
                changes.push(json!({"observed_at":ts,"detail":detail}));
            }
        }
        Ok(true)
    }

    pub(crate) fn history(self, filters: Filters, now: f64, stale: f64) -> Result<Value> {
        let filters = filters.at_snapshot(now);
        let Filters {
            since,
            until,
            limit,
            sites,
            ..
        } = filters;
        ensure!(!filters.download, bad());
        if sites {
            let graph = self.graph()?;
            return filters.query(self, now, stale, Report::Sites, |_, cursor| {
                coincident(&graph, cursor)
            });
        }
        let mut items = filters.query(self, now, stale, Report::Events, |names, mut cursor| {
            let mut page = Vec::new();
            while let Some(row) = cursor.next()? {
                page.push(row_json(row, names)?);
            }
            Ok(page)
        })?;
        let next = paginate(&mut items, limit);
        ensure!(self.details(&mut items, since, until, now)?, overflow());
        let mut out = json!({"since":since,"until":until,"server_time":now,
            "recorded_since":self.since()?,"next_cursor":next,"summary":null});
        if let Some(n) = filters.summary_node() {
            let end = until.min(now).max(since);
            let (spans, legacy) = self.work_spans(n, since, end)?;
            let mut timeline = vec![];
            let mut durations = BTreeMap::<String, f64>::new();
            let mut during = BTreeMap::<String, f64>::new();
            filters.query(self, now, stale, Report::Summary, |_, mut cursor| {
                let mut count = 0;
                while let Some(row) = cursor.next()? {
                    count += 1;
                    ensure!(count <= MAX_ROWS, overflow());
                    let left: f64 = row.get("display_start")?;
                    let right: f64 = row.get("display_end")?;
                    if left >= right {
                        continue;
                    }
                    let state = row.get_ref("status")?.as_str()?;
                    timeline.push(json!([left, right, state, row.get::<_, i64>("id")?]));
                    *durations.entry(state.into()).or_default() += right - left;
                    for &(a, b) in &spans[spans.partition_point(|&(_, b)| b <= left)..] {
                        if a >= right {
                            break;
                        }
                        *during.entry(state.into()).or_default() += right.min(b) - left.max(a);
                    }
                }
                Ok(())
            })?;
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
        out["items"] = Value::Array(items);
        Ok(out)
    }

    fn work_spans(self, id: &str, since: f64, end: f64) -> Result<(Vec<(f64, f64)>, bool)> {
        if end <= since {
            return Ok((vec![], false));
        }
        let mut contexts = self.db.prepare_cached(
            "SELECT changed_at,site,added FROM node_context WHERE map_id=? AND node_id=? ORDER BY changed_at,rowid LIMIT 10001",
        )?;
        let changes = contexts
            .query_map((self.id, id), |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(changes.len() <= MAX_ROWS, overflow());
        // A renamed or removed node can have many site changes. Index its
        // actual membership once, then intersect only the matching windows.
        let mut membership = HashMap::<_, Vec<_>>::new();
        for (i, (start, name, _)) in changes.iter().enumerate() {
            let stop = changes.get(i + 1).map_or(end, |c| c.0).min(end);
            if let Some(site) = name.as_deref().filter(|s| !s.is_empty())
                && *start < stop
                && stop > since
            {
                membership.entry(site).or_default().push((*start, stop));
            }
        }
        let (first, migrated) = changes.first().map_or((end, true), |c| (c.0, !c.2));
        // Only a legacy period before the first recorded site needs the
        // current topology. Read that field from the same pinned snapshot.
        let current: Option<String> = if migrated && since < first {
            self.db
                .query_row(
                    "SELECT coalesce(json_extract(n.value,'$.site'),'') FROM topology t,
                 json_each(t.body,'$.nodes') n WHERE t.id=? AND json_extract(n.value,'$.id')=?",
                    (self.id, id),
                    |r| r.get(0),
                )
                .optional()?
        } else {
            None
        };
        let mut spans = vec![];
        let mut legacy = false;
        let mut windows = self.db.prepare_cached(
            "SELECT since,until,site FROM maintenance_windows WHERE map_id=? AND (node_id=? OR site IS NOT NULL) AND since<? AND until>?",
        )?;
        let mut windows = windows.query((self.id, id, end, since))?;
        while let Some(w) = windows.next()? {
            let left = since.max(w.get(0)?);
            let right = end.min(w.get(1)?);
            if left >= right {
                continue;
            }
            let Some(site) = w.get_ref(2)?.as_str_or_null()?.filter(|s| !s.is_empty()) else {
                spans.push((left, right));
                continue;
            };
            if left < first && Some(site) == current.as_deref() {
                legacy = true;
                spans.push((left, right.min(first)));
            }
            let Some(periods) = membership.get(site) else {
                continue;
            };
            for &(a, b) in &periods[periods.partition_point(|&(_, stop)| stop <= left)..] {
                if a >= right {
                    break;
                }
                spans.push((left.max(a), right.min(b)));
                ensure!(spans.len() <= MAX_ROWS, overflow());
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

fn coincident(g: &Graph, mut cursor: rusqlite::Rows<'_>) -> Result<Value> {
    #[derive(serde::Serialize)]
    struct Member<'a> {
        id: i64,
        node_id: &'a str,
        node_name: String,
        started_at: f64,
        last_at: f64,
        display_start: f64,
        display_end: f64,
    }

    let index = g.index();
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    let mut count = 0;
    while let Some(row) = cursor.next()? {
        count += 1;
        ensure!(count <= MAX_ROWS, overflow());
        let Some(n) = index.get(row.get_ref("node_id")?.as_str()?) else {
            continue;
        };
        let status = row.get_ref("status")?.as_str()?;
        if n.site.is_empty() || !matches!(status, "down" | "error" | "gap") {
            continue;
        }
        let a: f64 = row.get("display_start")?;
        let b: f64 = row.get("display_end")?;
        if a < b {
            groups
                .entry((&n.site, status.to_owned()))
                .or_default()
                .push(Member {
                    id: row.get("id")?,
                    node_id: &n.id,
                    node_name: row.get("node_name")?,
                    started_at: row.get("started_at")?,
                    last_at: row.get("last_at")?,
                    display_start: a,
                    display_end: b,
                });
        }
    }
    let mut combined = vec![];
    for ((site, status), mut list) in groups {
        list.sort_by(|a, b| {
            a.display_start
                .total_cmp(&b.display_start)
                .then(a.display_end.total_cmp(&b.display_end))
                .then(a.id.cmp(&b.id))
        });
        let mut left = 0;
        while left < list.len() {
            let mut end = list[left].display_end;
            let mut right = left + 1;
            while right < list.len() && list[right].display_start < end {
                end = end.max(list[right].display_end);
                right += 1;
            }
            let members = &list[left..right];
            let mut events = Vec::with_capacity(members.len() * 2);
            for m in members {
                events.extend([
                    (m.display_start, 1, m.node_id),
                    (m.display_end, -1, m.node_id),
                ]);
            }
            events.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            let mut active = HashMap::new();
            let mut peak = 0;
            let mut overlap = 0.;
            let mut prev = list[left].display_start;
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
                combined.push(json!({"site":site,"status":status,"since":list[left].display_start,"until":end,"members":members,"overlap_seconds":overlap,"peak_nodes":peak}));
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
    Ok(json!({"items":combined}))
}
