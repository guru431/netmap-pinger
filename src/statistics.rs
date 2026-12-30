use crate::{
    api::{Query, bad, fail},
    model::{CHANNELS, Graph, Node},
    store::Map,
};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{OptionalExtension, Row, functions::Context, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

#[cfg(test)]
mod tests;

pub(crate) const RETENTION: [(i64, i64); 3] = [(300, 2), (3600, 32), (86400, 367)];
type Histogram = BTreeMap<i32, i64>;

/// Python floors timestamps before grouping them into whole UTC buckets.
/// A float-to-integer cast alone truncates pre-epoch observations toward zero.
pub(crate) fn bucket(ts: f64, step: i64) -> Result<i64> {
    let seconds = ts.floor();
    ensure!(
        (i64::MIN as f64..i64::MAX as f64).contains(&seconds),
        "Invalid statistics timestamp"
    );
    (seconds as i64)
        .div_euclid(step)
        .checked_mul(step)
        .context("Invalid statistics bucket")
}

// Keep the read/modify/write inside SQLite. The conflict clause skips this
// function entirely for retries or samples older than the current bucket.
pub(crate) fn merge_histograms(ctx: &Context<'_>) -> rusqlite::Result<String> {
    let previous = ctx.get::<String>(0)?;
    let sample = ctx.get::<String>(1)?;
    if sample == "{}" {
        return Ok(previous);
    }
    let invalid = |e| rusqlite::Error::UserFunctionError(Box::new(e));
    let mut counts: Histogram = serde_json::from_str(&previous).map_err(invalid)?;
    for (code, count) in serde_json::from_str::<Histogram>(&sample).map_err(invalid)? {
        let value = counts.entry(code).or_default();
        *value = value
            .checked_add(count)
            .ok_or(rusqlite::Error::IntegralValueOutOfRange(1, count))?;
    }
    serde_json::to_string(&counts).map_err(invalid)
}

fn round_rtt(value: f64) -> f64 {
    // Multiplication by 1000 can turn a near tie into an exact midpoint.
    // Decimal formatting in that case matches Python's round(value, 3).
    let scaled = value * 1000.;
    if scaled.fract() == 0.5 {
        format!("{value:.3}").parse().unwrap()
    } else {
        scaled.round_ties_even() / 1000.
    }
}

#[derive(Default)]
struct Measures {
    sent: i64,
    received: i64,
    errors: i64,
    min: Option<f64>,
    max: Option<f64>,
    total: f64,
    squares: f64,
    first: Option<f64>,
    last: Option<f64>,
    histogram: Histogram,
}
impl Measures {
    fn add(&mut self, row: &Row, histogram: &Histogram) -> Result<()> {
        self.sent += row.get::<_, i64>("sent")?;
        self.received += row.get::<_, i64>("received")?;
        self.errors += row.get::<_, i64>("errors")?;
        self.total += row.get::<_, f64>("total")?;
        self.squares += row.get::<_, f64>("squares")?;
        for (attr, col, op) in [
            (&mut self.min, "minimum", f64::min as fn(f64, f64) -> f64),
            (&mut self.max, "maximum", f64::max),
            (&mut self.first, "first_at", f64::min),
            (&mut self.last, "last_at", f64::max),
        ] {
            if let Some(v) = row.get::<_, Option<f64>>(col)? {
                *attr = Some(op(attr.unwrap_or(v), v));
            }
        }
        for (&key, &n) in histogram {
            *self.histogram.entry(key).or_default() += n
        }
        Ok(())
    }
    fn summary(&self) -> Value {
        let mut rtt = Value::Null;
        let count = self.histogram.values().sum::<i64>() as f64;
        if count > 0. {
            let mean = self.total / count;
            let quantile = |p: f64| {
                let rank = p * (count - 1.);
                let mut n = 0;
                let mut lower = None;
                for (&code, &freq) in &self.histogram {
                    n += freq;
                    if n <= rank.floor() as i64 {
                        continue;
                    }
                    let value = (code as f64 / 16.)
                        .exp_m1()
                        .max(self.min.unwrap_or_default())
                        .min(self.max.unwrap_or_default());
                    let low = *lower.get_or_insert(value);
                    if n > rank.ceil() as i64 {
                        return round_rtt(low + (value - low) * rank.fract());
                    }
                }
                0.
            };
            rtt = json!({"min":self.min,"max":self.max,"mean":round_rtt(mean),"median":quantile(0.5),"p95":quantile(0.95),
                "stddev":round_rtt((self.squares/count-mean*mean).max(0.).sqrt())});
        }
        json!({"sent":self.sent,"received":self.received,"errors":self.errors,"first_at":self.first,"last_at":self.last,"rtt_ms":rtt,
            "loss":(self.sent>0).then(||100.*(self.sent-self.received) as f64/self.sent as f64)})
    }
}
pub(crate) struct Filters<'a> {
    duration: i64,
    step: i64,
    selection: Selection<'a>,
}

enum Selection<'a> {
    Compare(Vec<(&'a str, &'a str)>),
    Page { query: &'a Query, number: usize },
}

impl<'a> Filters<'a> {
    pub fn new(q: &'a Query, compare: bool) -> Result<Self> {
        let (duration, step) = match q.get("period").unwrap_or("3h") {
            "3h" => (10800, 300),
            "1d" => (86400, 300),
            "1w" => (7 * 86400, 3600),
            "1m" => (30 * 86400, 7200),
            "1y" => (365 * 86400, 86400),
            _ => return Err(bad()),
        };
        let selection = if compare {
            let series = q.all("series");
            ensure!((2..=4).contains(&series.len()), bad());
            ensure!(
                series.iter().collect::<HashSet<_>>().len() == series.len(),
                fail(422, "Выберите разные адреса для сравнения")
            );
            let mut bindings = Vec::new();
            for binding in series {
                let invalid = || fail(422, "Укажите узел и адрес");
                let (id, t) = binding.split_once(':').ok_or_else(invalid)?;
                ensure!(
                    !t.is_empty() && id.chars().count() <= 100 && t.chars().count() <= 253,
                    invalid()
                );
                bindings.push((id, t));
            }
            Selection::Compare(bindings)
        } else {
            q.lengths(&[("node_id", 100), ("site", 100), ("target", 253)])?;
            let page = q.count("page", 1)?;
            ensure!(
                (1..=1_000_000).contains(&page)
                    && q.get("channel").is_none_or(|s| CHANNELS.contains(&s)),
                bad()
            );
            Selection::Page {
                query: q,
                number: page,
            }
        };
        Ok(Self {
            duration,
            step,
            selection,
        })
    }
}

impl Map<'_> {
    pub fn boundary(self, node: &str, target: &str) -> Result<Option<f64>> {
        let args = (self.id, node, target);
        if let Some(t) = self
            .db
            .query_row(
                "SELECT bound_at FROM probe_bindings WHERE map_id=? AND node_id=? AND target=?",
                args,
                |r| r.get::<_, f64>(0),
            )
            .optional()?
        {
            return Ok((t != 0.).then_some(t));
        }
        if target.is_empty() {
            return Ok(None);
        }
        Ok(self.db.query_row("SELECT min(started_at) FROM history INDEXED BY history_node_time
            WHERE map_id=?1 AND node_id=?2 AND target=?3
            AND status NOT IN ('paused','unmonitored','unknown')
            AND started_at > (SELECT min(started_at) FROM history INDEXED BY history_target_time
                WHERE map_id=?1 AND target=?3 AND node_id<>?2
                AND status NOT IN ('paused','unmonitored','unknown'))
            AND (started_at = (SELECT min(started_at) FROM history INDEXED BY history_node_time
                WHERE map_id=?1 AND node_id=?2 AND target=?3
                AND status NOT IN ('paused','unmonitored','unknown'))
                OR started_at >= (SELECT max(coalesce(ended_at, started_at)) FROM history INDEXED BY history_node_time
                    WHERE map_id=?1 AND node_id=?2 AND target=?3
                    AND status IN ('paused','unmonitored')))",args,|r|r.get(0))?)
    }

    pub fn aggregate(self, target: &str, status: &str, ts: f64, rtt: Option<f64>) -> Result<()> {
        self.db
            .prepare_cached("DELETE FROM released_bindings WHERE map_id=? AND target=?")?
            .execute((self.id, target))?;
        let sent = matches!(status, "up" | "down");
        let received = status == "up";
        let rtt = rtt.filter(|v| received && *v >= 0. && v.is_finite());
        let val = rtt.unwrap_or_default();
        let histogram = if rtt.is_some() {
            let code = (val.ln_1p() * 16.).round_ties_even() as i32;
            format!(r#"{{"{code}":1}}"#)
        } else {
            "{}".to_owned()
        };
        let mut write=self.db.prepare_cached("INSERT INTO probe_statistics VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(map_id,target,resolution,bucket) DO UPDATE SET
                sent=sent+excluded.sent, received=received+excluded.received, errors=errors+excluded.errors,
                minimum=coalesce(min(minimum,excluded.minimum),minimum,excluded.minimum),
                maximum=coalesce(max(maximum,excluded.maximum),maximum,excluded.maximum),
                total=total+excluded.total, squares=squares+excluded.squares,
                histogram=merge_rtt_histograms(histogram,excluded.histogram), last_at=excluded.last_at
            WHERE excluded.last_at > probe_statistics.last_at")?;
        for (step, _) in RETENTION {
            let bucket = bucket(ts, step)?;
            write.execute(params![
                self.id,
                target,
                step,
                bucket,
                sent,
                received,
                !sent,
                rtt,
                rtt,
                val,
                val * val,
                histogram,
                ts,
                ts
            ])?;
        }
        Ok(())
    }
    pub fn prune_stats(self, ts: f64) -> Result<usize> {
        let mut removed = 0;
        for (step, days) in RETENTION {
            removed+=self.db.execute("DELETE FROM probe_statistics WHERE map_id=?1 AND (target,resolution,bucket) IN
                (SELECT target,resolution,bucket FROM probe_statistics WHERE map_id=?1 AND resolution=?2 AND bucket<?3 ORDER BY bucket LIMIT 2000)",
                (self.id,step,bucket(ts - (days * 86400) as f64, step)?))?;
        }
        Ok(removed)
    }

    fn series(self, n: &Node, t: &str, since: i64, now: f64, step: i64) -> Result<Value> {
        let resolution = if step == 7200 { 3600 } else { step };
        let boundary = self.boundary(&n.id, t)?;
        let mut overall = Measures::default();
        let mut buckets = BTreeMap::<i64, Measures>::new();
        if !t.is_empty() {
            let mut query=self.db.prepare_cached("SELECT * FROM probe_statistics WHERE map_id=?1 AND target=?2 AND resolution=?3
          AND bucket>=?4 AND bucket<?5 AND last_at<=?5 AND (?6 IS NULL OR first_at>=?6) ORDER BY bucket")?;
            let mut rows = query.query((self.id, t, resolution, since, now, boundary))?;
            while let Some(row) = rows.next()? {
                let hist = serde_json::from_str(&row.get::<_, String>("histogram")?)?;
                let bucket = row.get::<_, i64>("bucket")?.div_euclid(step) * step;
                buckets.entry(bucket).or_default().add(row, &hist)?;
                overall.add(row, &hist)?;
            }
        }
        let points: Vec<_> = buckets
            .into_iter()
            .map(|(bucket, m)| {
                let mut item = m.summary();
                item["time"] = json!(bucket);
                item["since"] = json!(boundary.map_or(bucket as f64, |b| b.max(bucket as f64)));
                item["until"] = json!((bucket as f64 + step as f64).min(now));
                item
            })
            .collect();
        Ok(
            json!({"node_id":n.id,"name":n.name,"site":n.site,"target":t,"channel":n.address_channels.get(t),"enabled":n.enabled,
            "comment":n.address_comments.get(t).map_or("",String::as_str),"scope":"address","binding_since":boundary,
            "summary":overall.summary(),"points":points}),
        )
    }
    pub fn statistics(self, g: &Graph, filters: Filters, now: f64) -> Result<Value> {
        let Filters {
            duration,
            step,
            selection,
        } = filters;
        let since = bucket(now - duration as f64, step)?;
        let mut out = json!({"since":since,"until":now,"step":step});
        let mut items = vec![];
        match selection {
            Selection::Compare(series) => {
                for (id, t) in series {
                    let n = g
                        .nodes
                        .iter()
                        .find(|n| n.id == id && n.addresses.iter().any(|a| a == t))
                        .ok_or_else(|| fail(404, "Адрес не найден у выбранного узла"))?;
                    items.push(self.series(n, t, since, now, step)?);
                }
            }
            Selection::Page {
                query: q,
                number: page,
            } => {
                let mut count = 0;
                for n in &g.nodes {
                    if q.get("node_id").is_some_and(|s| s != n.id)
                        || q.get("site").is_some_and(|s| s != n.site)
                    {
                        continue;
                    }
                    for t in n
                        .addresses
                        .iter()
                        .map(String::as_str)
                        .chain(n.addresses.is_empty().then_some(""))
                    {
                        if q.get("target").is_some_and(|s| s != t)
                            || q.get("channel").is_some_and(|s| {
                                n.address_channels.get(t).map(String::as_str) != Some(s)
                            })
                        {
                            continue;
                        }
                        if count / 8 == page - 1 {
                            items.push(self.series(n, t, since, now, step)?)
                        }
                        count += 1;
                    }
                }
                out["total"] = json!(count);
                out["page"] = json!(page);
                out["page_size"] = json!(8);
            }
        }
        out["items"] = Value::Array(items);
        Ok(out)
    }
}
