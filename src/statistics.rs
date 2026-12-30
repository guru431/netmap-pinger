use crate::{
    api::{Query, bad, fail},
    model::{CHANNELS, Graph, Node},
    store::Map,
};
use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

pub(crate) const RETENTION: [(i64, i64); 3] = [(300, 2), (3600, 32), (86400, 367)];
type Histogram = BTreeMap<i32, i64>;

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
            let round = |x: f64| (x * 1000.).round_ties_even() / 1000.;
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
                        return round(low + (value - low) * rank.fract());
                    }
                }
                0.
            };
            rtt = json!({"min":self.min,"max":self.max,"mean":round(mean),"median":quantile(0.5),"p95":quantile(0.95),
                "stddev":round((self.squares/count-mean*mean).max(0.).sqrt())});
        }
        json!({"sent":self.sent,"received":self.received,"errors":self.errors,"first_at":self.first,"last_at":self.last,"rtt_ms":rtt,
            "loss":(self.sent>0).then(||100.*(self.sent-self.received) as f64/self.sent as f64)})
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
        self.db.execute(
            "DELETE FROM released_bindings WHERE map_id=? AND target=?",
            (self.id, target),
        )?;
        let sent = matches!(status, "up" | "down");
        let received = status == "up";
        let rtt = rtt.filter(|v| received && *v >= 0. && v.is_finite());
        let val = rtt.unwrap_or_default();
        let mut read=self.db.prepare_cached("SELECT histogram FROM probe_statistics WHERE map_id=? AND target=? AND resolution=? AND bucket=?")?;
        let mut write=self.db.prepare_cached("INSERT INTO probe_statistics VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(map_id,target,resolution,bucket) DO UPDATE SET
                sent=sent+excluded.sent, received=received+excluded.received, errors=errors+excluded.errors,
                minimum=coalesce(min(minimum,excluded.minimum),minimum,excluded.minimum),
                maximum=coalesce(max(maximum,excluded.maximum),maximum,excluded.maximum),
                total=total+excluded.total, squares=squares+excluded.squares,
                histogram=excluded.histogram, last_at=excluded.last_at
            WHERE excluded.last_at > probe_statistics.last_at")?;
        for (step, _) in RETENTION {
            let bucket = (ts / step as f64).floor() as i64 * step;
            let raw = read
                .query_row((self.id, target, step, bucket), |r| r.get::<_, String>(0))
                .optional()?;
            let mut hist: Histogram = serde_json::from_str(raw.as_deref().unwrap_or("{}"))?;
            if rtt.is_some() {
                *hist
                    .entry((val.ln_1p() * 16.).round_ties_even() as i32)
                    .or_default() += 1
            }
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
                serde_json::to_string(&hist)?,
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
                (self.id,step,(ts as i64-days*86400).div_euclid(step)*step))?;
        }
        Ok(removed)
    }

    fn series(self, n: &Node, t: &str, since: i64, now: f64, step: i64) -> Result<Value> {
        let resolution = if step == 7200 { 3600 } else { step };
        let boundary = self.boundary(&n.id, t)?;
        let mut overall = Measures::default();
        let mut buckets = BTreeMap::<i64, Measures>::new();
        let mut query=self.db.prepare_cached("SELECT * FROM probe_statistics WHERE map_id=?1 AND target=?2 AND resolution=?3
          AND bucket>=?4 AND bucket<?5 AND last_at<=?5 AND (?6 IS NULL OR first_at>=?6) ORDER BY bucket")?;
        let mut rows = query.query((self.id, t, resolution, since, now, boundary))?;
        while let Some(row) = rows.next()? {
            let hist = serde_json::from_str(&row.get::<_, String>("histogram")?)?;
            let bucket = row.get::<_, i64>("bucket")?.div_euclid(step) * step;
            buckets.entry(bucket).or_default().add(row, &hist)?;
            overall.add(row, &hist)?;
        }
        let points: Vec<_> = buckets
            .into_iter()
            .map(|(bucket, m)| {
                let mut item = m.summary();
                item["time"] = json!(bucket);
                item["since"] = json!((bucket as f64).max(boundary.unwrap_or_default()));
                item["until"] = json!(((bucket + step) as f64).min(now));
                item
            })
            .collect();
        Ok(
            json!({"node_id":n.id,"name":n.name,"site":n.site,"target":t,"channel":n.address_channels.get(t),"enabled":n.enabled,
            "comment":n.address_comments.get(t).map_or("",String::as_str),"scope":"address","binding_since":boundary,
            "summary":overall.summary(),"points":points}),
        )
    }
    pub fn statistics(self, g: &Graph, q: &Query, now: f64, compare: bool) -> Result<Value> {
        q.lengths(&[("node_id", 100), ("site", 100), ("target", 253)])?;
        let (duration, step) = match q.get("period").unwrap_or("3h") {
            "3h" => (10800, 300),
            "1d" => (86400, 300),
            "1w" => (7 * 86400, 3600),
            "1m" => (30 * 86400, 7200),
            "1y" => (365 * 86400, 86400),
            _ => return Err(bad()),
        };
        let since = ((now - duration as f64) / step as f64).floor() as i64 * step;
        let mut out = json!({"since":since,"until":now,"step":step});
        let mut items = vec![];
        if compare {
            let series = q.all("series");
            ensure!(
                (2..=4).contains(&series.len())
                    && series.iter().collect::<HashSet<_>>().len() == series.len(),
                bad()
            );
            for binding in series {
                let (id, t) = binding.split_once(':').ok_or_else(bad)?;
                ensure!(
                    !t.is_empty() && id.chars().count() <= 100 && t.chars().count() <= 253,
                    bad()
                );
                let n = g
                    .nodes
                    .iter()
                    .find(|n| n.id == id && n.addresses.iter().any(|a| a == t))
                    .ok_or_else(|| fail(404, "Адрес не найден у выбранного узла"))?;
                items.push(self.series(n, t, since, now, step)?);
            }
        } else {
            let page = q.number("page", 1usize)?;
            ensure!(
                (1..=1000000).contains(&page)
                    && q.get("channel").is_none_or(|s| CHANNELS.contains(&s)),
                bad()
            );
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
        out["items"] = Value::Array(items);
        Ok(out)
    }
}
