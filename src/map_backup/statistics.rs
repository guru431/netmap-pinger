use super::{STATISTICS, valid_target};
use crate::{statistics::RETENTION, store::Map};
use anyhow::{Context, Result, ensure};
use rusqlite::{
    Connection, params_from_iter,
    types::{ToSqlOutput, ValueRef},
};
use std::collections::BTreeMap;

pub(super) fn restore(
    archive: &Connection,
    map: Map,
    source_id: i64,
    captured: Option<f64>,
) -> Result<()> {
    let mut select = archive.prepare(&format!("SELECT {STATISTICS} FROM probe_statistics"))?;
    let mut data = select.query([])?;
    let mut insert = map
        .db
        .prepare("INSERT INTO probe_statistics VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    while let Some(row) = data.next()? {
        let step: i64 = row.get(2)?;
        let bucket: i64 = row.get(3)?;
        let sent: i64 = row.get(4)?;
        let received: i64 = row.get(5)?;
        let errors: i64 = row.get(6)?;
        let total: f64 = row.get(9)?;
        let squares: f64 = row.get(10)?;
        let first: f64 = row.get(12)?;
        let last: f64 = row.get(13)?;
        ensure!(
            row.get::<_, i64>(0)? == source_id
                && valid_target(&row.get::<_, String>(1)?)
                && RETENTION.iter().any(|&(resolution, _)| resolution == step)
                && bucket % step == 0
                && sent >= received
                && received >= 0
                && errors >= 0
                && (sent > 0 || errors > 0)
                && captured.is_none_or(|ts| last <= ts)
                && bucket as f64 <= first
                && first <= last
                && last < bucket as f64 + step as f64
                && total.is_finite()
                && squares.is_finite()
                && total >= 0.
                && squares >= 0.,
            "Invalid ICMP statistics bucket"
        );
        validate_latency(
            &row.get::<_, String>(11)?,
            received,
            row.get(7)?,
            row.get(8)?,
            total,
            squares,
        )?;
        // All columns except the map ID have already been checked above.
        insert.execute(params_from_iter(
            std::iter::once(ValueRef::Integer(map.id))
                .chain((1..14).map(|i| row.get_ref_unwrap(i)))
                .map(ToSqlOutput::Borrowed),
        ))?;
    }
    Ok(())
}

fn within(value: f64, low: f64, high: f64) -> bool {
    let close = |x: f64| x.is_finite() && (x - value).abs() <= 1e-8 * x.abs().max(value.abs());
    (low <= value || close(low)) && (value <= high || close(high))
}

fn validate_latency(
    packed: &str,
    received: i64,
    min: Option<f64>,
    max: Option<f64>,
    total: f64,
    squares: f64,
) -> Result<()> {
    let raw: BTreeMap<String, i64> =
        serde_json::from_str(packed).context("Invalid ICMP latency histogram")?;
    if raw.is_empty() {
        ensure!(
            min.is_none() && max.is_none() && total == 0. && squares == 0.,
            "Invalid ICMP latency histogram"
        );
        return Ok(());
    }
    let lo = min.context("Missing minimum latency")?;
    let hi = max.context("Missing maximum latency")?;
    let (lo2, hi2) = (lo * lo, hi * hi);
    ensure!(
        0. <= lo && lo <= hi && hi2.is_finite(),
        "Invalid ICMP latency range"
    );
    let mut count = 0;
    let mut bins = BTreeMap::new();
    for (key, n) in raw {
        let code = key
            .parse::<u16>()
            .context("Invalid ICMP latency histogram")?;
        ensure!(
            code.to_string() == key && code <= 11356 && n > 0 && n <= received - count,
            "Invalid ICMP latency histogram"
        );
        count += n;
        bins.insert(code, n);
    }
    let code = |x: f64| (x.ln_1p() * 16.).round_ties_even() as u16;
    ensure!(
        bins.keys().next() == Some(&code(lo)) && bins.keys().next_back() == Some(&code(hi)),
        "ICMP latency histogram disagrees with the observed range"
    );
    // Intersect each quantized bin with the extrema before bounding the two moments.
    let (mut low, mut high, mut low2, mut high2) = (0., 0., 0., 0.);
    for (key, n) in bins {
        let left = lo.max(((f64::from(key) - 0.5) / 16.).exp_m1());
        let right = hi.min(((f64::from(key) + 0.5) / 16.).exp_m1());
        low += left * n as f64;
        high += right * n as f64;
        low2 += left * left * n as f64;
        high2 += right * right * n as f64;
    }
    ensure!(
        within(total, low, high) && within(squares, low2, high2),
        "ICMP latency sums disagree with the histogram"
    );
    let count = count as f64;
    let mean = total / count;
    let moment = squares / count;
    let span = (hi - lo) / count;
    let span2 = (hi2 - lo2) / count;
    ensure!(
        within(mean, lo + span, hi - span)
            && within(moment, (mean * mean).max(lo2 + span2), hi2 - span2),
        "ICMP latency sums disagree with the observed range"
    );
    Ok(())
}
