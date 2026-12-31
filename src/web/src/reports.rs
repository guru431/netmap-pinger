//! Geometry and interval calculations for the browser's ICMP and history reports.
use serde::{Deserialize, Serialize};
use serde_json::{Result, from_slice, to_vec};
use std::collections::BTreeMap;

const WIDTH: f64 = 1000.;
const LATENCY_BOTTOM: f64 = 93.;
const LOSS_TOP: f64 = 107.;

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Max,
    Log,
    P95,
    Compare,
}

#[derive(Deserialize)]
struct Chart {
    since: f64,
    until: f64,
    step: f64,
    mode: Mode,
    items: Vec<Series>,
}

#[derive(Deserialize)]
struct Series {
    binding_since: Option<f64>,
    summary: Summary,
    points: Vec<Point>,
}

#[derive(Deserialize)]
struct Summary {
    rtt_ms: Option<Rtt>,
}

#[derive(Deserialize)]
struct Rtt {
    min: f64,
    median: f64,
    p95: f64,
    max: f64,
}

#[derive(Deserialize)]
struct Point {
    time: f64,
    since: Option<f64>,
    until: Option<f64>,
    sent: u64,
    received: u64,
    errors: u64,
    loss: Option<f64>,
    rtt_ms: Option<Rtt>,
}

#[derive(Serialize)]
struct Tick {
    time: f64,
    end: f64,
    cursor: f64,
}

type Counts = [u64; 3];
type Rect = [f64; 4];

#[derive(Serialize, Deserialize)]
struct Bucket {
    point: Option<usize>,
    left: f64,
    right: f64,
    before: Counts,
    after: Counts,
}

#[derive(Serialize)]
struct Latency {
    center: [f64; 2],
    previous: Option<[f64; 2]>,
    median: Rect,
    range: Option<Rect>,
    outlier: Option<Rect>,
}

#[derive(Serialize)]
struct Mark {
    rtt: Option<Latency>,
    loss: Option<Rect>,
    lost: bool,
    error: Option<Rect>,
}

#[derive(Serialize)]
struct Row {
    cells: Vec<Bucket>,
    marks: Vec<Mark>,
}

#[derive(Serialize)]
struct Layout {
    width: f64,
    height: f64,
    latency_bottom: f64,
    loss_top: f64,
    max_rtt: f64,
    has_rtt: bool,
    outliers: bool,
    index: usize,
    ticks: Vec<Tick>,
    rows: Vec<Row>,
}

impl Chart {
    fn x(&self, time: f64) -> f64 {
        WIDTH * (time - self.since) / (self.until - self.since)
    }

    fn cursor(&self, time: f64) -> f64 {
        self.x(time).clamp(0., WIDTH - 1.5)
    }

    fn scale(&self) -> (f64, bool, bool) {
        if self.mode == Mode::Compare {
            let peak = self
                .items
                .iter()
                .flat_map(|item| &item.points)
                .filter_map(|p| p.rtt_ms.as_ref().map(|r| r.median))
                .reduce(f64::max);
            return (
                peak.unwrap_or_default().max(0.1) * 1.05,
                peak.is_some(),
                false,
            );
        }
        let Some(rtt) = &self.items[0].summary.rtt_ms else {
            return (1., false, false);
        };
        let peak = if self.mode == Mode::P95 {
            rtt.p95
        } else {
            rtt.max
        };
        let max = peak.max(0.1) * 1.05;
        (max, true, rtt.max > max)
    }

    fn row(&self, item: &Series, row: usize, layout: &Layout) -> Row {
        let compare = self.mode == Mode::Compare;
        let band = if layout.has_rtt {
            16.
        } else {
            layout.height / self.items.len() as f64
        };
        let bottom = layout.height - band * self.items.len() as f64;
        let base = if compare {
            bottom + band * (row + 1) as f64 - 1.
        } else {
            layout.height
        };
        let bar_height = if compare {
            band - 6.
        } else {
            base - LOSS_TOP - 1.
        };
        let error_y = if compare {
            base - band + 2.
        } else {
            LOSS_TOP - 6.
        };
        let transform = |v: f64| if self.mode == Mode::Log { v.ln_1p() } else { v };
        let y = |v: f64| {
            if compare {
                bottom - 5. - (bottom - 10.) * v / layout.max_rtt
            } else {
                LATENCY_BOTTOM
                    - (LATENCY_BOTTOM - 3.) * transform(v.min(layout.max_rtt))
                        / transform(layout.max_rtt)
            }
        };
        let mut cells = Vec::with_capacity(layout.ticks.len());
        let mut marks = Vec::with_capacity(item.points.len());
        let mut totals = [0_u64; 3];
        let mut previous = None;
        // Server series are sorted and sparse. Empty buckets still have a cursor
        // and a history interval, and break the line between measured medians.
        let mut points = item.points.iter().enumerate().peekable();
        for tick in &layout.ticks {
            let sample = points.next_if(|(_, p)| p.time == tick.time);
            let begin = sample.and_then(|(_, p)| p.since).unwrap_or(tick.time);
            let end = sample.and_then(|(_, p)| p.until).unwrap_or(tick.end);
            let before = totals;
            if let Some((_, p)) = sample {
                for (sum, n) in totals.iter_mut().zip([p.sent, p.received, p.errors]) {
                    *sum = sum.saturating_add(n);
                }
            }
            cells.push(Bucket {
                point: sample.map(|(i, _)| i),
                left: begin.max(item.binding_since.unwrap_or(tick.time)),
                right: end,
                before,
                after: totals,
            });
            let Some((_, point)) = sample else {
                previous = None;
                continue;
            };
            let (left, width, x) = if compare {
                let left = self.cursor(begin);
                (
                    left,
                    (self.cursor(end) - left).max(1.),
                    self.cursor((begin + end) / 2.),
                )
            } else {
                let right = self.x(end).min(WIDTH);
                let width = (right - self.x(begin)).max(1.);
                (right - width, width, right - width / 2.)
            };
            let rtt = point.rtt_ms.as_ref().map(|r| {
                let median = y(r.median);
                Latency {
                    center: [x, median],
                    previous,
                    median: if compare {
                        [x - 1.5, median - 1.5, 3., 3.]
                    } else {
                        [left, median - 1., width, 2.]
                    },
                    range: (!compare)
                        .then(|| [left, y(r.max), width, (y(r.min) - y(r.max)).max(1.)]),
                    outlier: (!compare && r.max > layout.max_rtt)
                        .then(|| [left, 0., width.max(3.), 3.]),
                }
            });
            previous = rtt.as_ref().map(|r| r.center);
            let lost = point.loss.is_some_and(|p| p > 0.);
            marks.push(Mark {
                rtt,
                lost,
                loss: point.loss.map(|p| {
                    let h = if lost {
                        (bar_height * p / 100.).max(4.)
                    } else {
                        1.
                    };
                    [left, base - h, width, h]
                }),
                error: (point.errors > 0).then_some([left, error_y, width, 4.]),
            });
        }
        Row { cells, marks }
    }
}

pub(crate) fn chart(input: &[u8]) -> Result<Vec<u8>> {
    let data: Chart = from_slice(input)?;
    let compare = data.mode == Mode::Compare;
    let count = ((data.until - data.since) / data.step).ceil();
    // At most a year of daily buckets, including the current partial day.
    let series = if compare { 2..=4 } else { 1..=1 };
    if data.step <= 0. || !(1.0..=366.).contains(&count) || !series.contains(&data.items.len()) {
        return Err(serde::de::Error::custom("invalid chart span or series"));
    }
    let ticks: Vec<_> = (0..count as usize)
        .map(|i| {
            let time = data.since + i as f64 * data.step;
            let end = (time + data.step).min(data.until);
            Tick {
                time,
                end,
                cursor: data.cursor((time + end) / 2.),
            }
        })
        .collect();
    let (max_rtt, has_rtt, outliers) = data.scale();
    let mut layout = Layout {
        width: WIDTH,
        height: if compare { 160. } else { 144. },
        latency_bottom: LATENCY_BOTTOM,
        loss_top: LOSS_TOP,
        max_rtt,
        has_rtt,
        outliers,
        index: ticks.len() - 1,
        ticks,
        rows: Vec::new(),
    };
    layout.rows = data
        .items
        .iter()
        .enumerate()
        .map(|(i, item)| data.row(item, i, &layout))
        .collect();
    if !compare && let Some(i) = layout.rows[0].cells.iter().rposition(|c| c.point.is_some()) {
        layout.index = i;
    }
    to_vec(&layout)
}

#[derive(Deserialize)]
struct Range {
    since: f64,
    until: f64,
    left: f64,
    right: f64,
    edges: Vec<[Bucket; 2]>,
}

// Drag events send only the two boundary buckets of each series. Count a
// partially touched interval in full, but never include one ending at left.
pub(crate) fn range(input: &[u8]) -> Result<Vec<u8>> {
    let Range {
        since,
        until,
        left,
        right,
        edges,
    } = from_slice(input)?;
    let totals: Vec<Counts> = edges
        .into_iter()
        .map(|[a, b]| {
            let before = if a.right <= left { a.after } else { a.before };
            let after = if b.left < right { b.after } else { b.before };
            std::array::from_fn(|i| after[i].saturating_sub(before[i]))
        })
        .collect();
    let scale = WIDTH / (until - since);
    to_vec(
        &serde_json::json!({"totals":totals, "x":(left-since)*scale, "width":(right-left)*scale}),
    )
}

pub(crate) fn selection(input: &[u8]) -> Result<Vec<u8>> {
    let rows: Vec<(String, Option<f64>)> = from_slice(input)?;
    let duplicates: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            if rows[..i].contains(row) {
                "same"
            } else if rows[..i].iter().any(|entry| entry.0 == row.0) {
                "different"
            } else {
                ""
            }
        })
        .collect();
    to_vec(
        &serde_json::json!({"duplicates":duplicates, "full":rows.len()>=4, "comparable":(2..=4).contains(&rows.len())}),
    )
}

// Decode already percent-decoded URLSearchParams. A bad history filter should
// leave a valid view change intact, without focusing an unrelated node.
pub(crate) fn link(input: &[u8]) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Link {
        node: String,
        view: Option<String>,
        site: Option<String>,
        history: bool,
        since: Option<f64>,
        until: Option<f64>,
        nodes: Vec<String>,
        level: Option<String>,
        status: Option<String>,
        target: Option<String>,
        problems: bool,
        server_time: f64,
        history_since: Option<f64>,
    }

    let query: Link = from_slice(input)?;
    if !query.node.is_empty() && !super::valid_id(&query.node) {
        return to_vec(&None::<()>);
    }
    let view = query
        .view
        .as_deref()
        .filter(|v| matches!(*v, "classic" | "diagram"));
    let site = query.site.filter(|s| s.encode_utf16().count() <= 100);
    let mut result = serde_json::json!({"view":view, "site":site, "node":query.node});
    if query.history {
        let nodes: indexmap::IndexSet<_> = query.nodes.into_iter().collect();
        if let (Some(since), Some(until)) = (query.since, query.until)
            && since < until
            && since.abs().max(until.abs()) <= 8.63e12
            && nodes.len() <= 200
            && nodes.iter().all(|id| super::valid_id(id))
        {
            let level = if query.level.as_deref() == Some("node") {
                "node"
            } else {
                "address"
            };
            let status = query
                .status
                .as_deref()
                .filter(|s| matches!(*s, "down" | "error" | "gap"));
            let nodes: Vec<_> = nodes.into_iter().collect();
            result["history"] = serde_json::json!({
                "since":since, "until":until, "nodes":nodes, "level":level,
                "status":status, "problems":query.problems
            });
            result["target"] = serde_json::json!(if level == "address" {
                query.target
            } else {
                None
            });
        }
    } else if !query.node.is_empty() {
        let until = query.server_time.ceil() + 1.;
        let since = (until - 86400.).min(query.history_since.unwrap_or(until));
        result["fallback"] = serde_json::json!({"since":since,"until":until,"level":"node"});
    }
    to_vec(&result)
}

#[derive(Deserialize)]
struct History {
    since: f64,
    until: f64,
    server_time: Option<f64>,
    intervals: Vec<(f64, Option<f64>, String, i64)>,
    work: Vec<[f64; 2]>,
    summary: Option<Coverage>,
}

#[derive(Deserialize)]
struct Coverage {
    duration: f64,
    observed: f64,
    states: BTreeMap<String, f64>,
    #[serde(default)]
    maintenance: f64,
    #[serde(default)]
    states_during_maintenance: BTreeMap<String, f64>,
}

impl Coverage {
    fn display(self) -> serde_json::Value {
        let states: Vec<_> = [
            "up",
            "down",
            "partial",
            "error",
            "paused",
            "gap",
            "unknown",
            "unmonitored",
            "stale",
        ]
        .into_iter()
        .filter_map(|s| self.states.get(s).filter(|&&n| n > 0.).map(|&n| (s, n)))
        .collect();
        let outside = (self.duration - self.states.values().sum::<f64>()).max(0.);
        let during: Vec<_> = self
            .states_during_maintenance
            .into_iter()
            .filter(|(_, n)| *n > 0.)
            .collect();
        serde_json::json!({
            "duration":self.duration, "observed":self.observed, "states":states, "outside":outside,
            "ratio":if self.duration > 0. { self.observed/self.duration } else { 0. },
            "maintenance":self.maintenance, "during":during
        })
    }
}

pub(crate) fn history(input: &[u8]) -> Result<Vec<u8>> {
    let History {
        since,
        until,
        server_time,
        intervals,
        work,
        summary,
    } = from_slice(input)?;
    let end = until.min(server_time.unwrap_or(until));
    let bounds = |l: f64, r: f64| {
        let width = (WIDTH * (r - l) / (end - since)).clamp(1., WIDTH);
        let x = (WIDTH * (l - since) / (end - since)).clamp(0., WIDTH - width);
        (x, width)
    };
    let mut events = Vec::new();
    let mut spans = Vec::new();
    let mut ticks = Vec::new();
    if end > since {
        ticks = vec![since, (since + end) / 2., end];
        for (start, stop, status, id) in intervals.into_iter().rev() {
            let l = start.max(since);
            let r = stop.unwrap_or(end).min(end);
            if r >= l {
                let (x, w) = bounds(l, r);
                events.push((l, r, status, id, x, w));
            }
        }
        // Keep the API's newest entry on top within each severity.
        events.sort_by_key(|event| match event.2.as_str() {
            "up" => 0,
            "gap" => 2,
            "stale" => 3,
            "partial" => 4,
            "error" => 5,
            "down" => 6,
            _ => 1,
        });
        for [start, stop] in work {
            let l = start.max(since);
            let r = stop.min(end);
            if l < r {
                let (x, w) = bounds(l, r);
                spans.push([l, r, x, w]);
            }
        }
    }
    to_vec(&(ticks, events, spans, summary.map(Coverage::display)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn report(name: &str, data: Value) -> Result<Value> {
        from_slice(&crate::compute(name, &to_vec(&data)?)?)
    }

    #[test]
    fn sparse_series_keep_gaps_and_count_only_touched_buckets() -> Result<()> {
        let rtt = json!({"min":2,"median":14,"max":200,"p95":20});
        let layout = report(
            "report-chart",
            json!({
                "mode":"p95","since":0,"until":550,"step":100,
                "items":[{"binding_since":150,"summary":{"rtt_ms":rtt},"points":[
                    {"time":100,"since":150,"sent":3,"received":1,"errors":0,"rtt_ms":rtt,"loss":66.7},
                    {"time":200,"sent":2,"received":2,"errors":1,"rtt_ms":rtt,"loss":0},
                    {"time":400,"sent":4,"received":3,"errors":2,"rtt_ms":rtt,"loss":25}
                ]}]
            }),
        )?;
        assert_eq!(layout["index"], 4);
        assert_eq!(layout["ticks"][5]["end"], 550.);
        assert_eq!(layout["max_rtt"], 21.);
        let row = &layout["rows"][0];
        let marks = &row["marks"];
        assert!(marks[0]["rtt"]["outlier"].is_array());
        assert_eq!(marks[1]["rtt"]["previous"], marks[0]["rtt"]["center"]);
        assert!(marks[2]["rtt"]["previous"].is_null());
        let cells = &row["cells"];
        assert!(cells[0]["left"].as_f64() > cells[0]["right"].as_f64());
        assert_eq!(cells[1]["left"], 150.);
        for (left, right, expected) in [
            (100, 150, [0, 0, 0]),
            (149, 151, [3, 1, 0]),
            (150, 200, [3, 1, 0]),
            (200, 550, [6, 5, 3]),
            (310, 400, [0, 0, 0]),
        ] {
            let range = report(
                "report-range",
                json!({
                    "since":0,"until":550,"left":left,"right":right,
                    "edges":[[cells[left / 100],cells[right / 100]]]
                }),
            )?;
            assert_eq!(range["totals"][0], json!(expected));
        }
        Ok(())
    }

    #[test]
    fn comparison_without_replies_uses_full_height_and_respects_binding_dates() -> Result<()> {
        let item = json!({"summary":{},"points":[
            {"time":0,"sent":4,"received":0,"errors":0,"loss":100},
            {"time":100,"sent":0,"received":0,"errors":1}
        ]});
        let layout = report(
            "report-chart",
            json!({
                "mode":"compare","since":0,"until":150,"step":100,"items":[item,item]
            }),
        )?;
        assert_eq!(layout["has_rtt"], false);
        assert_eq!(layout["index"], 1);
        assert_eq!(layout["rows"][0]["marks"][0]["loss"][1], 5.);
        assert_eq!(layout["rows"][1]["marks"][1]["error"][1], 81.);
        assert_eq!(layout["rows"][1]["cells"][1]["right"], 150.);
        let selection = report(
            "report-selection",
            json!([
                ["shared", null],
                ["shared", 12],
                ["shared", null],
                ["other", 12]
            ]),
        )?;
        assert_eq!(
            selection["duplicates"],
            json!(["", "different", "same", ""])
        );
        assert_eq!(selection["full"], true);
        assert_eq!(selection["comparable"], true);
        Ok(())
    }

    #[test]
    fn history_clips_live_intervals_draws_outages_last_and_preserves_coverage() -> Result<()> {
        let result = report(
            "report-history",
            json!({
                "since":50,"until":20000,"server_time":10050,
                "intervals":[[10049,null,"down",3],[10048,10049,"down",2],[90,100,"gap",-1],[0,90,"up",1]],
                "work":[[25,60],[10050,10060]],
                "summary":{"duration":10000,"observed":42,"states":{"down":2,"up":40,"gap":10},
                    "maintenance":10,"states_during_maintenance":{"up":10,"down":0}}
            }),
        )?;
        assert_eq!(result[0], json!([50., 5050., 10050.]));
        assert_eq!(result[1][0], json!([50., 90., "up", 1, 0., 4.]));
        assert_eq!(result[1][3], json!([10049., 10050., "down", 3, 999., 1.]));
        assert_eq!(result[2], json!([[50., 60., 0., 1.]]));
        assert_eq!(result[3]["outside"], 9948.);
        assert_eq!(result[3]["during"], json!([["up", 10.]]));
        assert_eq!(result[3]["states"][0], json!(["up", 40.]));
        Ok(())
    }

    #[test]
    fn shared_links_preserve_view_and_never_promote_bad_filters_to_node_actions() -> Result<()> {
        let mut query = json!({
            "node":"a","view":"diagram","site":"HQ","history":true,"since":5,"until":9,
            "nodes":["b","a","b"],"status":"up","level":"node","target":"host.example",
            "problems":true,"server_time":100000.5,"history_since":10
        });
        let link = report("report-link", query.clone())?;
        assert_eq!(link["history"]["nodes"], json!(["b", "a"]));
        assert!(link["history"]["status"].is_null() && link["target"].is_null());
        query["nodes"] = json!(["a", "!"]);
        let link = report("report-link", query.clone())?;
        assert_eq!(link["view"], "diagram");
        assert!(link["history"].is_null() && link["fallback"].is_null());
        query["history"] = json!(false);
        let link = report("report-link", query.clone())?;
        assert_eq!(link["fallback"]["since"], 10.);
        assert_eq!(link["fallback"]["until"], 100002.);
        query["node"] = json!("!");
        assert!(report("report-link", query)?.is_null());
        Ok(())
    }
}
