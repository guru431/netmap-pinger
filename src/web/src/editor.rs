use super::address;
use serde::Deserialize;
use serde_json::{Result, Value, json};
use std::collections::HashMap;

#[derive(Deserialize)]
struct Addresses {
    values: Vec<String>,
    #[serde(default)]
    saved: Vec<String>,
}

pub(crate) fn addresses(data: &[u8]) -> Result<Vec<u8>> {
    let Addresses { values, saved } = serde_json::from_slice(data)?;
    let mapped = super::mapped_keys(saved.iter());
    let mut seen = HashMap::new();
    let rows = values
        .iter()
        .enumerate()
        .map(|(index, raw)| match address(raw) {
            Ok(key) => {
                let target = mapped.get(&key).unwrap_or(&key);
                let mut row = json!({"target":target});
                let first = *seen.entry(key).or_insert(index);
                if first != index {
                    row["duplicate"] = json!(first);
                }
                row
            }
            Err(error) => json!({"error":error.to_string()}),
        })
        .collect::<Vec<_>>();
    serde_json::to_vec(&rows)
}

/// The editor owns only these fields. Concurrent changes to positions and
/// unedited properties must survive a save after reviewing a conflict.
const FIELDS: [&str; 10] = [
    "name",
    "kind",
    "site",
    "notes",
    "enabled",
    "allow_offline",
    "netwatch",
    "iperf_port",
    "tcp_ports",
    "addresses",
];

fn fields(node: &Value) -> Value {
    let mut row = json!({});
    for key in FIELDS {
        if let Some(value) = node.get(key) {
            row[key] = value.clone();
        }
    }
    if let Some(addresses) = node["addresses"].as_array() {
        row["addresses"] = Value::Array(
            addresses
                .iter()
                .map(|target| {
                    let key = target.as_str().unwrap_or_default();
                    json!([
                        key,
                        node["address_comments"][key].as_str().unwrap_or_default(),
                        node["address_channels"][key].as_str().unwrap_or_default()
                    ])
                })
                .collect(),
        );
    }
    row
}

pub(crate) fn merge(data: &[u8]) -> Result<Vec<u8>> {
    let [base, current, draft]: [Value; 3] = serde_json::from_slice(data)?;
    let before = fields(&base);
    let remote = fields(&current);
    let mut merged = draft;
    if !base.is_null() && !current.is_null() {
        let local = fields(&merged);
        let mut result = current;
        for key in FIELDS {
            if local.get(key) == before.get(key) {
                continue;
            }
            if let Some(value) = merged.get(key) {
                result[key] = value.clone();
            } else if let Some(object) = result.as_object_mut() {
                object.shift_remove(key);
            }
            if key == "addresses" {
                for metadata in ["address_comments", "address_channels"] {
                    result[metadata] = merged[metadata].take();
                }
            }
        }
        merged = result;
    }
    serde_json::to_vec(
        &json!({"base":before,"current":remote,"changes":fields(&merged),"node":merged}),
    )
}

/// Edge and settings controls are strings. Refresh untouched fields and
/// report both values only when the two edits disagree.
pub(crate) fn rebase(data: &[u8]) -> Result<Vec<u8>> {
    type Change = (String, Option<String>, String, String);
    let changes: Vec<Change> = serde_json::from_slice(data)?;
    let mut updates = Vec::new();
    for (id, base, local, remote) in changes {
        if base.as_ref() == Some(&remote) {
            continue;
        }
        let conflict = local != remote && base.as_ref() != Some(&local);
        updates.push((id, remote, conflict));
    }
    serde_json::to_vec(&updates)
}

#[derive(Deserialize)]
struct Binding {
    id: String,
    enabled: bool,
    addresses: Vec<String>,
    allow_offline: Option<bool>,
    netwatch: Option<bool>,
}

#[derive(Deserialize)]
struct Edit {
    previous: Vec<Binding>,
    saved: Vec<Binding>,
    samples: HashMap<String, Value>,
    paused: bool,
}

/// Keep measurements of uninterrupted bindings while the fresh state is in flight.
pub(crate) fn reconcile(data: &[u8]) -> Result<Vec<u8>> {
    let Edit {
        previous,
        saved,
        mut samples,
        paused,
    } = serde_json::from_slice(data)?;
    let before: HashMap<_, _> = previous.iter().map(|node| (&node.id, node)).collect();
    let mut updated = json!({});
    for node in saved {
        let old = before.get(&node.id);
        let sample = samples.remove(&node.id).unwrap_or_default();
        if !sample.is_null()
            && old.is_some_and(|n| {
                n.enabled == node.enabled
                    && n.addresses == node.addresses
                    && n.allow_offline == node.allow_offline
                    && n.netwatch == node.netwatch
            })
        {
            updated[&node.id] = sample;
            continue;
        }
        let running = node.enabled && !paused;
        let mut checks = HashMap::new();
        if running
            && old.is_some_and(|n| n.enabled)
            && let Some(addresses) = sample["addresses"].as_array()
        {
            for row in addresses {
                if let Some(target) = row["target"].as_str() {
                    checks.insert(target, row);
                }
            }
        }
        let addresses: Vec<_> = node
            .addresses
            .iter()
            .map(|target| match checks.get(target.as_str()) {
                Some(&row) => row.clone(),
                None => json!({"target":target,"status":if running {"unknown"} else {"paused"}}),
            })
            .collect();
        let states: Vec<_> = addresses
            .iter()
            .map(|row| row["status"].as_str().unwrap_or("unknown"))
            .collect();
        updated[&node.id] = json!({"status":super::status(running, &states),"addresses":addresses});
    }
    serde_json::to_vec(&updated)
}

// Only the dimensions of classic symbols and their coordinates matter for placement.
#[derive(Deserialize)]
struct Device {
    x: f64,
    y: f64,
    name: String,
    addresses: Vec<String>,
}

impl Device {
    fn extent(&self) -> [f64; 2] {
        let width = (self.name.encode_utf16().count().min(24) * 8)
            .max(
                self.addresses
                    .first()
                    .map_or(0, |s| s.encode_utf16().count() * 6),
            )
            .max(46);
        [
            (width + 16) as f64,
            (74 + self.addresses.len().div_ceil(8) * 8) as f64,
        ]
    }
}

pub(crate) fn place(data: &[u8]) -> Result<Vec<u8>> {
    let (device, nodes): (Device, Vec<Device>) = serde_json::from_slice(data)?;
    let occupied: Vec<_> = nodes.iter().map(|n| (n.x, n.y, n.extent())).collect();
    let [w, h] = device.extent();
    const LIMIT: f64 = 1e7;
    let fits = |x: f64, y: f64| {
        x.abs() <= LIMIT
            && y.abs() <= LIMIT
            && occupied.iter().all(|&(left, top, [width, height])| {
                (left - x).abs() >= (w + width) / 2. || y >= top + height || top >= y + h
            })
    };
    let (x, y) = (device.x.clamp(-LIMIT, LIMIT), device.y.clamp(-LIMIT, LIMIT));
    if !fits(x, y) {
        let limit = ((nodes.len() as f64).sqrt().ceil() as i32 + 4).min(64);
        for r in 1..=limit {
            for i in 0..=r {
                for (dx, dy) in [
                    (i, r),
                    (i, -r),
                    (r, i),
                    (-r, i),
                    (-i, r),
                    (-i, -r),
                    (r, -i),
                    (-r, -i),
                ] {
                    let (x, y) = (x + f64::from(dx) * w, y + f64::from(dy) * h);
                    if fits(x, y) {
                        return serde_json::to_vec(&[x, y]);
                    }
                }
            }
        }
    }
    serde_json::to_vec(&[x, y])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn simultaneous_edits_keep_local_fields_and_flag_only_divergent_values() -> Result<()> {
        let input = json!([
            ["one", "a", "b", "a"],
            ["two", "a", "a", "c"],
            ["three", "a", "b", "c"],
            ["four", "a", "c", "c"]
        ]);
        let result: Value = serde_json::from_slice(&rebase(&serde_json::to_vec(&input)?)?)?;
        assert_eq!(
            result,
            json!([
                ["two", "c", false],
                ["three", "c", true],
                ["four", "c", false]
            ])
        );
        Ok(())
    }

    #[test]
    fn conflict_retains_remote_geometry_and_clears_locally_removed_fields() -> Result<()> {
        let base = json!({"x":1,"name":"old","addresses":["a"],"tcp_ports":[80]});
        let remote = json!({"x":4,"name":"new","addresses":["a","b"],"tcp_ports":[80]});
        let draft = json!({"x":1,"name":"old","addresses":["a"],"address_comments":{"a":""}});
        let result: Value =
            serde_json::from_slice(&merge(&serde_json::to_vec(&[base, remote, draft])?)?)?;
        assert_eq!(
            result["node"],
            json!({"x":4,"name":"new","addresses":["a","b"]})
        );
        assert_eq!(
            result["changes"]["addresses"],
            json!([["a", "", ""], ["b", "", ""]])
        );
        Ok(())
    }

    #[test]
    fn preview_after_save_keeps_only_the_same_enabled_bindings() -> Result<()> {
        let data = json!({
            "previous":[{"id":"a","addresses":["one","two"],"enabled":true}],
            "saved":[{"id":"a","addresses":["one","three"],"enabled":true},{"id":"b","enabled":true,"addresses":["two"]}],
            "samples":{"a":{"status":"up","addresses":[{"target":"one","status":"up","rtt_ms":1},{"target":"two","status":"up"}]}},
            "paused":false
        });
        let result: Value = serde_json::from_slice(&reconcile(&serde_json::to_vec(&data)?)?)?;
        assert_eq!(result["a"]["status"], "partial");
        assert_eq!(result["a"]["addresses"][0]["rtt_ms"], 1);
        assert_eq!(result["b"]["status"], "unknown");
        Ok(())
    }

    #[test]
    fn editor_matches_dns_and_both_ipv4_mapped_spellings() -> Result<()> {
        let request = json!({
            "values":["ПРИМЕР.РФ.", "xn--e1afmkfd.xn--p1ai","::FFFF:C000:201","::ffff:192.0.2.1", "http://host"],
            "saved":["::ffff:192.0.2.1"]
        });
        let rows: Value = serde_json::from_slice(&super::super::compute(
            "addresses",
            &serde_json::to_vec(&request)?,
        )?)?;
        assert_eq!(rows[1]["duplicate"], 0);
        assert_eq!(rows[2]["target"], "::ffff:192.0.2.1");
        assert_eq!(rows[3]["duplicate"], 2);
        assert!(rows[4]["error"].is_string());
        Ok(())
    }
}
