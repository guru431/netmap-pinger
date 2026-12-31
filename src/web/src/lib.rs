//! Rules shared by the server and the browser. The browser has no network or filesystem imports.
use anyhow::{Result, ensure};
use std::net::IpAddr;

mod access;
mod diagnostics;
mod diagram;
mod editor;
mod export;
mod geometry;
mod names;
mod nodes;
mod reports;
#[cfg(target_arch = "wasm32")]
mod wasm;
mod watch;

pub use access::Quota;
pub use diagnostics::{IPERF_PORT, Iperf, ports};
pub use geometry::edge_points;
pub use names::display_name;

/// Each operation consumes one request. The browser bridge owns the buffers.
pub fn compute(name: &str, data: &[u8]) -> serde_json::Result<Vec<u8>> {
    match name {
        "addresses" => editor::addresses(data),
        "quota" => access::quota(data),
        "grants" => access::grants(data),
        "edges" => geometry::edges(data),
        "node-index" => nodes::index(data),
        "node-summary" => nodes::summary(data),
        "viewport" => geometry::viewport(data),
        "focus" => geometry::focus(data),
        "edge-preview" => geometry::preview(data),
        "tcp-ports" => diagnostics::parse(data),
        "diagnostic-defaults" => diagnostics::defaults(),
        "merge-node" => editor::merge(data),
        "rebase" => editor::rebase(data),
        "place-node" => editor::place(data),
        "reconcile" => editor::reconcile(data),
        "picture-size" => export::size(data),
        "picture-pdf" => export::pdf(data),
        "friendly" => export::friendly(data),
        "diagram" => diagram::layout(data),
        "diagram-metrics" => diagram::metrics(data),
        "watch-load" => watch::load(data),
        "watch-links" => watch::links(data),
        "watch-incident" => watch::incident(data),
        "watch-clear" => watch::clear(data),
        "report-chart" => reports::chart(data),
        "report-range" => reports::range(data),
        "report-selection" => reports::selection(data),
        "report-history" => reports::history(data),
        "report-link" => reports::link(data),
        _ => Err(serde::de::Error::custom("unknown browser operation")),
    }
}

pub fn valid_label(label: &str, dns: bool) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || (dns && c == b'_'))
}

pub fn valid_id(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn address(raw: &str) -> Result<String> {
    let message = "Нужен IP-адрес или DNS-имя без порта, URL и пробелов";
    ensure!(
        raw.chars().count() <= 512 && !raw.contains('%') && !raw.bytes().any(|b| b < 32),
        message
    );
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        // Keep the original Netmap format for new keys. Existing databases
        // may also have keys with a dotted IPv4 suffix from newer Python versions.
        if let IpAddr::V6(v6) = ip
            && v6.to_ipv4_mapped().is_some()
        {
            let words = v6.segments();
            return Ok(format!("::ffff:{:x}:{:x}", words[6], words[7]));
        }
        return Ok(ip.to_string());
    }
    ensure!(
        !s.contains([':', '/', '\\', '@', '[', ']', '?', '#']),
        message
    );
    let s = names::ascii(s.trim_end_matches('.'))
        .ok_or_else(|| anyhow::anyhow!("Некорректное DNS-имя"))?;
    ensure!(
        s.len() <= 253 && s.split('.').all(|l| valid_label(l, true)),
        message
    );
    ensure!(
        !s.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        "Некорректный IP-адрес"
    );
    Ok(s)
}

pub fn mapped_keys<'a>(
    saved: impl Iterator<Item = &'a String>,
) -> std::collections::HashMap<String, String> {
    saved
        .filter(|s| s.starts_with("::ffff:") && s.contains('.'))
        .filter_map(|s| {
            let ip = s.parse::<std::net::Ipv6Addr>().ok()?;
            let key = address(s).ok()?;
            (ip.to_string() == *s).then(|| (key, s.clone()))
        })
        .collect()
}

pub fn status(enabled: bool, states: &[&str]) -> &'static str {
    if !enabled {
        "paused"
    } else if states.is_empty() {
        "unmonitored"
    } else if states.iter().all(|s| *s == "up") {
        "up"
    } else if states.contains(&"up") {
        "partial"
    } else if states.iter().all(|s| *s == "down") {
        "down"
    } else if states.contains(&"stale") {
        "stale"
    } else if states.contains(&"error") {
        "error"
    } else {
        "unknown"
    }
}
