use crate::{
    api::{bad, conflict, fail},
    model::Graph,
    store::casefold,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};

type Point = [u32; 2];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    #[serde(deserialize_with = "crate::model::coerce::integer")]
    revision: i64,
    positions: BTreeMap<String, Point>,
    bends: BTreeMap<String, Vec<Point>>,
    captions: BTreeMap<String, Point>,
}

fn device(kind: &str) -> (i32, i32, i32) {
    let mut key = casefold(kind);
    key.retain(|c| !c.is_whitespace() && !matches!(c, '_' | '(' | ')' | '-'));
    let has = |words: &[&str]| words.iter().any(|w| key.contains(w));
    if has(&["accesspoint", "wirelessap", "точкадоступа", "радиомодем"]) {
        return (36, 36, 48);
    }
    if has(&["router", "gateway", "маршрутизатор", "роутер", "шлюз"]) {
        return if has(&["wifi", "wireless", "беспровод"]) {
            (36, 36, 48)
        } else {
            (8, 48, 21)
        };
    }
    match key.as_str() {
        "server" | "nas" | "vps" | "сервер" => (1, 26, 48),
        "workstation" => (2, 32, 32),
        "workstationsmall" => (3, 16, 16),

        "laptop" => (5, 46, 29),
        "internetserver" => (6, 47, 60),
        "mailserver" => (7, 40, 60),
        "router" => (8, 48, 21),
        "terminalserver" => (9, 48, 21),
        "minicomputer" => (10, 25, 34),
        "pda" => (11, 19, 29),
        "sharedresource" => (12, 32, 32),
        "folder" => (13, 24, 22),
        "internetshortcut" => (14, 24, 27),
        "hub" => (15, 48, 20),
        "bridge" => (16, 48, 20),
        "multiplexer" => (17, 48, 29),
        "repeater" => (18, 30, 21),
        "firewall" => (19, 22, 42),
        "mainframe" => (20, 48, 48),
        "modem" => (21, 35, 16),
        "card" => (22, 26, 16),
        "printer" | "networkprinter" | "принтер" => (23, 48, 36),
        "plotter" => (24, 47, 43),
        "scanner" => (25, 34, 34),
        "fax" => (26, 47, 32),
        "telephone" | "phone" | "телефон" => (27, 30, 24),
        "communicationtower" | "commtower" => (28, 25, 80),
        "satellite" => (29, 74, 53),
        "satellitedish" => (30, 37, 45),
        "network" | "cloud" | "internet" | "облако" => (31, 98, 46),
        "city" => (32, 45, 46),
        "town" => (33, 63, 34),
        "switch" | "коммутатор" => (34, 47, 17),
        "fiberconverter" => (35, 34, 19),
        "radiomodem" | "ap" | "wifi" => (36, 36, 48),
        _ => (4, 32, 32),
    }
}
fn field(lines: &mut Vec<String>, name: &str, values: &[&str]) {
    if let [v] = values {
        lines.push(format!(" {name}={v}"))
    } else {
        lines.push(format!(" [{name}]"));
        lines.push(format!("  Count={}", values.len()));
        for (i, s) in values.iter().enumerate() {
            lines.push(format!("  Item{i}={s}"))
        }
    }
}
fn cp1251(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c as u8);
            continue;
        }
        let mut buf = [0; 4];
        let (data, _, err) = encoding_rs::WINDOWS_1251.encode(c.encode_utf8(&mut buf));
        // 0x98 has no mapping in the original CP1251 codec.
        if err || data.as_ref() == [0x98] {
            out.push(b'?')
        } else {
            out.extend_from_slice(&data)
        }
    }
    out
}
pub fn export(g: &Graph, layout: Option<Layout>) -> Result<Vec<u8>> {
    if let Some(l) = &layout {
        ensure!(
            l.revision >= 0
                && l.positions
                    .values()
                    .chain(l.captions.values())
                    .chain(l.bends.values().flatten())
                    .flatten()
                    .all(|v| *v <= 10000000),
            bad()
        );
        ensure!(
            l.revision == g.revision
                && l.positions.len() == g.nodes.len()
                && g.nodes.iter().all(|n| l.positions.contains_key(&n.id)),
            conflict()
        );
    }
    ensure!(
        !g.nodes.is_empty() || layout.is_none() && !g.edges.is_empty(),
        fail(
            422,
            "Добавьте узел или линию для экспорта в Friendly Pinger."
        )
    );
    let nodes = g.index();
    let mut devices = vec![];
    let mut paths = vec![];
    let (mut dx, mut dy) = (0, 0);
    let convert = |p: Point| p.map(f64::from);
    let round = |n: f64| n.round_ties_even() as i32;
    for n in &g.nodes {
        let (group, w, h) = device(&n.kind);
        let [x, y] = layout
            .as_ref()
            .map_or([n.x, n.y], |l| convert(l.positions[&n.id]));
        let (left, top) = (round(x - w as f64 / 2.), round(y - h as f64 / 2.));
        dx = dx.max(-left);
        dy = dy.max(-top);
        devices.push((n, group, left, top));
    }
    for e in &g.edges {
        let points = if let Some(l) = &layout {
            let (Some(a), Some(b)) = (&e.from_id, &e.to_id) else {
                continue;
            };
            let mut p = vec![convert(l.positions[a])];
            if let Some(bends) = l.bends.get(&e.id) {
                p.extend(bends.iter().copied().map(convert))
            }
            p.push(convert(l.positions[b]));
            p
        } else {
            e.geometry(&nodes)
        };
        for &[x, y] in &points {
            dx = dx.max(-round(x));
            dy = dy.max(-round(y));
        }
        paths.push((e, points));
    }
    let mut lines = vec![];
    for (i, (n, group, x, y)) in devices.into_iter().enumerate() {
        lines.push(format!("[Device{i}]"));
        if n.addresses.is_empty() {
            lines.push(format!(" Name={}", n.name))
        }
        lines.extend([
            format!(" Left={}", x + dx),
            format!(" Top={}", y + dy),
            format!(" Group={group}"),
            format!(" ID={i}"),
        ]);
        if let Some((first, rest)) = n.addresses.split_first() {
            lines.push(format!(" Address={first}"));
            if !rest.is_empty() {
                lines.push(format!(" Addresses={}", rest.join(";")))
            }
            let name = casefold(
                n.name
                    .replace("%Address", first)
                    .trim()
                    .trim_end_matches('.'),
            );
            let mut labels: Vec<_> = n
                .addresses
                .iter()
                .filter(|a| **a != name)
                .map(String::as_str)
                .collect();
            if labels.first() == Some(&first.as_str()) {
                labels[0] = "%Address"
            }
            if labels.len() > 2 {
                field(&mut lines, "Hint", &labels[2..]);
                labels.truncate(2)
            }
            labels.insert(0, &n.name);
            field(&mut lines, "Name", &labels);
        }
    }
    if let Some(l) = layout {
        let mut seen = HashSet::new();
        for site in g.nodes.iter().map(|n| &n.site) {
            if let Some(&[x, y]) = l.captions.get(site)
                && !site.is_empty()
                && seen.insert(site)
            {
                lines.extend([
                    format!("[Label{}]", seen.len() - 1),
                    format!(" Left={}", x as i32 + dx),
                    format!(" Top={}", y as i32 + dy),
                    " [Text]".into(),
                    "  Count=1".into(),
                    format!("  Item0={site}"),
                ]);
            }
        }
    }
    for (i, (e, path)) in paths.into_iter().enumerate() {
        let rgb = e.color.to_uppercase();
        let points = path
            .iter()
            .map(|&[x, y]| format!("[{};{}]", round(x) + dx, round(y) + dy))
            .collect::<String>();
        lines.extend([
            format!("[Line{i}]"),
            format!(" Color=$00{}{}{}", &rgb[5..7], &rgb[3..5], &rgb[1..3]),
            format!(" Nodes={points}"),
        ]);
        if !e.label.is_empty() {
            lines.push(format!(" Hint={}", e.label))
        }
    }
    lines.push(String::new());
    Ok(cp1251(&lines.join("\r\n")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp1251_export_replaces_unassigned_and_unrepresentable_characters() {
        assert_eq!(cp1251("A\u{98}⛰Я"), b"A??\xDF");
    }

    #[test]
    fn friendly_names_and_device_types_follow_unicode_matching() -> Result<()> {
        let graph = Graph::parse(
            r#"{"nodes":[{"id":"a","name":"Straße.","x":12,"y":12,
            "kind":"WorkStation\u00a0(small)","addresses":["strasse"]}]}"#
                .as_bytes(),
        )?;
        assert_eq!(
            String::from_utf8(export(&graph, None)?)?,
            "[Device0]\r\n Left=4\r\n Top=4\r\n Group=3\r\n ID=0\r\n Address=strasse\r\n Name=Stra?e.\r\n"
        );
        Ok(())
    }

    #[test]
    fn invalid_layout_is_distinct_from_a_stale_revision() -> Result<()> {
        let graph = Graph::parse(br#"{"nodes":[{"id":"a","name":"A","x":0,"y":0}]}"#)?;
        for (revision, x, expected) in [(-1, 0, 422), (1, 10_000_001, 422), (1, 0, 409)] {
            let layout = Layout {
                revision,
                positions: BTreeMap::from([("a".to_owned(), [x, 0])]),
                captions: BTreeMap::new(),
                bends: BTreeMap::new(),
            };
            let error = export(&graph, Some(layout)).unwrap_err();
            assert_eq!(crate::api::status(&error), Some(expected));
        }
        Ok(())
    }
}
