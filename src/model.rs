use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::IpAddr,
};

pub const MAX_BODY: usize = 16 * 1024 * 1024;
pub const CHANNELS: [&str; 7] = [
    "lan",
    "sites-vpn",
    "openvpn",
    "wg-my",
    "wg-work",
    "wan",
    "internet",
];

fn valid_label(label: &str, dns: bool) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || (dns && c == b'_'))
}

pub fn address(raw: &str) -> Result<String> {
    let message = "Нужен IP-адрес или DNS-имя без порта, URL и пробелов";
    ensure!(
        raw.chars().count() <= 512 && !raw.contains('%') && !raw.bytes().any(|b| b < 32),
        message
    );
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        // SQLite keys in existing maps use Python's compressed hex form even for mapped IPv4.
        if let IpAddr::V6(v6) = ip
            && v6.to_ipv4_mapped().is_some()
        {
            let words = v6.segments();
            return Ok(format!("::ffff:{:x}:{:x}", words[6], words[7]));
        }
        return Ok(ip.to_string());
    }
    // Keep Python's IDNA 2003 mappings for names already saved by the editor.
    let normalized = s
        .trim_end_matches('.')
        .replace('ß', "ss")
        .replace('ς', "σ")
        .replace(['\u{200c}', '\u{200d}'], "");
    let s = idna::domain_to_ascii(&normalized)
        .map_err(|_| anyhow::anyhow!("Некорректное DNS-имя"))?
        .to_ascii_lowercase();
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

pub fn text(s: &str, max: usize, multiline: bool) -> Result<()> {
    ensure!(
        s.chars().count() <= max
            && !s
                .bytes()
                .any(|c| c < 32 && !(multiline && matches!(c, 9 | 10))),
        "Недопустимый символ или длина текста"
    );
    Ok(())
}
fn check_id(s: &str) -> Result<()> {
    ensure!(
        (1..=100).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "Некорректный идентификатор"
    );
    Ok(())
}
fn yes() -> bool {
    true
}
fn port() -> u16 {
    5201
}
fn default_port(p: &u16) -> bool {
    *p == port()
}
fn computer() -> String {
    "computer".into()
}
fn color() -> String {
    "#7894a5".into()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub x: f64,
    pub y: f64,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub address_comments: BTreeMap<String, String>,
    #[serde(default)]
    pub address_channels: BTreeMap<String, String>,
    #[serde(default)]
    pub site: String,
    #[serde(default = "port", skip_serializing_if = "default_port")]
    pub iperf_port: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_ports: Vec<u16>,
    #[serde(default = "computer")]
    pub kind: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_offline: bool,
    #[serde(default = "yes")]
    pub netwatch: bool,
}

pub fn ports(values: &mut Vec<u16>) -> Result<()> {
    ensure!(
        values.len() <= 16 && !values.contains(&0),
        "Некорректные TCP-порты"
    );
    let mut seen = HashSet::new();
    values.retain(|p| seen.insert(*p));
    Ok(())
}

impl Node {
    pub fn watched(&self) -> bool {
        self.enabled && self.netwatch && !self.allow_offline && !self.addresses.is_empty()
    }

    fn validate(&mut self) -> Result<()> {
        check_id(&self.id)?;
        ensure!(
            !self.name.is_empty()
                && self.x.abs() <= 1e7
                && self.y.abs() <= 1e7
                && self.iperf_port > 0,
            "Проверьте параметры узла"
        );
        text(&self.name, 500, false)?;
        text(&self.site, 100, false)?;
        text(&self.kind, 100, false)?;
        text(&self.notes, 10000, true)?;
        self.site = self.site.trim().into();
        ports(&mut self.tcp_ports)?;
        let mut seen = HashMap::new();
        let mut clean = vec![];
        for raw in &self.addresses {
            let key = address(raw)?;
            let comment = self
                .address_comments
                .get(raw)
                .or_else(|| self.address_comments.get(&key))
                .map_or("", |s| s.trim());
            let channel = self
                .address_channels
                .get(raw)
                .or_else(|| self.address_channels.get(&key));
            if let Some(old) = seen.insert(key.clone(), (comment, channel)) {
                ensure!(old == (comment, channel), "Конфликт строк адреса");
            } else {
                clean.push(key)
            }
        }
        drop(seen);
        let seen: HashSet<_> = clean.iter().cloned().collect();
        for (fields, channels) in [
            (&mut self.address_comments, false),
            (&mut self.address_channels, true),
        ] {
            let mut out = BTreeMap::new();
            for (raw, v) in std::mem::take(fields) {
                let key = address(&raw)?;
                text(&v, 1000, true)?;
                ensure!(
                    !channels || CHANNELS.contains(&v.as_str()),
                    "Неизвестный канал"
                );
                let v = v.trim().to_owned();
                if let Some(old) = out.insert(key, v.clone()) {
                    ensure!(old == v, "Конфликт строк адреса")
                }
            }
            out.retain(|k, _| seen.contains(k));
            *fields = out;
        }
        self.addresses = clean;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub id: String,
    pub from_id: Option<String>,
    pub to_id: Option<String>,
    #[serde(default)]
    pub points: Vec<[f64; 2]>,
    #[serde(default = "color")]
    pub color: String,
    #[serde(default)]
    pub label: String,
}

impl Edge {
    pub fn geometry(&self, nodes: &HashMap<&str, &Node>) -> Vec<[f64; 2]> {
        let mut points = if self.points.len() >= 2 {
            self.points.clone()
        } else {
            vec![[0.; 2]; 2]
        };
        for (idx, id) in [(0, &self.from_id), (points.len() - 1, &self.to_id)] {
            if let Some(n) = id.as_deref().and_then(|i| nodes.get(i)) {
                points[idx] = [n.x, n.y]
            }
        }
        points
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Iperf {
    pub protocol: String,
    pub streams: u8,
    pub duration: u16,
    pub bandwidth_mbps: f64,
    pub block_size: Option<u32>,
}

impl Default for Iperf {
    fn default() -> Self {
        Self {
            protocol: "tcp".into(),
            streams: 1,
            duration: 10,
            bandwidth_mbps: 10.,
            block_size: None,
        }
    }
}
impl Iperf {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.protocol.as_str(), "tcp" | "udp")
                && (1..=16).contains(&self.streams)
                && (1..=300).contains(&self.duration)
                && (0.0..=1e6).contains(&self.bandwidth_mbps),
            "Проверьте параметры iperf3"
        );
        if let Some(b) = self.block_size {
            ensure!(
                (1..=1048576).contains(&b) && (self.protocol != "udp" || (16..=65507).contains(&b)),
                "Некорректный размер блока"
            );
        }
        Ok(())
    }
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub interval: f64,
    pub timeout: f64,
    pub concurrency: usize,
    #[serde(skip_serializing_if = "Iperf::is_default")]
    pub iperf: Iperf,
    pub netwatch_recipient: String,
    pub netwatch_minutes: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            interval: 15.,
            timeout: 3.,
            concurrency: 32,
            iperf: Iperf::default(),
            netwatch_recipient: String::new(),
            netwatch_minutes: 10,
        }
    }
}
impl Settings {
    fn validate(&mut self) -> Result<()> {
        ensure!(
            (5.0..=3600.).contains(&self.interval)
                && (0.2..=30.).contains(&self.timeout)
                && (1..=64).contains(&self.concurrency)
                && (1..=525600).contains(&self.netwatch_minutes),
            "Проверьте настройки опроса"
        );
        self.iperf.validate()?;
        text(&self.netwatch_recipient, 254, false)?;
        let mail = self.netwatch_recipient.trim_matches(' ');
        if !mail.is_empty() {
            let (user, host) = mail.split_once('@').unwrap_or_default();
            ensure!(
                user.len() <= 64
                    && user
                        .split('.')
                        .all(|p| !p.is_empty()
                            && p.bytes().all(|b| b.is_ascii_alphanumeric()
                                || b"!#$%&'*+/=?^_`{|}~-".contains(&b)))
                    && host.split('.').all(|s| valid_label(s, false)),
                "Укажите один почтовый адрес"
            );
        }
        self.netwatch_recipient = mail.into();
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Graph {
    pub revision: i64,
    pub name: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub settings: Settings,
    pub source: String,
    pub import_notes: Vec<String>,
}
impl Default for Graph {
    fn default() -> Self {
        Self {
            revision: 0,
            name: "Карта сети".into(),
            nodes: vec![],
            edges: vec![],
            settings: Settings::default(),
            source: String::new(),
            import_notes: vec![],
        }
    }
}
impl Graph {
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut g: Self = serde_json::from_slice(body)?;
        ensure!(
            g.revision >= 0 && g.revision < i64::MAX && !g.name.is_empty(),
            "Проверьте название и версию карты"
        );
        text(&g.name, 200, false)?;
        text(&g.source, 1000, false)?;
        for note in &g.import_notes {
            text(note, MAX_BODY, false)?
        }
        g.settings.validate()?;
        let mut ids = HashSet::new();
        for n in &mut g.nodes {
            n.validate()?;
            ensure!(
                ids.insert(n.id.as_str()),
                "Повторяющийся идентификатор узла"
            );
        }
        let mut edges = HashSet::new();
        for e in &g.edges {
            check_id(&e.id)?;
            text(&e.label, 500, false)?;
            ensure!(
                edges.insert(&e.id)
                    && e.color.len() == 7
                    && e.color.starts_with('#')
                    && e.color[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                "Проверьте идентификатор и цвет линии"
            );
            ensure!(
                e.points.iter().flatten().all(|v| v.abs() <= 1e7)
                    && (e.points.len() >= 2 || e.from_id.is_some() && e.to_id.is_some()),
                "Некорректные координаты линии"
            );
            for id in [&e.from_id, &e.to_id].into_iter().flatten() {
                ensure!(
                    ids.contains(id.as_str()),
                    "Связь ссылается на отсутствующий узел"
                )
            }
        }
        Ok(g)
    }

    pub fn index(&self) -> HashMap<&str, &Node> {
        self.nodes.iter().map(|n| (n.id.as_str(), n)).collect()
    }
    pub fn bindings(&self, active: bool) -> BTreeSet<(&str, &str)> {
        self.nodes
            .iter()
            .filter(|n| !active || n.enabled)
            .flat_map(|n| n.addresses.iter().map(move |a| (n.id.as_str(), a.as_str())))
            .collect()
    }
    pub fn targets(&self) -> BTreeSet<&str> {
        self.nodes
            .iter()
            .filter(|n| n.enabled)
            .flat_map(|n| n.addresses.iter().map(String::as_str))
            .collect()
    }
}

fn changes(before: Vec<Value>, after: Vec<Value>) -> Value {
    let index = |rows: &[Value]| {
        rows.iter()
            .enumerate()
            .map(|(i, row)| (row["id"].as_str().unwrap().to_owned(), i))
            .collect::<BTreeMap<_, _>>()
    };
    let a = index(&before);
    let b = index(&after);
    let added: Vec<_> = b
        .iter()
        .filter(|(k, _)| !a.contains_key(*k))
        .map(|(_, i)| &after[*i])
        .collect();
    let removed: Vec<_> = a
        .iter()
        .filter(|(k, _)| !b.contains_key(*k))
        .map(|(_, i)| &before[*i])
        .collect();
    let mut order = vec![];
    let mut changed = vec![];
    for (key, &i) in &a {
        if let Some(&j) = b.get(key) {
            order.push((i, j));
            let (old, new) = (&before[i], &after[j]);
            if old
                .as_object()
                .unwrap()
                .iter()
                .any(|(k, v)| k != "from" && k != "to" && v != &new[k])
            {
                changed.push(json!({"before":old,"after":new}));
            }
        }
    }
    order.sort_unstable();
    json!({"added":added,"removed":removed,"changed":changed,"reordered":!order.iter().map(|x|x.1).is_sorted()})
}

pub fn preview(old: &Graph, new: &Graph, effects: Value) -> Value {
    let nodes = |g: &Graph| {
        g.nodes
            .iter()
            .map(|n| {
                let mut v = json!(n);
                v["iperf_port"] = json!(n.iperf_port);
                v["tcp_ports"] = json!(n.tcp_ports);
                v
            })
            .collect()
    };
    let edges = |g: &Graph| {
        let index = g.index();
        g.edges
            .iter()
            .map(|e| {
                let mut v = json!(e);
                v["geometry"] = json!(e.geometry(&index));
                for (key, id) in [("from", &e.from_id), ("to", &e.to_id)] {
                    v[key] = json!(id.as_deref().map(|k| &index[k].name));
                }
                v
            })
            .collect()
    };
    let settings = |g: &Graph| {
        let mut v = json!(g.settings);
        v["iperf"] = json!(g.settings.iperf);
        v
    };
    let metadata =
        |g: &Graph| json!({"name":g.name,"source":g.source,"import_notes":g.import_notes});
    let diff = |a: Value, b: Value| {
        let mut out = json!({});
        for (k, v) in a.as_object().unwrap() {
            if v != &b[k] {
                out[k] = json!({"before":v,"after":b[k]});
            }
        }
        out
    };
    let single: BTreeSet<_> = new
        .edges
        .iter()
        .filter(|e| e.points.len() == 1)
        .map(|e| &e.id)
        .collect();
    json!({"revision":old.revision,"unchanged":old==new,"nodes":changes(nodes(old),nodes(new)),"edges":changes(edges(old),edges(new)),
        "settings":diff(settings(old),settings(new)),"metadata":diff(metadata(old),metadata(new)),
        "stopped_targets":old.targets().difference(&new.targets()).collect::<Vec<_>>(),"single_point_edges":single,"quota":null,"effects":effects})
}
