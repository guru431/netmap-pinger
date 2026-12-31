use anyhow::{Result, ensure};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
};

pub mod coerce;
mod names;
pub use names::display_name;

// serde accepts positional arrays for structs, including [] for a struct with
// defaults. A graph or settings object sent as [] must never clear saved data.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    input.deserialize_map(Object(std::marker::PhantomData))
}

fn objects<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<Vec<T>, D::Error> {
    #[derive(Deserialize)]
    #[serde(bound(deserialize = "T: Deserialize<'de>"))]
    struct Entry<T>(#[serde(deserialize_with = "object")] T);
    Ok(Vec::<Entry<T>>::deserialize(input)?
        .into_iter()
        .map(|e| e.0)
        .collect())
}

pub fn parse_object<'de, T: Deserialize<'de>>(data: &'de [u8]) -> Result<T> {
    let mut input = serde_json::Deserializer::from_slice(data);
    let value = object(&mut input)?;
    input.end()?;
    Ok(value)
}

#[derive(Debug)]
enum Validation {
    Field(Vec<Value>, String),
    Conflict(String),
}
impl std::fmt::Display for Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Field(_, message) => f.write_str(message),
            Self::Conflict(_) => f.write_str("Конфликт строк адреса"),
        }
    }
}
impl std::error::Error for Validation {}

fn field(path: impl Into<Vec<Value>>, message: impl ToString) -> anyhow::Error {
    Validation::Field(path.into(), message.to_string()).into()
}

fn decode_graph(data: &[u8]) -> Result<Graph> {
    use serde_path_to_error::{Segment, Track};
    let mut input = serde_json::Deserializer::from_slice(data);
    let mut track = Track::new();
    let result = object(serde_path_to_error::Deserializer::new(
        &mut input, &mut track,
    ))
    .and_then(|graph| input.end().map(|_| graph));
    result.map_err(|error| {
        // Never put serde's raw error into a response. It can include a private value.
        let mut path: Vec<_> = track
            .path()
            .iter()
            .filter_map(|s| match s {
                Segment::Seq { index } => Some(json!(index)),
                Segment::Map { key } => Some(json!(key.chars().take(100).collect::<String>())),
                _ => None,
            })
            .collect();
        let text = error.to_string();
        if let Some(key) = text
            .strip_prefix("missing field `")
            .and_then(|s| s.split_once('`'))
        {
            path.push(json!(key.0));
        }
        field(path, "Проверьте значения полей")
    })
}

pub fn validation_detail(error: &anyhow::Error) -> Option<Value> {
    Some(match error.downcast_ref::<Validation>()? {
        Validation::Field(path, message) => {
            let mut location = vec![json!("body")];
            location.extend(path.iter().cloned());
            json!([{"loc":location,"type":"value_error","msg":message.chars().take(512).collect::<String>()}])
        }
        Validation::Conflict(rows) => json!({
            "message":"Эти строки адресов обозначают одну цель: {0}", "params":[rows]
        }),
    })
}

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

/// Shared syntax of Python's ip_interface and ip_network. Inventories
/// retain the host part. Probe policies separately require a network base.
pub(crate) fn ip_interface(raw: &str) -> Result<IpNet> {
    Ok(match raw.split_once('/') {
        None => IpNet::from(raw.parse::<IpAddr>()?),
        Some((addr, mask)) if mask.contains('.') => {
            // Python accepts dotted IPv4 netmasks and inverse masks.
            let addr = addr.parse::<Ipv4Addr>()?;
            let mask = mask.parse::<Ipv4Addr>()?;
            IpNet::V4(
                Ipv4Net::with_netmask(addr, mask)
                    .or_else(|_| Ipv4Net::with_netmask(addr, Ipv4Addr::from(!u32::from(mask))))?,
            )
        }
        Some((addr, prefix)) => {
            // Zero-padded decimal prefixes are valid, signed ones are not.
            ensure!(
                prefix.bytes().all(|b| b.is_ascii_digit()),
                "Некорректная сеть"
            );
            IpNet::new(addr.parse()?, prefix.parse()?)?
        }
    })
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

pub fn text(s: &str, max: usize, multiline: bool) -> Result<()> {
    ensure!(s.chars().count() <= max, "Проверьте значения полей");
    ensure!(
        !s.bytes()
            .any(|c| c < 32 && !(multiline && matches!(c, 9 | 10))),
        "Недопустимый управляющий символ"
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
    #[serde(deserialize_with = "coerce::float")]
    pub x: f64,
    #[serde(deserialize_with = "coerce::float")]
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
    #[serde(default = "yes", deserialize_with = "coerce::boolean")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "coerce::boolean")]
    pub allow_offline: bool,
    #[serde(default = "yes", deserialize_with = "coerce::boolean")]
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

    fn validate(&mut self, node: usize) -> Result<()> {
        let at = |key: &str| [json!("nodes"), json!(node), json!(key)];
        check_id(&self.id).map_err(|e| field(at("id"), e))?;
        for (key, valid) in [
            ("name", !self.name.is_empty()),
            ("x", self.x.abs() <= 1e7),
            ("y", self.y.abs() <= 1e7),
            ("iperf_port", self.iperf_port > 0),
        ] {
            ensure!(valid, field(at(key), "Проверьте значения полей"));
        }
        for (key, value, max) in [
            ("name", &self.name, 500),
            ("site", &self.site, 100),
            ("kind", &self.kind, 100),
            ("notes", &self.notes, 10000),
        ] {
            text(value, max, key == "notes").map_err(|e| field(at(key), e))?;
        }
        self.site = self.site.trim().into();
        ports(&mut self.tcp_ports).map_err(|e| field(at("tcp_ports"), e))?;
        let mut seen = HashMap::new();
        let mut clean = vec![];
        for (row, raw) in self.addresses.iter().enumerate() {
            let key = address(raw).map_err(|e| {
                field(
                    [json!("nodes"), json!(node), json!("addresses"), json!(row)],
                    e,
                )
            })?;
            let comment = self
                .address_comments
                .get(raw)
                .or_else(|| self.address_comments.get(&key))
                .map_or("", |s| s.trim());
            let channel = self
                .address_channels
                .get(raw)
                .or_else(|| self.address_channels.get(&key));
            if let Some(&(first, old)) = seen.get(&key) {
                ensure!(
                    old == (comment, channel),
                    Validation::Conflict(format!("{first}, {raw}"))
                );
            } else {
                seen.insert(key.clone(), (raw, (comment, channel)));
                clean.push(key)
            }
        }
        drop(seen);
        let seen: HashSet<_> = clean.iter().cloned().collect();
        for (fields, channels) in [
            (&mut self.address_comments, false),
            (&mut self.address_channels, true),
        ] {
            let name = if channels {
                "address_channels"
            } else {
                "address_comments"
            };
            let mut out = BTreeMap::new();
            for (raw, v) in fields.iter() {
                let key = address(raw).map_err(|e| field(at(name), e))?;
                ensure!(
                    channels || v.chars().count() <= 1000,
                    field(at(name), "Комментарий к адресу — не более 1000 символов")
                );
                text(v, 1000, true).map_err(|e| field(at(name), e))?;
                ensure!(
                    !channels || CHANNELS.contains(&v.as_str()),
                    field(at(name), "Неизвестный канал")
                );
                let v = v.trim();
                if let Some(&(first, old)) = out.get(&key) {
                    ensure!(old == v, Validation::Conflict(format!("{first}, {raw}")));
                } else {
                    out.insert(key, (raw, v));
                }
            }
            *fields = out
                .into_iter()
                .filter(|(k, _)| seen.contains(k))
                .map(|(k, (_, v))| (k, v.to_owned()))
                .collect();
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
    #[serde(default, deserialize_with = "coerce::points")]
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
            ensure!((1..=1048576).contains(&b), "Проверьте значения полей");
            ensure!(
                self.protocol != "udp" || (16..=65507).contains(&b),
                "Размер пакета UDP должен быть от 16 до 65507 байт"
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
    #[serde(deserialize_with = "coerce::float")]
    pub interval: f64,
    #[serde(deserialize_with = "coerce::float")]
    pub timeout: f64,
    #[serde(deserialize_with = "coerce::integer")]
    pub concurrency: usize,
    #[serde(skip_serializing_if = "Iperf::is_default", deserialize_with = "object")]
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
        let at = |key: &str| [json!("settings"), json!(key)];
        for (key, valid) in [
            ("interval", (5.0..=3600.).contains(&self.interval)),
            ("timeout", (0.2..=30.).contains(&self.timeout)),
            ("concurrency", (1..=64).contains(&self.concurrency)),
            (
                "netwatch_minutes",
                (1..=525600).contains(&self.netwatch_minutes),
            ),
        ] {
            ensure!(valid, field(at(key), "Проверьте значения полей"));
        }
        self.iperf.validate().map_err(|e| field(at("iperf"), e))?;
        text(&self.netwatch_recipient, 254, false)
            .map_err(|e| field(at("netwatch_recipient"), e))?;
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
                field(
                    at("netwatch_recipient"),
                    "Укажите один почтовый адрес без имени и списка получателей"
                )
            );
        }
        self.netwatch_recipient = mail.into();
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Graph {
    #[serde(deserialize_with = "coerce::integer")]
    pub revision: i64,
    pub name: String,
    #[serde(deserialize_with = "objects")]
    pub nodes: Vec<Node>,
    #[serde(deserialize_with = "objects")]
    pub edges: Vec<Edge>,
    #[serde(deserialize_with = "object")]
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
        Self::validate(decode_graph(body)?)
    }

    pub fn mapped_keys(&self) -> HashMap<String, String> {
        self.nodes
            .iter()
            .flat_map(|n| &n.addresses)
            .filter(|s| s.starts_with("::ffff:") && s.contains('.'))
            .filter_map(|s| {
                let ip = s.parse::<std::net::Ipv6Addr>().ok()?;
                let key = address(s).ok()?;
                (ip.to_string() == *s).then(|| (key, s.clone()))
            })
            .collect()
    }

    pub fn retain_keys(&mut self, saved: &HashMap<String, String>) {
        if saved.is_empty() {
            return;
        }
        for node in &mut self.nodes {
            for key in &mut node.addresses {
                if let Some(target) = saved.get(key) {
                    for metadata in [&mut node.address_channels, &mut node.address_comments] {
                        if let Some(value) = metadata.remove(key.as_str()) {
                            metadata.insert(target.clone(), value);
                        }
                    }
                    key.clone_from(target);
                }
            }
        }
    }

    fn validate_saved(graph: Self) -> Result<Self> {
        let keys = graph.mapped_keys();
        let mut graph = Self::validate(graph)?;
        graph.retain_keys(&keys);
        Ok(graph)
    }

    pub fn strict_saved(body: &[u8]) -> Result<Self> {
        Self::validate_saved(decode_graph(body)?)
    }

    /// Old SQLite rows can contain characters and scoped IPv6 addresses
    /// rejected by the editor today. Repair only those cases, then validate again.
    pub fn stored(body: &[u8]) -> Result<Self> {
        let error = match Self::strict_saved(body) {
            Ok(graph) => return Ok(graph),
            Err(error) => error,
        };
        fn clean(value: &mut Value, multiline: bool) {
            if let Value::String(s) = value {
                let control = |c: char| c < ' ' && !(multiline && matches!(c, '\n' | '\t'));
                if s.contains(control) {
                    *s = s.replace(control, " ");
                }
            }
        }
        fn fields(value: &mut Value) {
            if let Value::Object(object) = value {
                for (key, value) in object {
                    clean(value, key == "notes");
                }
            }
        }
        let mut data: Value = serde_json::from_slice(body)?;
        if !data.is_object() {
            return Err(error);
        }
        fields(&mut data);
        if let Some(settings) = data.get_mut("settings") {
            fields(settings);
            if settings["netwatch_minutes"]
                .as_u64()
                .is_some_and(|n| n > 525600)
            {
                settings["netwatch_minutes"] = json!(525600);
            }
        }
        if let Some(Value::Array(notes)) = data.get_mut("import_notes") {
            for note in notes {
                clean(note, false);
            }
        }
        if let Some(Value::Array(edges)) = data.get_mut("edges") {
            for edge in edges {
                fields(edge);
            }
        }
        if let Some(Value::Array(nodes)) = data.get_mut("nodes") {
            for node in nodes {
                fields(node);
                if let Some(Value::Array(addresses)) = node.get_mut("addresses") {
                    addresses.retain(|v| !v.as_str().is_some_and(|s| s.contains('%')));
                }
                for field in ["address_comments", "address_channels"] {
                    if let Some(Value::Object(values)) = node.get_mut(field) {
                        values.retain(|name, v| {
                            clean(v, true);
                            !name.contains('%') || !v.is_string()
                        });
                    }
                }
            }
        }
        Self::validate_saved(serde_json::from_value(data)?)
    }

    fn validate(mut g: Self) -> Result<Self> {
        ensure!(
            (0..i64::MAX).contains(&g.revision),
            field([json!("revision")], "Проверьте значения полей")
        );
        ensure!(
            !g.name.is_empty(),
            field([json!("name")], "Проверьте значения полей")
        );
        text(&g.name, 200, false).map_err(|e| field([json!("name")], e))?;
        text(&g.source, 1000, false).map_err(|e| field([json!("source")], e))?;
        for note in &g.import_notes {
            text(note, MAX_BODY, false).map_err(|e| field([json!("import_notes")], e))?
        }
        g.settings.validate()?;
        let mut ids = HashSet::new();
        for (index, n) in g.nodes.iter_mut().enumerate() {
            n.validate(index)?;
            ensure!(
                ids.insert(n.id.as_str()),
                field([], "Повторяющиеся идентификаторы узлов или связей")
            );
        }
        let mut edges = HashSet::new();
        for (index, e) in g.edges.iter().enumerate() {
            let at = |key: &str| [json!("edges"), json!(index), json!(key)];
            check_id(&e.id).map_err(|e| field(at("id"), e))?;
            text(&e.label, 500, false).map_err(|e| field(at("label"), e))?;
            ensure!(
                edges.insert(&e.id),
                field([], "Повторяющиеся идентификаторы узлов или связей")
            );
            ensure!(
                e.color.len() == 7
                    && e.color.starts_with('#')
                    && e.color[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                field(at("color"), "Проверьте значения полей")
            );
            ensure!(
                e.points.iter().flatten().all(|v| v.abs() <= 1e7),
                field(at("points"), "Некорректные координаты линии")
            );
            for id in [&e.from_id, &e.to_id].into_iter().flatten() {
                ensure!(
                    ids.contains(id.as_str()),
                    field([], "Связь ссылается на отсутствующий узел")
                )
            }
            ensure!(
                e.points.len() >= 2 || e.from_id.is_some() && e.to_id.is_some(),
                field([], "У линии нужны два узла или исходные координаты")
            );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_json_forms_normalize_only_on_non_strict_fields() -> Result<()> {
        let graph = Graph::parse(
            br#"{
          "revision":"2.00",
          "nodes":[{"id":"a","name":"A","x":"1_000.0","y":"-2e1",
                    "enabled":0,"allow_offline":"Yes","netwatch":"OFF"}],
          "edges":[{"id":"b","points":[["-1",2],["4","5"]]}],
          "settings":{"interval":"300","timeout":"0.5","concurrency":4.0}
        }"#,
        )?;
        assert_eq!(graph.revision, 2);
        assert_eq!(graph.settings.concurrency, 4);
        let node = &graph.nodes[0];
        assert_eq!((node.x, node.y), (1000., -20.));
        assert!(!node.enabled && node.allow_offline && !node.netwatch);
        assert_eq!(graph.edges[0].points[1], [4., 5.]);
        for data in [
            json!({"revision":"0.1"}),
            json!({"revision":9223372036854775808_u64}),
            json!({"settings":{"netwatch_minutes":"1"}}),
            json!({"settings":{"iperf":{"streams":"2"}}}),
            json!({"settings":{"interval":"1__0"}}),
            json!({"settings":{"interval":"1e999"}}),
            json!({"settings":{"interval":"15\n"}}),
            json!({"nodes":[{"id":"x","name":"X","x":0,"y":0,"tcp_ports":["80"]}]}),
        ] {
            assert!(Graph::parse(data.to_string().as_bytes()).is_err(), "{data}");
        }
        Ok(())
    }

    #[test]
    fn legacy_dns_keys_use_nameprep_per_label() -> Result<()> {
        for (name, canonical) in [
            ("Straße。example.", "strasse.example"),
            ("STRAẞE.example", "strasse.example"),
            ("Ꭰ.test", "xn--kz9a.test"),
            ("Ⴀ.test", "xn--rkj.test"),
            ("\u{a7ce}.test", "xn--z78a.test"),
            ("XN--A.EXAMPLE", "xn--a.example"),
            ("✈\u{fe0f}.test", "xn--3bi.test"),
            ("\u{03f2}.test", "xn--4xa.test"),
            ("\u{0345}.test", "xn--uxa.test"),
            ("\u{2121}.test", "tel.test"),
        ] {
            assert_eq!(address(name)?, canonical, "{name}");
        }
        for invalid in ["a..b", "xn--я.test", "abcא.test", "abc\u{e000}.example"] {
            assert!(address(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            display_name("xn--e1afmkfd.xn--p1ai").as_deref(),
            Some("пример.рф")
        );
        assert_eq!(display_name("xn--a.example"), None);
        assert_eq!(display_name("xn--strae-oqa.example"), None);
        // Historical A-labels remain valid measurement keys even when the modern
        // Unicode mapping would generate another one from the displayed spelling.
        for key in ["xn--strae-301b.example", "xn--58d.test", "xn--7md.test"] {
            assert_eq!(address(key)?, key);
            assert_eq!(display_name(key), None);
        }
        Ok(())
    }

    #[test]
    fn stored_legacy_graph_repairs_unsafe_text_and_scoped_addresses_only() -> Result<()> {
        let legacy = br#"{"nodes":[{"id":"a","name":"A\u0000B","x":0,"y":0,"notes":"A\nB\tC\rD",
          "addresses":["fe80::1%eth0","192.0.2.1"],
          "address_comments":{"fe80::1%eth0":"legacy","192.0.2.1":"A\nB\u001fC"},
          "address_channels":{"fe80::1%eth0":"lan","192.0.2.1":"wan"}}],
          "edges":[{"id":"e","label":"A\nB","from_id":"a","to_id":"a"}],
          "settings":{"netwatch_minutes":999999},"import_notes":["A\nB"]}"#;
        assert!(Graph::parse(legacy).is_err());
        let graph = Graph::stored(legacy)?;
        let node = &graph.nodes[0];
        assert_eq!(node.name, "A B");
        assert_eq!(node.notes, "A\nB\tC D");
        assert_eq!(node.addresses, ["192.0.2.1"]);
        assert_eq!(json!(node.address_comments), json!({"192.0.2.1":"A\nB C"}));
        assert_eq!(json!(node.address_channels), json!({"192.0.2.1":"wan"}));
        assert_eq!(graph.edges[0].label, "A B");
        assert_eq!(graph.settings.netwatch_minutes, 525600);
        assert_eq!(graph.import_notes, ["A B"]);
        Ok(())
    }

    #[test]
    fn malformed_structures_are_never_empty_maps_or_settings() {
        for data in [
            json!([]),
            json!({"nodes":null}),
            json!({"nodes":[["a","A",0,0]]}),
            json!({"edges":[42]}),
            json!({"settings":[]}),
            json!({"settings":{"iperf":[]}}),
            json!({"nodes":[{"id":"a","name":"A","x":0,"y":0,"addresses":[1]}]}),
            json!({"nodes":[{"id":"a","name":"A","x":0,"y":0,"address_comments":{"fe80::1%eth0":false}}]}),
            json!({"import_notes":{}}),
        ] {
            let body = data.to_string();
            assert!(Graph::parse(body.as_bytes()).is_err(), "{body}");
            assert!(Graph::stored(body.as_bytes()).is_err(), "{body}");
        }
    }

    #[test]
    fn editor_gets_the_field_but_no_private_values() {
        for (data, path) in [
            (
                json!({"nodes":[{"id":"a","name":"A","x":0,"y":0,"tcp_ports":[80,"private"]}]}),
                json!(["body", "nodes", 0, "tcp_ports", 1]),
            ),
            (
                json!({"nodes":[{"id":"a","name":"private","y":0}]}),
                json!(["body", "nodes", 0, "x"]),
            ),
            (
                json!({"nodes":[{"id":"a","name":"A","x":0,"y":0,"notes":"private\u{0001}"}]}),
                json!(["body", "nodes", 0, "notes"]),
            ),
            (
                json!({"settings":{"netwatch_recipient":"private"}}),
                json!(["body", "settings", "netwatch_recipient"]),
            ),
            (
                json!({"settings":{"iperf":{"block_size":65508,"protocol":"udp"}}}),
                json!(["body", "settings", "iperf"]),
            ),
            (
                json!({"edges":[{"id":"e","points":[[0,0],[0,1e8]]}]}),
                json!(["body", "edges", 0, "points"]),
            ),
        ] {
            let err = Graph::parse(data.to_string().as_bytes()).unwrap_err();
            let info = validation_detail(&err).unwrap();
            assert_eq!(info[0]["loc"], path);
            assert!(!info.to_string().contains("private"));
        }
    }

    #[test]
    fn address_validation_reports_the_conflicting_rows_or_field_path() {
        let detail = |data: Value| {
            validation_detail(&Graph::parse(data.to_string().as_bytes()).unwrap_err()).unwrap()
        };
        let mut data = json!({"nodes":[{"id":"a","name":"A","x":0,"y":0,
            "addresses":["192.0.2.1","https://bad.example:1234"]}]});
        assert_eq!(
            detail(data.clone())[0]["loc"],
            json!(["body", "nodes", 0, "addresses", 1])
        );
        data["nodes"][0]["addresses"] = json!(["пример.example", "xn--e1afmkfd.example"]);
        data["nodes"][0]["address_comments"] =
            json!({"пример.example":"first","xn--e1afmkfd.example":"second"});
        assert_eq!(
            detail(data)["params"],
            json!(["пример.example, xn--e1afmkfd.example"])
        );
    }
}
