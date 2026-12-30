use crate::model::{Graph, Node, address};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
    net::IpAddr,
    sync::LazyLock,
};

const SECTIONS: &[&str] = &[
    "routers",
    "servers-windows",
    "servers-windows-srv",
    "servers-windows-hnm",
    "servers-linux",
    "vpn-servers",
    "workstations",
    "vpn-clients",
    "cameras",
    "printers",
    "lan-other",
    "iot",
    "mobile-devices",
];
const IP_FIELDS: &[&str] = &[
    "ip",
    "alt_ip",
    "alt_ips",
    "wan_ip",
    "vpn_ip",
    "alt_vpn_ips",
    "lan_ip",
    "public_ip",
    "private_ip",
    "real_ip",
    "ipv4",
    "ipv6",
    "addresses",
];
const NAME_FIELDS: &[&str] = &[
    "hostname",
    "domain",
    "wan_domain",
    "fqdn",
    "alias",
    "aliases",
];

pub(super) type Set = BTreeSet<String>;
pub(super) type Index = BTreeMap<String, Set>;

pub(super) fn entries(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

pub(super) fn values(value: &Value) -> &[Value] {
    match value {
        Value::Array(items) => items,
        _ => std::slice::from_ref(value),
    }
}

pub(super) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(obj) => !obj.is_empty(),
    }
}

pub(super) fn text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s),
        Value::Null => Cow::Borrowed("None"),
        Value::Bool(true) => Cow::Borrowed("True"),
        Value::Bool(false) => Cow::Borrowed("False"),
        _ => Cow::Owned(value.to_string()),
    }
}

pub(super) fn owners<'a>(index: &'a Index, key: &str) -> &'a Set {
    static EMPTY: Set = Set::new();
    index.get(key).unwrap_or(&EMPTY)
}

pub(super) fn interface(raw: &str) -> Option<IpNet> {
    crate::model::ip_interface(raw).ok()
}

// Registry and SmokePing indexes use a single spelling for mapped IPs.
// The imported address and its metadata still use the original SQLite key.
pub(super) fn target_key(target: &str) -> Cow<'_, str> {
    if target.starts_with("::ffff:")
        && target.contains('.')
        && let Ok(key) = address(target)
    {
        return Cow::Owned(key);
    }
    Cow::Borrowed(target)
}

pub(super) fn special(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        }
}

fn ip_value(raw: &str) -> Option<String> {
    let ip = interface(raw.trim())?.addr();
    if special(ip) {
        return None;
    }
    address(&ip.to_string()).ok()
}

pub(super) fn ip(value: &Value) -> Option<String> {
    ip_value(value.as_str()?)
}

pub(super) fn ip_fields(value: &Value) -> impl Iterator<Item = (&'static str, String)> + '_ {
    IP_FIELDS.iter().flat_map(move |&key| {
        values(&value[key])
            .iter()
            .filter_map(ip)
            .map(move |a| (key, a))
    })
}

fn name(raw: &str) -> Option<String> {
    if interface(raw.trim()).is_some() {
        return None;
    }
    address(raw).ok()
}

pub(super) fn names(v: &Value) -> impl Iterator<Item = String> + '_ {
    values(v).iter().filter_map(|v| name(v.as_str()?))
}

fn retired(entry: &Value) -> bool {
    static RETIRED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:удал[её]н[аоы]?|removed|retired|decommissioned)\b").unwrap()
    });
    let status = text(&entry["status"]).trim().to_lowercase();
    if truthy(&entry["status"]) && !status.is_empty() {
        return status == "decommission"
            || RETIRED.find(&status).is_some_and(|m| m.as_str() == status);
    }
    let note = text(&entry["note"])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    RETIRED.find_iter(&note).any(|m| {
        let before = &note[..m.start()];
        !before.ends_with("не ") && !before.ends_with("not ")
    })
}

pub(super) struct Record<'a> {
    pub key: &'a str,
    pub section: &'static str,
    pub identity: String,
    pub fields: &'a Value,
    pub active: Index,
    primary: Option<String>,
    ips: Set,
    aliases: Set,
    sources: BTreeMap<String, Vec<String>>,
    conflicts: Vec<Value>,
}

impl<'a> Record<'a> {
    fn read(section: &'static str, key: &'a str, fields: &'a Value) -> Result<Self> {
        let identity = format!("{section}/{key}");
        let interfaces = &fields["interfaces"];
        ensure!(
            !truthy(interfaces) || interfaces.is_object(),
            "{identity}/interfaces: expected an object"
        );
        let mut active = Index::new();
        let mut inactive = Index::new();
        let mut sources = BTreeMap::<String, Vec<String>>::new();
        for (iface, values) in entries(interfaces) {
            let retired = retired(values);
            for (field, addr) in ip_fields(values) {
                if retired {
                    inactive.entry(addr).or_default().insert(iface.clone());
                } else {
                    active
                        .entry(addr.clone())
                        .or_default()
                        .insert(iface.clone());
                    sources
                        .entry(addr)
                        .or_default()
                        .push(format!("interfaces/{iface}/{field}"));
                }
            }
        }
        for (field, addr) in ip_fields(fields) {
            sources.entry(addr).or_default().push(field.to_owned());
        }
        for (index, vpn) in values(&fields["vpn"]).iter().enumerate() {
            for (field, addr) in ip_fields(vpn) {
                sources
                    .entry(addr)
                    .or_default()
                    .push(format!("vpn/{index}/{field}"));
            }
        }
        let ips: Set = sources
            .keys()
            .filter(|a| !inactive.contains_key(*a) || active.contains_key(*a))
            .cloned()
            .collect();
        let conflicts = active
            .iter()
            .filter_map(|(a, interfaces)| {
                let retired = inactive.get(a)?;
                Some(json!({"record":identity,"address":a,"active":interfaces,"retired":retired}))
            })
            .collect();
        let primary = ["ip", "vpn_ip"]
            .into_iter()
            .filter_map(|f| ip(&fields[f]))
            .find(|a| ips.contains(a));
        let aliases = name(key)
            .into_iter()
            .chain(NAME_FIELDS.iter().flat_map(|&f| names(&fields[f])))
            .collect();
        Ok(Self {
            key,
            section,
            identity,
            fields,
            active,
            primary,
            ips,
            aliases,
            sources,
            conflicts,
        })
    }
}

pub(super) struct Registry<'a> {
    records: Vec<Record<'a>>,
    ip_owners: Index,
    domains: &'a Value,
}

pub(super) struct Matches<'a> {
    pub selected: Vec<Option<&'a Record<'a>>>,
    pub conflicts: Vec<Value>,
    blocked: Set,
    dns_nodes: Set,
}

impl<'a> Registry<'a> {
    pub fn read(network: &'a Value) -> Result<Self> {
        for &key in SECTIONS.iter().chain(&["sites", "web-domains"]) {
            ensure!(
                !truthy(&network[key]) || network[key].is_object(),
                "Expected a mapping in {key}"
            );
        }
        let mut records = vec![];
        let mut ip_owners = Index::new();
        for &section in SECTIONS {
            for (key, entry) in entries(&network[section]).filter(|(_, entry)| entry.is_object()) {
                let record = Record::read(section, key, entry)?;
                for addr in &record.ips {
                    ip_owners
                        .entry(addr.clone())
                        .or_default()
                        .insert(record.identity.clone());
                }
                records.push(record);
            }
        }
        Ok(Self {
            records,
            ip_owners,
            domains: &network["web-domains"],
        })
    }

    fn name_owners(&self) -> Result<Index> {
        let mut index = Index::new();
        let mut hosts = BTreeMap::<&str, Set>::new();
        for record in &self.records {
            for key in [record.key, &record.identity] {
                hosts
                    .entry(key)
                    .or_default()
                    .insert(record.identity.clone());
            }
            for alias in &record.aliases {
                index
                    .entry(alias.clone())
                    .or_default()
                    .insert(record.identity.clone());
            }
        }
        for (domain, fields) in entries(self.domains) {
            let owner = &fields["hosted_on"];
            if !truthy(owner) {
                continue;
            }
            let owner = owner
                .as_str()
                .with_context(|| format!("web-domains/{domain}/hosted_on: expected text"))?;
            if let Some(alias) = name(domain) {
                let declared = index.entry(alias).or_default();
                if let Some(records) = hosts.get(owner) {
                    declared.extend(records.iter().cloned());
                } else {
                    declared.insert(owner.to_owned());
                }
            }
        }
        Ok(index)
    }

    fn select(&self, node: &Node, positions: &BTreeMap<&str, usize>) -> Option<&Record<'_>> {
        let primary = node.addresses.first().and_then(|a| ip_value(a));
        let ips: Set = node.addresses.iter().filter_map(|a| ip_value(a)).collect();
        let known_names: Set = name(&node.name)
            .into_iter()
            .chain(
                node.addresses
                    .iter()
                    .filter(|a| interface(a).is_none())
                    .cloned(),
            )
            .collect();
        let mut best = 0;
        let mut selected = None;
        // An address in common is mandatory. Only rank these owners, even in a large registry.
        let candidates: BTreeSet<_> = ips
            .iter()
            .flat_map(|key| owners(&self.ip_owners, key))
            .collect();
        for owner in candidates {
            let record = &self.records[positions[owner.as_str()]];
            let unique = |addr: &&String| self.ip_owners[*addr].len() == 1;
            let count = ips
                .intersection(&record.ips)
                .filter(unique)
                .take(10)
                .count();
            let matched = !known_names.is_disjoint(&record.aliases);
            if count == 0 && !matched {
                continue;
            }
            let exact = primary == record.primary && primary.as_ref().is_some_and(|p| unique(&p));
            let score = usize::from(exact) * 100 + usize::from(matched) * 20 + count;
            if score == best {
                selected = None;
            } else if score > best {
                best = score;
                selected = Some(record);
            }
        }
        selected
    }

    pub fn match_nodes(&self, graph: &Graph) -> Matches<'_> {
        let mut dns_nodes = Set::new();
        let mut by_record = BTreeMap::<&str, Vec<usize>>::new();
        let positions = self
            .records
            .iter()
            .enumerate()
            .map(|(i, r)| (r.identity.as_str(), i))
            .collect();
        let mut selected = vec![];
        for (i, node) in graph.nodes.iter().enumerate() {
            if node
                .addresses
                .first()
                .is_some_and(|s| interface(s).is_none())
            {
                dns_nodes.insert(node.id.clone());
                selected.push(None);
                continue;
            }
            let record = self.select(node, &positions);
            if let Some(r) = record {
                by_record.entry(&r.identity).or_default().push(i);
            }
            selected.push(record);
        }
        let mut blocked = Set::new();
        let mut conflicts = vec![];
        let mut contested: Vec<_> = by_record
            .into_iter()
            .filter(|(_, ids)| ids.len() > 1)
            .collect();
        contested.sort_by_key(|(_, ids)| ids[0]);
        for (record, indexes) in contested {
            let mut ids = vec![];
            for i in indexes {
                selected[i] = None;
                let id = &graph.nodes[i].id;
                blocked.insert(id.clone());
                ids.push(id);
            }
            conflicts.push(json!({"record":record,"nodes":ids}));
        }
        Matches {
            selected,
            conflicts,
            blocked,
            dns_nodes,
        }
    }

    pub fn enrich(&self, graph: &mut Graph, dns: &Value) -> Result<Value> {
        let mut normalized = Index::new();
        let mut excluded = Index::new();
        for (key, answers) in entries(dns) {
            let answers = answers
                .as_array()
                .with_context(|| format!("DNS {key}: expected a list of addresses"))?;
            let Some(alias) = name(key) else {
                continue;
            };
            let valid = normalized.entry(alias.clone()).or_default();
            for value in answers {
                if let Some(addr) = ip(value) {
                    valid.insert(addr);
                } else {
                    excluded
                        .entry(alias.clone())
                        .or_default()
                        .insert(text(value).into_owned());
                }
            }
        }
        let name_owners = self.name_owners()?;
        let Matches {
            selected,
            mut conflicts,
            blocked,
            dns_nodes,
        } = self.match_nodes(graph);
        let mut map_owners = Index::new();
        let mut matched_owners = Index::new();
        let mut records_by_node = BTreeMap::new();
        let mut skipped = vec![];
        let mut proposals = vec![];
        for (node, &record) in graph.nodes.iter().zip(&selected) {
            if let Some(r) = record {
                records_by_node.insert(node.id.clone(), &r.identity);
                let by_name = name(&node.name).map(|key| owners(&name_owners, &key));
                if let Some(names) = by_name.filter(|s| !s.is_empty() && !s.contains(&r.identity)) {
                    conflicts.push(
                        json!({"node":node.id, "match_by_ip":r.identity, "matches_by_name":names}),
                    );
                }
            }
            let existing: HashSet<_> = node.addresses.iter().map(|s| target_key(s)).collect();
            for target in &node.addresses {
                let Some(addr) = ip_value(target) else {
                    continue;
                };
                map_owners
                    .entry(addr.clone())
                    .or_default()
                    .insert(node.id.clone());
                let users = owners(&self.ip_owners, &addr);
                if record.is_none() && users.len() > 1 {
                    conflicts.push(json!({"node":node.id,"address":target,"inventory_owners":users,"review_required":true}));
                }
            }
            let mut owned = Set::new();
            if let Some(r) = record {
                for addr in &r.ips {
                    let users = &self.ip_owners[addr];
                    if users.len() > 1 && !existing.contains(addr.as_str()) {
                        skipped.push(json!({"node":node.id,"address":addr,"owners":users}));
                    } else {
                        owned.insert(addr.clone());
                    }
                }
                for target in &node.addresses {
                    let Some(addr) = ip_value(target) else {
                        continue;
                    };
                    let mut other = owners(&self.ip_owners, &addr).clone();
                    other.remove(&r.identity);
                    if !owned.contains(&addr) && !other.is_empty() {
                        conflicts.push(json!({"node":node.id,"name":node.name,"address":target,"inventory_owners":other}));
                    }
                }
            } else if dns_nodes.contains(&node.id) {
                // A DNS-only probe represents the endpoint, not the underlying machine.
                for alias in node.addresses.iter().filter(|a| !excluded.contains_key(*a)) {
                    owned.extend(owners(&normalized, alias).iter().cloned());
                }
            }
            proposals.push(
                owned
                    .iter()
                    .filter(|addr| !existing.contains(addr.as_str()))
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            if record.is_none() {
                owned.extend(node.addresses.iter().filter_map(|a| ip_value(a)));
            }
            for addr in owned {
                matched_owners
                    .entry(addr)
                    .or_default()
                    .insert(node.id.clone());
            }
        }
        let mut additions = Index::new();
        let mut ambiguous = vec![];
        for (alias, resolved) in &normalized {
            let mut nodes: Set = resolved
                .iter()
                .flat_map(|a| owners(&matched_owners, a))
                .cloned()
                .collect();
            let users: Set = resolved
                .iter()
                .flat_map(|a| owners(&self.ip_owners, a))
                .cloned()
                .collect();
            let declared = owners(&name_owners, alias);
            let shared = resolved.iter().any(|a| owners(&map_owners, a).len() > 1);
            let mismatch = !declared.is_empty()
                && nodes.iter().any(|n| {
                    records_by_node
                        .get(n)
                        .is_none_or(|r| !declared.contains(*r))
                });
            let mut unknown = owners(&excluded, alias).clone();
            unknown.extend(
                resolved
                    .iter()
                    .filter(|a| !matched_owners.contains_key(*a))
                    .cloned(),
            );
            if excluded.contains_key(alias) {
                nodes.extend(
                    graph
                        .nodes
                        .iter()
                        .filter(|n| dns_nodes.contains(&n.id) && n.addresses.contains(alias))
                        .map(|n| n.id.clone()),
                );
            }
            if (!nodes.is_empty() || !users.is_empty() || excluded.contains_key(alias))
                && (nodes.len() != 1
                    || users.len() > 1
                    || declared.len() > 1
                    || shared
                    || mismatch
                    || !unknown.is_empty()
                    || !nodes.is_disjoint(&blocked))
            {
                let all: Vec<_> = users.union(declared).collect();
                ambiguous.push(json!({"alias":alias,"addresses":resolved,"nodes":nodes,
                    "inventory_owners":all,"unconfirmed":unknown}));
            } else if let Some(id) = nodes.into_iter().next() {
                additions.entry(id).or_default().insert(alias.clone());
            }
        }
        let mut changes = vec![];
        let mut unmatched = vec![];
        let count = |graph: &Graph| graph.nodes.iter().map(|n| n.addresses.len()).sum::<usize>();
        let before = count(graph);
        for ((node, record), mut proposed) in graph.nodes.iter_mut().zip(selected).zip(proposals) {
            proposed.extend(
                owners(&additions, &node.id)
                    .iter()
                    .filter(|a| !node.addresses.contains(a))
                    .cloned(),
            );
            if record.is_none() {
                unmatched.push(json!({"id":node.id,"name":node.name,"addresses":node.addresses}));
            }
            if proposed.is_empty() {
                continue;
            }
            let mut evidence = json!({});
            for addr in &proposed {
                evidence[addr] = if let Some(r) = record.filter(|r| r.sources.contains_key(addr)) {
                    let fields: Vec<_> = r.sources[addr]
                        .iter()
                        .map(|p| format!("{}/{p}", r.identity))
                        .collect();
                    json!({"source":"network","fields":fields,"reason":"inventory device matched by address and ownership"})
                } else {
                    let records = if normalized.contains_key(addr) {
                        vec![addr]
                    } else {
                        node.addresses
                            .iter()
                            .filter(|a| owners(&normalized, a).contains(addr))
                            .collect()
                    };
                    json!({"source":"dns","records":records,"reason":"forward DNS confirms the address"})
                };
            }
            changes.push(
                json!({"id":node.id,"name":node.name,"record":record.map(|r|&r.identity),
                "added":proposed,"evidence":evidence}),
            );
            node.addresses.extend(proposed);
        }
        let interfaces: Vec<_> = self.records.iter().flat_map(|r| &r.conflicts).collect();
        Ok(
            json!({"changed_nodes":changes,"unmatched":unmatched,"conflicts":conflicts,
            "skipped_shared":skipped,"ambiguous_dns":ambiguous,"interface_conflicts":interfaces,
            "before":before,"after":count(graph)}),
        )
    }
}
