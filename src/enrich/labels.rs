use super::inventory::{
    Index, Matches, Record, entries, interface, ip, names, owners, special, target_key, text,
    truthy, values,
};
use crate::{
    model::{Graph, Node, address},
    store::casefold,
};
use anyhow::{Context, Result};
use indexmap::IndexMap;
use ipnet::IpNet;
use regex::Regex;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr, sync::LazyLock};

pub(super) fn smokeping_targets(
    config: &str,
    groups: &[(String, String)],
    probes: &[String],
) -> Index {
    let heading = Regex::new(r"^(\++)\s+(\S+)$").unwrap();
    let mut active = true;
    let mut sections = vec![BTreeMap::new()];
    let (mut defaults, mut group, mut current) = (0, 0, 0);
    let mut channel = None;
    let mut targets = vec![];
    for raw in config.split([
        '\r', '\n', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
        '\u{2029}',
    ]) {
        let line = raw.split('#').next().unwrap().trim();
        if line.starts_with("***") && line.ends_with("***") {
            active = line
                .trim_matches(['*', ' '])
                .eq_ignore_ascii_case("targets");
            channel = None;
            defaults = sections.len();
            current = defaults;
            sections.push(BTreeMap::new());
        } else if active {
            if let Some(captures) = heading.captures(line) {
                current = sections.len();
                sections.push(BTreeMap::new());
                match captures[1].len() {
                    1 => {
                        group = current;
                        channel = groups
                            .iter()
                            .find(|(key, _)| key == &captures[2])
                            .map(|(_, value)| value.as_str());
                    }
                    2 => {
                        if let Some(channel) = channel {
                            targets.push((channel, current, group, defaults));
                        }
                    }
                    _ => {}
                }
            } else if let Some((key, value)) = line.split_once('=') {
                sections[current].insert(key.trim(), value.trim());
            }
        }
    }
    let mut result = Index::new();
    for (channel, host, group, defaults) in targets {
        let probe = [host, group, defaults]
            .iter()
            .find_map(|&i| sections[i].get("probe"));
        if probe.is_some_and(|p| probes.iter().any(|allowed| allowed.trim() == *p))
            && let Some(raw) = sections[host].get("host")
            && let Ok(target) = address(raw)
        {
            result.entry(target).or_default().insert(channel.to_owned());
        }
    }
    result
}

// Keep the address classes used by the Python inventory rules (including documentation ranges).
pub(super) fn global(ip: IpAddr) -> bool {
    static PRIVATE: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
        [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "240.0.0.0/4",
            "64:ff9b:1::/48",
            "100::/64",
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
            "fc00::/7",
            "fe80::/10",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
    });
    static EXCEPTIONS: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
        [
            "192.0.0.9/32",
            "192.0.0.10/32",
            "2001:1::1/128",
            "2001:1::2/128",
            "2001:3::/32",
            "2001:4:112::/48",
            "2001:20::/28",
            "2001:30::/28",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect()
    });
    let ip = ip.to_canonical();
    !special(ip)
        && (!PRIVATE.iter().any(|net| net.contains(&ip))
            || EXCEPTIONS.iter().any(|net| net.contains(&ip)))
}

pub(super) struct Site<'a> {
    pub key: &'a str,
    pub fields: &'a Value,
    pub subnets: Vec<(&'a str, IpNet)>,
    pub gateway: Option<String>,
    pub wan: Option<String>,
    pub domains: Vec<String>,
}

impl Site<'_> {
    pub fn provider_address(&self, target: &str) -> bool {
        self.wan.as_deref() == Some(target)
            && (!target.parse().is_ok_and(global)
                || text(&self.fields["wan_ip_note"]).contains("CG-NAT"))
    }
}

pub(super) type Sites<'a> = IndexMap<&'a str, Site<'a>>;

pub(super) fn sites(network: &Value) -> Result<Sites<'_>> {
    let mut sites = Sites::new();
    for (key, fields) in entries(&network["sites"]).filter(|(_, v)| v.is_object()) {
        let mut subnets = vec![];
        for raw in values(&fields["subnets"]).iter().filter_map(Value::as_str) {
            let net = interface(raw)
                .filter(|net| *net == net.trunc())
                .with_context(|| format!("sites/{key}: invalid CIDR {raw}"))?;
            subnets.push((raw, net));
        }
        let domains = if truthy(&fields["wan_domain_stale"]) {
            Vec::new()
        } else {
            names(&fields["wan_domain"]).collect()
        };
        sites.insert(
            key,
            Site {
                key,
                fields,
                subnets,
                domains,
                gateway: ip(&fields["wan_gateway"]),
                wan: ip(&fields["wan_ip"]),
            },
        );
    }
    Ok(sites)
}

pub(super) fn target_sites<'a>(target: &str, sites: &Sites<'a>) -> Vec<&'a str> {
    let Ok(ip) = target.parse::<IpAddr>() else {
        return sites
            .values()
            .filter(|s| s.domains.iter().any(|name| name == target))
            .map(|s| s.key)
            .collect();
    };
    if special(ip) {
        return vec![];
    }
    let wan: Vec<_> = sites
        .values()
        .filter(|s| s.gateway.as_deref() == Some(target) || s.wan.as_deref() == Some(target))
        .map(|s| s.key)
        .collect();
    if !wan.is_empty() {
        return wan;
    }
    sites
        .values()
        .filter(|s| s.subnets.iter().any(|(_, net)| net.contains(&ip)))
        .map(|s| s.key)
        .collect()
}

pub(super) fn declared_site(
    node: &Node,
    record: Option<&Record>,
    conflicts: &mut Vec<Value>,
) -> String {
    if let Some(value) = record.and_then(|r| r.fields.get("site")) {
        if let Some(text) = value.as_str() {
            if node.site.is_empty() {
                return text.trim().to_owned();
            }
        } else {
            conflicts
                .push(json!({"node_id":node.id, "reason":"invalid_site","review_required":true}));
        }
    }
    node.site.clone()
}

pub(super) fn explicit_site<'a>(label: &str, sites: &Sites<'a>) -> Option<&'a str> {
    let label = casefold(label.trim());
    let mut matches = sites.keys().copied().filter(|key| casefold(key) == label);
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn wan_addresses(site: Option<&Site>, vps: Option<&Record>) -> BTreeMap<String, Vec<String>> {
    let mut addresses = BTreeMap::<String, Vec<String>>::new();
    if let Some(s) = site {
        if let Some(addr) = &s.gateway {
            addresses
                .entry(addr.clone())
                .or_default()
                .push(format!("sites/{}/wan_gateway", s.key));
        }
        if let Some(addr) = &s.wan
            && !s.provider_address(addr)
        {
            addresses
                .entry(addr.clone())
                .or_default()
                .push(format!("sites/{}/wan_ip", s.key));
        }
        for domain in &s.domains {
            addresses
                .entry(domain.clone())
                .or_default()
                .push(format!("sites/{}/wan_domain", s.key));
        }
    }
    if let Some(r) = vps
        && let Some(addr) = ip(&r.fields["ip"])
        && addr.parse().is_ok_and(global)
    {
        addresses
            .entry(addr)
            .or_default()
            .push(format!("{}/ip", r.identity));
    }
    addresses
}

pub(super) fn annotate(
    graph: &mut Graph,
    matches: &Matches,
    sites: &Sites,
    targets: &Index,
    groups: &[(String, String)],
) -> Value {
    let mut missing = json!({});
    let mut ambiguous = json!({});
    let saved = graph.mapped_keys();
    let present = graph
        .bindings(false)
        .into_iter()
        .map(|(_, a)| a)
        .collect::<std::collections::HashSet<_>>();
    for (target, channels) in targets {
        let target = saved.get(target).unwrap_or(target);
        if !present.contains(target.as_str()) {
            missing[target] = json!(channels);
        }
        if channels.len() > 1 {
            ambiguous[target] = json!(channels);
        }
    }
    let mut unlabeled = vec![];
    let mut conflicts = vec![];
    let mut changes = vec![];
    let (mut site_updates, mut channel_updates) = (0, 0);
    for (node, &record) in graph.nodes.iter_mut().zip(&matches.selected) {
        let primary = node.addresses.first();
        let declared = declared_site(node, record, &mut conflicts);
        let inferred = primary.map_or_else(Vec::new, |a| target_sites(&target_key(a), sites));
        let vps = record.filter(|r| r.section == "vpn-servers");
        let selected = if !declared.is_empty() {
            explicit_site(&declared, sites)
        } else if inferred.len() == 1 {
            Some(inferred[0])
        } else {
            vps.map(|r| r.key)
        };
        let label = selected.unwrap_or(&declared).trim();
        if node.site.is_empty() && !label.is_empty() {
            node.site = label.to_owned();
            site_updates += 1;
            let evidence = if !declared.is_empty() {
                format!("{}/site", record.unwrap().identity)
            } else if inferred.len() == 1 {
                format!("sites/{}", inferred[0])
            } else {
                record.unwrap().identity.clone()
            };
            changes.push(
                json!({"node_id":node.id,"field":"site","value":label,"source":"network",
                "match":evidence,"address":primary}),
            );
        }
        if node.site.is_empty() {
            unlabeled.push(json!({"id":node.id,"name":node.name}));
        }
        let site = selected.and_then(|key| sites.get(key));
        let wan = wan_addresses(site, vps);
        for target in &node.addresses {
            let normalized = target_key(target);
            let candidates = target_sites(&normalized, sites);
            if candidates.len() > 1
                || (!label.is_empty()
                    && !candidates.is_empty()
                    && selected.is_none_or(|key| !candidates.contains(&key)))
            {
                conflicts.push(
                    json!({"node_id":node.id,"address":target,"declared":declared,
                    "selected":label,"inferred":candidates,"review_required":true}),
                );
            }
            let configured = owners(targets, &normalized);
            if node.address_channels.contains_key(target) || configured.len() > 1 {
                continue;
            }
            let (channel, mut evidence) = if let Some(channel) = configured.first() {
                let group = groups.iter().find(|(_, v)| v == channel).map(|(k, _)| k);
                (
                    channel.as_str(),
                    json!({"source":"SmokePing","group":group}),
                )
            } else if let Some(paths) = wan.get(normalized.as_ref()) {
                (
                    "wan",
                    json!({"source":"network","match":paths[0],"matches":paths}),
                )
            } else if candidates
                .iter()
                .any(|key| sites[key].wan.as_deref() == Some(normalized.as_ref()))
            {
                conflicts.push(json!({"node_id":node.id,"address":target,"declared":declared,
                    "selected":label,"inferred":candidates,"reason":"wan_ip","review_required":true}));
                continue;
            } else if let Some(s) = site
                && let Ok(addr) = target.parse::<IpAddr>()
                && !special(addr)
            {
                let subnets: Vec<_> = s
                    .subnets
                    .iter()
                    .filter(|(_, net)| net.contains(&addr))
                    .map(|(_, net)| net.to_string())
                    .collect();
                if subnets.is_empty() {
                    continue;
                }
                (
                    "lan",
                    json!({"source":"network","match":format!("sites/{}/subnets",s.key),"subnets":subnets}),
                )
            } else {
                continue;
            };
            node.address_channels
                .insert(target.clone(), channel.to_owned());
            channel_updates += 1;
            evidence["node_id"] = json!(node.id);
            evidence["field"] = json!("channel");
            evidence["address"] = json!(target);
            evidence["value"] = json!(channel);
            changes.push(evidence);
        }
    }
    json!({"conflicts":matches.conflicts,"site_updates":site_updates,"channel_updates":channel_updates,
        "unlabeled_sites":unlabeled,"smokeping_missing":missing,"smokeping_ambiguous":ambiguous,
        "site_conflicts":conflicts,"changes":changes})
}
