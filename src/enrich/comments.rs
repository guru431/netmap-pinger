use super::{
    inventory::{Matches, ip, ip_fields, names, owners, special, target_key, text, truthy, values},
    labels::{Site, Sites, declared_site, explicit_site, global, target_sites},
};
use crate::model::Graph;
use serde_json::{Value, json};
use std::{borrow::Cow, net::IpAddr};

fn join(parts: &[&str]) -> String {
    parts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn purpose<'a>(fields: &'a Value, keys: [&str; 2], default: &'a str) -> Cow<'a, str> {
    keys.into_iter()
        .find(|k| truthy(&fields[*k]))
        .map_or(Cow::Borrowed(default), |key| text(&fields[key]))
}

fn reserved(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets()[0] >= 240,
        IpAddr::V6(v6) => {
            matches!(v6.segments()[0], 0..=0x1fff | 0x4000..=0xfbff | 0xfe00..=0xfe7f)
        }
    }
}

fn describe(
    target: &str,
    entry: &Value,
    iface: Option<&String>,
    site: Option<&Site>,
) -> (String, String) {
    let generic = |comment: &str| (comment.to_owned(), "address type".to_owned());
    let Ok(addr) = target.parse::<IpAddr>() else {
        if names(&entry["wan_domain"]).any(|n| n == target) {
            return ("Публичное DNS-имя (WAN)".into(), "wan_domain".into());
        }
        if let Some(s) = site
            && s.domains.iter().any(|name| name == target)
        {
            return (
                "Публичное DNS-имя (WAN)".into(),
                format!("sites/{}/wan_domain", s.key),
            );
        }
        return generic(if target.contains('.') {
            "DNS-имя узла"
        } else {
            "Локальное DNS-имя узла"
        });
    };
    if addr.to_canonical().is_multicast() {
        return generic("Групповой IP-адрес (multicast)");
    }
    if special(addr) || reserved(addr) {
        return generic("IP-адрес специального назначения");
    }
    if let Some(name) = iface {
        let fields = &entry["interfaces"][name];
        let role = purpose(fields, ["role", "type"], "Сетевой интерфейс");
        let kind = match role.to_lowercase().as_str() {
            "ethernet" if global(addr) => {
                if addr.is_ipv4() {
                    "Публичный IPv4"
                } else {
                    "Публичный IPv6"
                }
            }
            "bridge" => "Локальная сеть (bridge)",
            "wireguard" => "WireGuard",
            _ => &role,
        };
        return (join(&[kind, name]), format!("interfaces/{name}"));
    }
    for (i, vpn) in values(&entry["vpn"]).iter().enumerate() {
        if ip_fields(vpn).any(|(_, a)| a == target) {
            let kind = purpose(vpn, ["type", "protocol"], "VPN");
            return (join(&[&kind, "адрес VPN-клиента"]), format!("vpn/{i}"));
        }
    }
    if let Some(s) = site {
        let label = |key: &str| {
            s.fields
                .get(key)
                .filter(|v| !v.is_null())
                .map(text)
                .unwrap_or_default()
        };
        let provider = label("wan_provider");
        let name = label("name");
        if s.gateway.as_deref() == Some(target) {
            return (
                join(&["Шлюз провайдера", &provider, &name]),
                format!("sites/{}/wan_gateway", s.key),
            );
        }
        if s.wan.as_deref() == Some(target) {
            return (
                join(&["WAN", &provider, &name]),
                format!("sites/{}/wan_ip", s.key),
            );
        }
        if let Some((raw, _)) = s.subnets.iter().find(|(_, net)| net.contains(&addr)) {
            let prefix = if ip(&entry["ip"]).as_deref() == Some(target) {
                "Основной адрес"
            } else {
                "Адрес сети"
            };
            return (
                join(&[prefix, &name, raw]),
                format!("sites/{}/subnets/{raw}", s.key),
            );
        }
    }
    if global(addr) {
        return generic("Публичный IP-адрес узла");
    }
    if let IpAddr::V4(v4) = addr
        && matches!(v4.octets(), [100, 64..=127, _, _])
    {
        return generic("Адрес в сети провайдера CG-NAT (не публичный)");
    }
    if ["vpn_ip", "alt_vpn_ips"]
        .into_iter()
        .flat_map(|key| values(&entry[key]))
        .filter_map(ip)
        .any(|a| a == target)
    {
        return (
            "VPN-адрес из сетевого реестра".into(),
            "vpn_ip / alt_vpn_ips".into(),
        );
    }
    if let IpAddr::V4(v4) = addr
        && v4.octets()[0] == 10
    {
        return generic("Частный адрес 10.0.0.0/8; назначение интерфейса в реестре не описано");
    }
    generic("Частный IP-адрес; назначение интерфейса в реестре не описано")
}

pub(super) fn annotate(graph: &mut Graph, matches: &Matches, sites: &Sites) -> Value {
    let mut changes = vec![];
    let mut conflicts = vec![];
    let mut ambiguous = vec![];
    for (node, &record) in graph.nodes.iter_mut().zip(&matches.selected) {
        let entry = record.map_or(&Value::Null, |r| r.fields);
        let declared = declared_site(node, record, &mut conflicts);
        let site = explicit_site(&declared, sites);
        for target in &node.addresses {
            let normalized = target_key(target);
            let inferred = target_sites(&normalized, sites);
            if inferred.len() > 1
                || (!declared.is_empty()
                    && !inferred.is_empty()
                    && site.is_none_or(|key| !inferred.contains(&key)))
            {
                conflicts.push(json!({"node_id":node.id,"address":target,"declared":declared,"inferred":inferred}));
            }
            if node
                .address_comments
                .get(target)
                .is_some_and(|s| !s.is_empty())
            {
                continue;
            }
            let key = if !declared.is_empty() {
                site
            } else if inferred.len() == 1 {
                Some(inferred[0])
            } else {
                None
            };
            let selected = key.and_then(|key| sites.get(key));
            if !node.address_channels.contains_key(target)
                && selected.is_some_and(|s| s.provider_address(&normalized))
            {
                conflicts.push(json!({"node_id":node.id,"address":target,"declared":declared,"inferred":inferred,
                    "reason":"wan_ip","review_required":true}));
            }
            let interfaces = record.map(|r| owners(&r.active, &normalized));
            if let Some(names) = interfaces.filter(|set| set.len() > 1) {
                ambiguous.push(json!({"node_id":node.id,"address":target,"review_required":true,"interfaces":names}));
                continue;
            }
            let (comment, evidence) = describe(
                &normalized,
                entry,
                interfaces.and_then(|set| set.first()),
                selected,
            );
            let comment: String = comment.chars().take(1000).collect();
            let source = if evidence == "address type" {
                "address"
            } else {
                "network"
            };
            changes.push(
                json!({"node_id":node.id,"node":node.name,"address":target,"comment":comment,
                "match":evidence,"source":source,"record":record.map(|r| &r.identity)}),
            );
            node.address_comments.insert(target.clone(), comment);
        }
    }
    json!({"conflicts":matches.conflicts,"added":changes.len(),"changes":changes,
        "site_conflicts":conflicts,"ambiguous_interfaces":ambiguous})
}
