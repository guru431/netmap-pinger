//! Build search text once per revision. Only short status rows cross the
//! browser boundary on subsequent measurements.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Result, json};
use std::collections::HashMap;

#[derive(Deserialize)]
struct Node {
    id: String,
    name: String,
    kind: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    site: String,
    addresses: Vec<String>,
    #[serde(default)]
    address_comments: IndexMap<String, String>,
}

fn icon(kind: &str) -> &'static str {
    let kind = kind.to_lowercase();
    let matches = |words: &[&str]| words.iter().any(|&word| kind.contains(word));
    if kind.contains("print") {
        "printer"
    } else if kind.contains("camera") {
        "camera"
    } else if matches(&["phone", "pda"]) {
        "phone"
    } else if matches(&["router", "switch", "hub", "modem", "bridge", "multiplex"]) {
        "router"
    } else if matches(&["internet", "city", "town", "satellite"]) || kind.ends_with("network") {
        "globe"
    } else if matches(&["server", "mainframe"]) {
        "server"
    } else {
        "computer"
    }
}

pub(crate) fn index(data: &[u8]) -> Result<Vec<u8>> {
    let (nodes, idna): (Vec<Node>, HashMap<String, String>) = serde_json::from_slice(data)?;
    let mut names = HashMap::new();
    for n in &nodes {
        *names.entry(&n.name).or_insert(0) += 1;
    }
    let mut result = json!({});
    for n in &nodes {
        let choice = if names[&n.name] == 1 {
            n.name.clone()
        } else {
            [
                n.name.as_str(),
                &n.site,
                n.addresses.first().map_or("", String::as_str),
                &n.id,
            ]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
        };
        let mut text = format!("{} {} {} {}", n.name, n.kind, n.notes, n.site);
        for address in &n.addresses {
            text.push(' ');
            if let Some(decoded) = idna.get(address) {
                text.push_str(decoded);
                text.push_str(" · ");
            }
            text.push_str(address);
        }
        for comment in n.address_comments.values() {
            text.push(' ');
            text.push_str(comment);
        }
        result[&n.id] = json!({"icon":icon(&n.kind),"choice":choice,"text":text.to_lowercase()});
    }
    serde_json::to_vec(&result)
}

#[derive(Deserialize)]
struct Sample(String, String, bool, String);

#[derive(Default, Serialize)]
struct Site<'a> {
    ids: Vec<&'a str>,
    counts: IndexMap<&'a str, usize>,
    status: &'a str,
}

pub(crate) fn summary(data: &[u8]) -> Result<Vec<u8>> {
    let (online, samples): (bool, Vec<Sample>) = serde_json::from_slice(data)?;
    let mut sites: IndexMap<&str, Site> = IndexMap::new();
    let mut counts = IndexMap::new();
    let mut nodes = json!({});
    for Sample(id, site, optional, status) in &samples {
        let raw = if !online && matches!(status.as_str(), "up" | "partial" | "down") {
            "stale"
        } else {
            status.as_str()
        };
        let visual = if *optional && raw != "up" {
            "optional"
        } else {
            raw
        };
        // Optional outages have their own filter. Errors and stale samples
        // still count in the corresponding data-quality indicators.
        let category = if matches!(raw, "down" | "partial") {
            visual
        } else {
            raw
        };
        *counts.entry(category).or_insert(0usize) += 1;
        let mut filters = vec![category];
        match raw {
            "down" => filters.push("down-all"),
            "partial" => filters.push("partial-all"),
            _ => {}
        }
        if *optional {
            if category != "optional" {
                filters.push("optional");
            }
        } else if matches!(raw, "partial" | "down" | "error" | "stale") {
            filters.push("problem");
        }
        nodes[id] = json!({"raw":raw,"visual":visual,"filters":filters});
        let group = sites.entry(site).or_default();
        group.ids.push(id);
        *group.counts.entry(visual).or_default() += 1;
    }
    for site in sites.values_mut() {
        site.status = [
            "down",
            "error",
            "partial",
            "stale",
            "unknown",
            "up",
            "optional",
            "paused",
            "unmonitored",
        ]
        .into_iter()
        .find(|&state| site.counts.contains_key(state))
        .unwrap_or("unknown");
    }
    serde_json::to_vec(&json!({"nodes":nodes,"sites":sites,"counts":counts}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn search_includes_aliases_and_disambiguates_identical_names() -> Result<()> {
        let request = json!([[{"id":"__proto__","name":"GW","kind":"Router","site":"A","addresses":["xn--e1afmkfd.xn--p1ai"]},
            {"id":"b","name":"GW","kind":"Server","addresses":[]}],{"xn--e1afmkfd.xn--p1ai":"пример.рф"}]);
        let result: Value = serde_json::from_slice(&index(&serde_json::to_vec(&request)?)?)?;
        assert_eq!(result["b"]["choice"], "GW · b");
        let a = &result["__proto__"];
        assert_eq!(a["icon"], "router");
        assert!(
            a["text"]
                .as_str()
                .unwrap()
                .contains("пример.рф · xn--e1afmkfd.xn--p1ai")
        );
        Ok(())
    }

    #[test]
    fn optional_outages_do_not_hide_stale_data_or_other_site_problems() -> Result<()> {
        let samples = json!([
            ["one", "", true, "down"],
            ["two", "", false, "partial"],
            ["three", "", true, "error"]
        ]);
        let calculate = |online| -> Result<Value> {
            serde_json::from_slice(&summary(&serde_json::to_vec(&(online, &samples))?)?)
        };
        let result = calculate(true)?;
        assert_eq!(result["sites"][""]["status"], "partial");
        assert_eq!(
            result["nodes"]["one"]["filters"],
            json!(["optional", "down-all"])
        );
        assert_eq!(
            result["counts"],
            json!({"optional":1,"partial":1,"error":1})
        );
        let offline = calculate(false)?;
        assert_eq!(offline["counts"]["stale"], 2);
        assert_eq!(
            offline["nodes"]["two"]["filters"],
            json!(["stale", "problem"])
        );
        Ok(())
    }
}
