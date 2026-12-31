//! A page keeps one validated Watch index. A refresh must not replace it on error.
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::{Result, json};
use std::{cell::RefCell, collections::HashMap};

thread_local! {
    static INDEX: RefCell<Option<Navigation>> = const { RefCell::new(None) };
}

#[derive(Deserialize, PartialEq)]
struct Navigation {
    version: f64,
    identities: HashMap<String, Vec<String>>,
    objects: HashMap<String, Vec<Episode>>,
}

#[derive(Deserialize, PartialEq)]
struct Episode {
    url: String,
    day: String,
    start: f64,
    // An open episode requires an explicit null. A missing field is invalid.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    end: Option<f64>,
    sources: Option<Vec<String>>,
    source: Option<String>,
    observed_from: Option<f64>,
    observed_until: Option<f64>,
}

#[derive(Deserialize)]
struct Window {
    since: f64,
    until: f64,
}

impl Episode {
    fn valid(&self, version: f64) -> bool {
        if version == 1. {
            return self.end.is_some() && self.sources.is_some();
        }
        self.source.is_some()
            && self.end.is_none_or(|end| end >= self.start)
            && matches!((self.observed_from, self.observed_until), (Some(a), Some(b)) if a < b)
    }

    fn overlaps(&self, window: &Window) -> bool {
        let (Some(from), Some(until)) = (self.observed_from, self.observed_until) else {
            return false;
        };
        let start = self.start.max(from);
        let end = self.end.unwrap_or(until).min(until);
        (start < end && start < window.until && end > window.since)
            || (self.end == Some(self.start)
                && (from..until).contains(&self.start)
                && (window.since..window.until).contains(&self.start))
    }
}

fn report_url(url: &str) -> bool {
    let Some((date, key)) = url
        .strip_prefix("/watch/")
        .and_then(|s| s.split_once(".html#object-"))
    else {
        return false;
    };
    date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
        && key.len() == 16
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(crate) fn load(input: &[u8]) -> Result<Vec<u8>> {
    let mut next: Navigation =
        serde_json::from_slice(input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input))?;
    let version = next.version;
    if !matches!(version, 1. | 2.) {
        return Err(serde::de::Error::custom("Watch index version"));
    }
    for rows in next.objects.values_mut() {
        if !rows.iter().all(|row| row.valid(version)) {
            return Err(serde::de::Error::custom("Watch episode structure"));
        }
        rows.retain(|row| report_url(&row.url));
    }
    let changed = INDEX.with_borrow_mut(|current| {
        if current.as_ref() == Some(&next) {
            return false;
        }
        *current = Some(next);
        true
    });
    serde_json::to_vec(&json!({"version":version,"changed":changed}))
}

pub(crate) fn clear(_: &[u8]) -> Result<Vec<u8>> {
    INDEX.set(None);
    serde_json::to_vec(&())
}

fn with_index(f: impl FnOnce(&Navigation) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    INDEX.with_borrow(|index| match index {
        Some(index) => f(index),
        None => Err(serde::de::Error::custom("Watch index unavailable")),
    })
}

#[derive(Serialize)]
struct Report<'a> {
    day: &'a str,
    url: &'a str,
    sources: Vec<&'a str>,
}

impl Navigation {
    fn identity(&self, addresses: &[String]) -> (Option<&str>, IndexSet<&str>) {
        let mut owners = IndexSet::new();
        let mut ambiguous = false;
        for address in addresses {
            if let Some(matches) = self.identities.get(&address.to_lowercase()) {
                ambiguous |= matches.len() > 1;
                owners.extend(matches.iter().map(String::as_str));
            }
        }
        let canonical = owners
            .first()
            .copied()
            .filter(|name| !name.is_empty() && !ambiguous && owners.len() == 1);
        (canonical, owners)
    }

    fn reports(&self, canonical: &str, window: Option<&Window>) -> Vec<Report<'_>> {
        let mut issues = IndexMap::new();
        for row in self.objects.get(canonical).into_iter().flatten() {
            if window.is_some_and(|w| self.version == 1. || !row.overlaps(w)) {
                continue;
            }
            let report = issues.entry(&row.url).or_insert_with(|| Report {
                day: &row.day,
                url: &row.url,
                sources: vec![],
            });
            if let Some(sources) = &row.sources {
                report.sources.extend(sources.iter().map(String::as_str));
            } else if let Some(source) = &row.source {
                report.sources.push(source);
            }
        }
        issues
            .into_values()
            .map(|mut report| {
                // Match the source order previously shown by JavaScript Array.sort().
                report
                    .sources
                    .sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                report.sources.dedup();
                report
            })
            .collect()
    }
}

pub(crate) fn links(input: &[u8]) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Query {
        addresses: Vec<String>,
        window: Option<Window>,
    }
    #[derive(Serialize)]
    struct Links<'a> {
        canonical: Option<&'a str>,
        owners: Vec<&'a str>,
        rows: Vec<Report<'a>>,
    }
    let query: Query = serde_json::from_slice(input)?;
    with_index(|index| {
        let (canonical, owners) = index.identity(&query.addresses);
        let rows = canonical
            .map(|name| index.reports(name, query.window.as_ref()))
            .unwrap_or_default();
        serde_json::to_vec(&Links {
            canonical,
            owners: owners.into_iter().collect(),
            rows,
        })
    })
}

#[derive(Serialize)]
struct Participant<'a> {
    index: usize,
    // None selects a node directly. Shared addresses need an explicit choice
    // unless another address on this node independently confirms the match.
    proof: Option<Vec<&'a str>>,
}

#[derive(Serialize)]
struct Incident<'a> {
    since: f64,
    until: f64,
    participants: Vec<Participant<'a>>,
    missing: Vec<&'a str>,
    ambiguous: Vec<usize>,
    shared: Vec<(&'a str, Vec<usize>)>,
}

pub(crate) fn incident(input: &[u8]) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Query {
        nodes: Vec<Vec<String>>,
        wanted: Vec<String>,
        since: Option<f64>,
        until: Option<f64>,
    }
    let query: Query = serde_json::from_slice(input)?;
    let (Some(since), Some(until)) = (query.since, query.until) else {
        return serde_json::to_vec(&());
    };
    let wanted: IndexSet<_> = query.wanted.iter().map(String::as_str).collect();
    if wanted.len() > 200 || since >= until || since.abs().max(until.abs()) > 8.63e12 {
        return serde_json::to_vec(&());
    }
    with_index(|index| {
        let mut matched = IndexSet::new();
        let mut participants = Vec::new();
        let mut ambiguous = Vec::new();
        let mut owners: IndexMap<&str, Vec<usize>> = IndexMap::new();
        for (i, addresses) in query.nodes.iter().enumerate() {
            let (canonical, names) = index.identity(addresses);
            if let Some(name) = canonical.filter(|name| wanted.contains(name)) {
                participants.push(Participant {
                    index: i,
                    proof: None,
                });
                matched.insert(name);
            } else if names.iter().any(|name| wanted.contains(name)) {
                ambiguous.push(i);
            }
            for ip in addresses {
                if index
                    .identities
                    .get(ip)
                    .is_some_and(|names| names.iter().any(|name| wanted.contains(name.as_str())))
                {
                    owners.entry(ip).or_default().push(i);
                }
            }
        }
        for participant in &mut participants {
            let addresses = &query.nodes[participant.index];
            if addresses
                .iter()
                .any(|ip| owners.get(ip.as_str()).is_some_and(|ids| ids.len() > 1))
            {
                participant.proof = Some(
                    addresses
                        .iter()
                        .map(String::as_str)
                        .filter(|ip| owners.get(ip).is_some_and(|ids| ids.len() == 1))
                        .collect(),
                );
            }
        }
        let missing = wanted
            .into_iter()
            .filter(|name| !matched.contains(name))
            .collect();
        let shared = owners
            .into_iter()
            .filter(|(_, ids)| ids.len() > 1)
            .collect();
        serde_json::to_vec(&Incident {
            since,
            until,
            participants,
            missing,
            ambiguous,
            shared,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const URL: &str = "/watch/2026-11-15.html#object-0123456789abcdef";

    fn call(name: &str, data: Value) -> Result<Value> {
        let response = crate::compute(name, &serde_json::to_vec(&data)?)?;
        serde_json::from_slice(&response)
    }

    #[test]
    fn malformed_refresh_keeps_the_last_index_until_reset() -> Result<()> {
        let index = json!({
            "version":2, "identities":{"host":["router"]},
            "objects":{"router":[{
                "day":"15", "url":URL, "start":1, "end":null,
                "source":"mail", "observed_from":0, "observed_until":2
            }]}
        });
        assert_eq!(call("watch-load", index.clone())?["changed"], true);
        assert_eq!(call("watch-load", index.clone())?["changed"], false);
        for field in ["end", "start", "observed_from", "observed_until", "source"] {
            let mut invalid = index.clone();
            invalid["objects"]["router"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(call("watch-load", invalid).is_err(), "{field}");
        }
        for (field, value) in [
            ("end", json!(0)),
            ("observed_from", json!(2)),
            ("source", json!(true)),
        ] {
            let mut invalid = index.clone();
            invalid["objects"]["router"][0][field] = value;
            assert!(call("watch-load", invalid).is_err(), "{field}");
        }
        for (field, value) in [
            ("version", json!(3)),
            ("identities", json!({"host":[null]})),
            ("objects", json!({"router":{}})),
        ] {
            let mut invalid = index.clone();
            invalid[field] = value;
            assert!(call("watch-load", invalid).is_err(), "{field}");
        }
        let query = json!({"addresses":["HOST"]});
        assert_eq!(call("watch-links", query.clone())?["rows"][0]["url"], URL);
        call("watch-clear", Value::Null)?;
        assert!(call("watch-links", query).is_err());
        Ok(())
    }

    #[test]
    fn old_reports_filter_urls_and_group_sources_only_outside_incidents() -> Result<()> {
        let row = |url: &str, day, sources: &[&str]| json!({"url":url,"day":day,"start":1,"end":2,"sources":sources});
        let next = "/watch/2026-11-16.html#object-0000000000000000";
        call(
            "watch-load",
            json!({
                "version":1,"identities":{"host":["__proto__"]},
                "objects":{"__proto__":[row("javascript:invalid","x",&["x"]), row(URL,"15",&["z","a"]),
                   row(next,"16",&[]), row(URL,"ignored",&["b","a"]), row(&format!("{URL}0"),"x",&[]),
                   row(&URL.to_uppercase(),"x",&[])]}
            }),
        )?;
        let rows = call("watch-links", json!({"addresses":["host"]}))?;
        assert_eq!(
            rows["rows"],
            json!([
                {"day":"15","url":URL,"sources":["a","b","z"]},
                {"day":"16","url":next,"sources":[]}
            ])
        );
        let query = json!({"addresses":["host"],"window":{"since":0,"until":10}});
        assert_eq!(call("watch-links", query)?["rows"], json!([]));
        Ok(())
    }

    #[test]
    fn windows_clip_open_episodes_and_include_instants_at_the_left_edge() -> Result<()> {
        let row = |source: &str, start: i32, end: Option<i32>| {
            json!({
                "url":URL,"day":"15","source":source,"start":start,"end":end,
                "observed_from":10,"observed_until":30
            })
        };
        call(
            "watch-load",
            json!({
                "version":2,"identities":{"host":["router"]},
                "objects":{"router":[row("closed",0,Some(15)),row("instant",15,Some(15)),
                  row("open",20,None),row("outside",30,Some(30))]}
            }),
        )?;
        for (since, until, expected) in [
            (0, 10, None),
            (10, 15, Some("closed")),
            (15, 16, Some("instant")),
            (16, 20, None),
            (20, 30, Some("open")),
            (30, 40, None),
        ] {
            let query = json!({"addresses":["host"],"window":{"since":since,"until":until}});
            let rows = call("watch-links", query)?;
            assert_eq!(rows["rows"][0]["sources"][0], json!(expected), "{since}");
        }
        Ok(())
    }

    #[test]
    fn incident_distinguishes_shared_addresses_ambiguity_and_independent_proof() -> Result<()> {
        call(
            "watch-load",
            json!({
                "version":2,"objects":{},"identities":{
                    "shared":["a"],"proof":["a"],"multi":["a","b"],"duplicate":["a","a"],"host":["c"]
                }
            }),
        )?;
        let mut query = json!({"wanted":["b","c","a","b","unknown"],"since":0,"until":10,
            "nodes":[["shared"],["proof","shared"],["multi"],["shared","host"],["duplicate"],["HOST"]]});
        let incident = call("watch-incident", query.clone())?;
        assert_eq!(incident["missing"], json!(["b", "unknown"]));
        assert_eq!(incident["ambiguous"], json!([2, 3, 4]));
        assert_eq!(incident["shared"], json!([["shared", [0, 1, 3]]]));
        assert_eq!(
            incident["participants"],
            json!([
                {"index":0,"proof":[]},{"index":1,"proof":["proof"]},{"index":5,"proof":null}
            ])
        );
        query["wanted"] = json!(vec!["a"; 201]);
        assert!(!call("watch-incident", query.clone())?.is_null());
        query["wanted"] = json!((0..201).map(|i| i.to_string()).collect::<Vec<_>>());
        assert!(call("watch-incident", query.clone())?.is_null());
        query["wanted"] = json!(["a"]);
        for value in [Value::Null, json!(10), json!(-8.64e12)] {
            query["since"] = value;
            assert!(call("watch-incident", query.clone())?.is_null());
        }
        Ok(())
    }
}
