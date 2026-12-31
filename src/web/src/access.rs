//! Previews use the existing directory and usage snapshots. The server
//! still checks authorization and usage against SQLite at write time.
use serde::{Deserialize, Serialize};
use serde_json::{Result, json};
use std::collections::{BTreeMap, HashMap};

#[derive(Deserialize, Serialize)]
pub struct Quota {
    pub maps: i64,
    pub map_limit: i64,
    pub targets: i64,
    pub target_limit: i64,
}

impl Quota {
    pub fn blocks_targets(&self, after: i64, replacing: bool) -> bool {
        after > self.target_limit && (!replacing || after > self.targets)
    }

    pub fn blocks_maps(&self, additional: i64) -> bool {
        self.maps + additional > self.map_limit
    }
}

pub(crate) fn quota(data: &[u8]) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Request {
        #[serde(flatten)]
        usage: Quota,
        #[serde(default)]
        archived_targets: BTreeMap<String, i64>,
    }
    let Request {
        usage,
        archived_targets,
    } = serde_json::from_slice(data)?;
    let blocked: BTreeMap<_, _> = archived_targets
        .into_iter()
        .map(|(id, additional)| {
            (
                id,
                usage.blocks_maps(1) || usage.blocks_targets(usage.targets + additional, false),
            )
        })
        .collect();
    serde_json::to_vec(&json!({
        "maps":(usage.map_limit-usage.maps).max(0),
        "targets":(usage.target_limit-usage.targets).max(0),
        "blocked":blocked
    }))
}

#[derive(Deserialize)]
struct Member {
    group_id: i64,
    user_id: i64,
}
#[derive(Deserialize)]
struct Grant {
    kind: String,
    principal_id: i64,
    access: String,
}
#[derive(Deserialize)]
struct Group {
    id: i64,
    name: String,
}
#[derive(Deserialize)]
struct User {
    id: i64,
    #[serde(default)]
    disabled: bool,
}

#[derive(Serialize, Default)]
struct Preview<'a> {
    disabled: bool,
    direct: Option<&'a str>,
    inherited: Vec<(&'a str, &'a str)>,
    edit: bool,
}

pub(crate) fn grants(data: &[u8]) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Directory {
        users: Vec<User>,
        groups: Vec<Group>,
        members: Vec<Member>,
        grants: Vec<Grant>,
    }
    let Directory {
        users,
        groups,
        members,
        grants,
    } = serde_json::from_slice(data)?;
    let names: HashMap<_, _> = groups.iter().map(|g| (g.id, &g.name)).collect();
    let mut by_group: HashMap<i64, Vec<i64>> = HashMap::new();
    for m in members {
        by_group.entry(m.group_id).or_default().push(m.user_id);
    }
    let mut previews: BTreeMap<_, _> = users
        .into_iter()
        .map(|user| {
            (
                user.id,
                Preview {
                    disabled: user.disabled,
                    ..Default::default()
                },
            )
        })
        .collect();
    for grant in &grants {
        let id = grant.principal_id;
        if grant.kind == "user" {
            if let Some(user) = previews.get_mut(&id) {
                user.direct = Some(&grant.access);
            }
        } else if let (Some(name), Some(ids)) = (names.get(&id), by_group.get(&id)) {
            for id in ids {
                if let Some(user) = previews.get_mut(id) {
                    user.inherited.push((name, &grant.access));
                    user.edit |= grant.access == "edit";
                }
            }
        }
    }
    serde_json::to_vec(&previews)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn archived_map_restores_are_additive_while_over_quota_edits_can_reduce_usage() -> Result<()> {
        let usage = Quota {
            maps: 4,
            map_limit: 5,
            targets: 490,
            target_limit: 500,
        };
        let mut data = json!(usage);
        data["archived_targets"] = json!({"3":10,"4":11});
        let view: Value = serde_json::from_slice(&quota(&serde_json::to_vec(&data)?)?)?;
        assert_eq!(view["blocked"], json!({"3":false,"4":true}));
        let over = Quota {
            targets: 520,
            ..usage
        };
        assert!(over.blocks_targets(510, false));
        assert!(!over.blocks_targets(510, true));
        assert!(over.blocks_targets(521, true));
        Ok(())
    }

    #[test]
    fn preview_distinguishes_direct_grants_from_membership() -> Result<()> {
        let data = json!({"users":[{"id":2},{"id":3,"disabled":true}],
            "groups":[{"id":2,"name":"Operators"}],
            "members":[{"user_id":2,"group_id":2}],
            "grants":[{"kind":"group","principal_id":2,"access":"edit"},
                      {"kind":"user","principal_id":2,"access":"view"}]});
        let view: Value = serde_json::from_slice(&grants(&serde_json::to_vec(&data)?)?)?;
        assert_eq!(
            view["2"],
            json!({"direct":"view","inherited":[["Operators","edit"]],"edit":true,"disabled":false})
        );
        assert_eq!(view["3"]["disabled"], true);
        assert_eq!(view["3"]["edit"], false);
        Ok(())
    }
}
