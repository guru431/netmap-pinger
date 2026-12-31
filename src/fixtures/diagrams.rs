//! Fixed synthetic cases for the editor and diagram checks. Never saved or monitored.
use indexmap::IndexMap;
use serde::Serialize;
use serde_json::{Value, json};

const KINDS: [&str; 12] = [
    "Router",
    "Switch",
    "Server",
    "WorkStation",
    "Firewall",
    "NAS",
    "Access point",
    "Cloud",
    "Network printer",
    "Camera",
    "Phone",
    "Device",
];

#[derive(Serialize)]
pub(super) struct Cases {
    base: Value,
    dense: Value,
    mesh: Value,
    performance: Value,
    families: Vec<Family>,
}

pub(super) fn cases() -> Cases {
    let base = editor();
    Cases {
        dense: dense(base.clone()),
        base,
        mesh: mesh(),
        performance: performance(),
        families: families(),
    }
}

fn editor() -> Value {
    let nodes = [
        ("a", "Server", 100, 100, vec!["192.0.2.1", "router.example"]),
        ("b", "Router", 260, 100, vec!["192.0.2.2"]),
        ("c", "Switch", 550, 240, vec!["192.0.2.3", "192.0.2.4"]),
        ("d", "Firewall", 100, 400, vec!["192.0.2.5"]),
    ].map(|(id,kind,x,y,addresses)| {
        let first = id=="a";
        json!({
            "id":id,"name":id,"kind":kind,"x":x,"y":y,"addresses":addresses,
            "notes":if first {"Template notes"} else {""},
            "enabled":!first,"allow_offline":first,"site":if first {"Site B"} else {""},
            "address_comments":if first {json!({"192.0.2.1":"LAN","router.example":"DNS\nsecondary"})} else {json!({})},
            "address_channels":if first {json!({"192.0.2.1":"lan","router.example":"wan"})} else {json!({})}
        })
    });
    json!({
        "revision":1,"name":"Layout test","source":"","import_notes":[],
        "settings":{"interval":15,"timeout":1,"concurrency":32,"netwatch_recipient":"alerts@example.org","netwatch_minutes":10},
        "nodes":nodes, "edges":[
            {"id":"internal","from_id":"a","to_id":"b","points":[[98,119],[180,50],[263,121]],"label":"","color":"#7894a5"},
            {"id":"external","from_id":"b","to_id":"c","points":[[257,118],[420,120],[552,262]],"label":"","color":"#7894a5"},
            {"id":"free","from_id":null,"to_id":null,"points":[[440,350],[500,400]],"label":"","color":"#7894a5"},
            {"id":"partial-from","from_id":"c","to_id":null,"points":[[552,262],[578,286],[620,310]],"label":"","color":"#7894a5"},
            {"id":"partial-to","from_id":null,"to_id":"d","points":[[50,460],[98,421]],"label":"","color":"#7894a5"},
            {"id":"new","from_id":"a","to_id":"d","points":[],"label":"","color":"#7894a5"}
        ]
    })
}

// Imported coordinates deliberately overlap. Some devices have no addresses, others have ten.
fn dense(mut graph: Value) -> Value {
    let mut nodes = vec![];
    let mut edges = vec![];
    let mut roots = IndexMap::new();
    for (site, count) in [
        ("North", 1),
        ("East", 3),
        ("South", 8),
        ("West", 14),
        ("Core", 40),
        ("", 6),
    ] {
        roots.insert(site, format!("n{}", nodes.len()));
        for i in 1..=count {
            let n = nodes.len();
            let kind = KINDS[n % KINDS.len()];
            let title = if site.is_empty() { "Unlabeled" } else { site };
            let addresses: Vec<_> = (0..n % 11)
                .map(|k| {
                    if k % 3 == 2 {
                        format!("interface-{k}.device-{n}.long-site-name.example")
                    } else {
                        format!("192.0.2.{}", (n * 11 + k) % 250 + 1)
                    }
                })
                .collect();
            let channels: IndexMap<_, _> = addresses.iter().zip(["lan", "wan"]).collect();
            nodes.push(json!({
                "id":format!("n{n}"),"name":format!("{title} {kind} {i}"),"kind":kind,"site":site,
                "addresses":addresses,"notes":"","enabled":true,"allow_offline":false,
                "x":if n%2==1 {200} else {100+n%7*40},"y":if n%2==1 {170} else {100+n/7*35},
                "address_comments":{},"address_channels":channels
            }));
            if i > 1 {
                edges.push(json!({"id":format!("e{n}"),"from_id":format!("n{}",n-1),
                    "to_id":format!("n{n}"),"points":[],"label":"","color":"#7894a5"}));
            }
        }
    }
    for (&site, id) in &roots {
        if site != "Core" {
            edges.push(
                json!({"id":format!("up-{site}"),"from_id":id,"to_id":roots["Core"],
                "points":[],"label":"uplink","color":"#3b82f6"}),
            );
        }
    }
    edges.push(json!({"id":"loose","from_id":roots["North"],"to_id":null,"points":[[100,100],[140,140]],"label":"","color":"#7894a5"}));
    graph["nodes"] = Value::Array(nodes);
    graph["edges"] = Value::Array(edges);
    graph
}

fn mesh() -> Value {
    let mut nodes = vec![];
    let mut edges = vec![];
    for i in 0..16 {
        nodes.push(json!({"id":format!("m{i}"),"name":format!("Mesh {i}"),"kind":"Router","site":format!("S{i}"),
            "x":0,"y":0,"addresses":["192.0.2.1"],"address_channels":{}}));
        for j in i + 1..16 {
            edges.push(json!({"id":format!("m{i}-m{j}"),"from_id":format!("m{i}"),"to_id":format!("m{j}"),"points":[]}));
        }
    }
    json!({"nodes":nodes,"edges":edges})
}

fn performance() -> Value {
    let mut nodes = vec![];
    let mut edges = vec![];
    for i in 0..500 {
        nodes.push(json!({"id":format!("p{i}"),"name":format!("Perf node {i}"),"kind":"Server","site":format!("Site {}",i%8),
            "x":i%25*40,"y":i/25*40,"addresses":["192.0.2.1","192.0.2.2"],"address_channels":{}}));
        if i > 0 {
            edges.push(json!({"id":format!("pe{}",i-1),"from_id":format!("p{}",i-1),"to_id":format!("p{i}"),"points":[]}));
        }
    }
    json!({"nodes":nodes,"edges":edges})
}

#[derive(Serialize)]
struct Family {
    name: &'static str,
    nodes: Vec<Value>,
    edges: Vec<Value>,
    #[serde(skip)]
    seed: u32,
}

impl Family {
    // Mulberry32 with the original JavaScript seeds and draw order. The high word is
    // floor(random * count) without a conversion through floating point.
    fn pick(&mut self, count: usize) -> usize {
        self.seed = self.seed.wrapping_add(0x6d2b79f5);
        let mut t = (self.seed ^ (self.seed >> 15)).wrapping_mul(1 | self.seed);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t));
        ((u64::from(t ^ (t >> 14)) * count as u64) >> 32) as usize
    }

    fn node(&mut self, site: &str, kind: &str, count: Option<usize>) -> usize {
        let count = count.unwrap_or_else(|| self.pick(3) + 1);
        let n = self.nodes.len();
        let id = format!("{}-{n}", self.name);
        let title = if site.is_empty() { "node" } else { site };
        let addresses: Vec<_> = (0..count)
            .map(|k| {
                if k % 4 == 3 {
                    format!("if{k}.{id}.example")
                } else {
                    format!("192.0.2.{}", (n * 7 + k) % 250 + 1)
                }
            })
            .collect();
        let (x, y) = (self.pick(900), self.pick(700));
        self.nodes.push(json!({"id":id,"name":format!("{title} {kind} {n}"),"kind":kind,"site":site,"x":x,"y":y,
            "addresses":addresses,"address_channels":{},"address_comments":{},"enabled":true,"allow_offline":false,"notes":""}));
        n
    }

    fn link(&mut self, a: usize, b: usize, label: &str) {
        if a != b {
            self.edges.push(json!({"id":format!("{}-e{}",self.name,self.edges.len()),
                "from_id":self.nodes[a]["id"],"to_id":self.nodes[b]["id"],"points":[],"label":label,"color":"#7894a5"}));
        }
    }

    fn lan(&mut self, site: &str, count: usize) -> Vec<usize> {
        let router = self.node(site, "Router", Some(2));
        let mut ids = vec![router];
        for i in 1..count {
            let kind = if i < 3 {
                "Switch"
            } else {
                KINDS[2 + self.pick(KINDS.len() - 2)]
            };
            let id = self.node(site, kind, None);
            let parent = if i < 3 { router } else { ids[self.pick(3)] };
            self.link(parent, id, "");
            ids.push(id);
        }
        ids
    }
}

fn family(name: &'static str, seed: u32, build: impl FnOnce(&mut Family)) -> Family {
    let mut g = Family {
        name,
        nodes: vec![],
        edges: vec![],
        seed,
    };
    build(&mut g);
    g
}

fn families() -> Vec<Family> {
    vec![
        family("no-sites", 1, |g| {
            g.node("", "Router", None);
            for _ in 0..40 {
                let kind = KINDS[g.pick(KINDS.len())];
                let id = g.node("", kind, None);
                let from = g.pick(id);
                g.link(from, id, "");
            }
            for _ in 0..10 {
                let (a, b) = (g.pick(g.nodes.len()), g.pick(g.nodes.len()));
                g.link(a, b, "");
            }
        }),
        family("one-big-site", 2, |g| {
            g.lan("Campus", 150);
        }),
        family("long-chain", 11, |g| {
            let mut last = g.node("Campus", "Router", Some(2));
            for _ in 0..50 {
                let next = g.node("Campus", "Switch", Some(2));
                g.link(last, next, "");
                last = next;
            }
        }),
        family("detached-gateway", 12, |g| {
            g.lan("Campus", 22);
            let gateway = g.node("Campus", "Switch", Some(2));
            let satellite = g.node("Satellite", "Router", Some(2));
            g.link(gateway, satellite, "WAN");
        }),
        family("many-singles", 3, |g| {
            let hub = g.lan("Core", 10);
            let mut singles = vec![];
            for i in 0..30 {
                let id = g.node(&format!("VPS{i}"), "Internet server", Some(4));
                singles.push(id);
                g.link(id, hub[0], "OVPN");
                let peer = hub[g.pick(hub.len())];
                g.link(id, peer, "WG");
            }
            for (i, &id) in singles.iter().enumerate() {
                g.link(id, singles[(i + 7) % singles.len()], "mesh");
            }
        }),
        family("operator", 4, |g| {
            let sites = [
                ("MSK", 70),
                ("HNM", 12),
                ("SK", 10),
                ("OFFICE", 7),
                ("SI", 4),
                ("REMOTE", 2),
            ]
            .map(|(name, n)| g.lan(name, n));
            let internet = g.lan("", 6);
            for ids in &sites {
                g.link(ids[0], internet[0], "WAN");
            }
            g.link(sites[0][0], sites[1][0], "WG");
            g.link(sites[0][1], sites[2][0], "WG");
            for i in 0..14 {
                let id = g.node(&format!("VPS{i}"), "Internet server", Some(3 + i % 4));
                for _ in 0..3 {
                    let site = &sites[g.pick(sites.len())];
                    let peer = site[g.pick(site.len().min(3))];
                    g.link(id, peer, "OVPN");
                }
            }
        }),
        family("full-mesh", 5, |g| {
            let sites: Vec<_> = (0..8).map(|i| g.lan(&format!("Site {i}"), 6)).collect();
            for ids in &sites {
                g.link(ids[3], ids[4], "");
                g.link(ids[4], ids[5], "");
                g.link(ids[5], ids[3], "");
            }
            for (i, ids) in sites.iter().enumerate() {
                for peer in &sites[i + 1..] {
                    g.link(ids[0], peer[0], "VPN");
                }
            }
        }),
        family("no-links", 6, |g| {
            for i in 0..60 {
                let kind = KINDS[g.pick(KINDS.len())];
                g.node(&format!("Site {}", i % 5), kind, None);
            }
        }),
        family("long-labels", 7, |g| {
            for i in 0..24 {
                let count = g.pick(26);
                let id = g.node(
                    &format!("Branch {}", i % 3),
                    KINDS[i % KINDS.len()],
                    Some(count),
                );
                g.nodes[id]["name"] = json!(format!(
                    "a-device-with-a-really-long-name-{i}.branch.example.org"
                ));
                if i > 0 {
                    g.link(i - if i % 3 == 0 { 3 } else { 1 }, i, "");
                }
            }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_maps_and_native_mesh_routing() -> serde_json::Result<()> {
        let families = families();
        let family = |name| families.iter().find(|f| f.name == name).unwrap();
        // Check draws near both ends of a seeded run and a nested site selection.
        let first = &family("no-sites").nodes[0];
        assert_eq!((&first["x"], &first["y"]), (&json!(2), &json!(369)));
        assert_eq!(family("operator").edges[153]["to_id"], "operator-101");

        // Uniform label metrics isolate routing from platform-specific font measurements.
        let mesh = family("full-mesh");
        let nodes: Vec<_> = mesh
            .nodes
            .iter()
            .enumerate()
            .map(|(i, node)| {
                json!({
                    "id":node["id"], "site":node["site"], "order":i,
                    "rank":if node["kind"]=="Router" {0} else {1}, "bounds":[-44.,-27.5,44.,62.]
                })
            })
            .collect();
        let captions: IndexMap<_, _> = (0..8).map(|i| (format!("Site {i}"), 36)).collect();
        let input = json!({"nodes":nodes, "edges":mesh.edges, "font":1, "scale":1,"aspect":1.6,"captions":captions});
        let bytes = netmap_core::compute("diagram", &serde_json::to_vec(&input)?)?;
        let layout: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(layout["positions"].as_array().unwrap().len(), 48);
        assert_eq!(layout["routes"].as_array().unwrap().len(), 40);
        let links = layout["siteLinks"].as_array().unwrap();
        assert_eq!(links.len(), 28);
        assert!(links.iter().all(|link| link["routing"] == "dedicated"));
        Ok(())
    }
}
