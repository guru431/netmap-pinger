//! Automatic layout uses only text metrics and graph structure. Saved map coordinates never enter it.
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;

mod labels;
mod routing;
mod sites;
mod tree;

const ICON_WIDTH: f64 = 60.;
const ICON_HEIGHT: f64 = 47.;
const CELL: f64 = 10.;
type Point = [f64; 2];

// Preserve JavaScript's ordinal UTF-16 ordering for identifiers and site names.
fn by_text(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

// Both passes visit devices in the same order. Summing a fractional font scale in a
// different order can break a tie between two site heights during skyline packing.
fn groups<'a>(keys: impl Iterator<Item = (&'a str, &'a str)>) -> IndexMap<&'a str, Vec<usize>> {
    let mut sorted: Vec<_> = keys.enumerate().collect();
    sorted.sort_by(|(_, (a, _)), (_, (b, _))| by_text(a, b));
    let mut sites = IndexMap::<_, Vec<usize>>::new();
    for (i, (_, site)) in sorted {
        sites.entry(site).or_default().push(i);
    }
    sites
}

pub(crate) fn metrics(input: &[u8]) -> serde_json::Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Request {
        nodes: Vec<labels::Measure>,
        font: f64,
        multisite: bool,
    }

    let request: Request = serde_json::from_slice(input)?;
    let order: Vec<_> = if request.multisite {
        groups(
            request
                .nodes
                .iter()
                .map(|n| (n.id.as_str(), n.site.as_str())),
        )
        .into_values()
        .flatten()
        .collect()
    } else {
        Vec::new()
    };
    let labels: Vec<_> = request
        .nodes
        .into_iter()
        .map(|n| n.labels(request.font))
        .collect();
    // The browser has to measure the site captions at their actual font size.
    let scale = if request.multisite {
        let footprint: f64 = order
            .into_iter()
            .map(|i| {
                let [l, t, r, b] = labels[i].bounds;
                (r - l) * (b - t)
            })
            .sum();
        (footprint.sqrt() / 700.).clamp(1., 4.)
    } else {
        0.
    };
    serde_json::to_vec(&(labels, scale))
}

#[derive(Deserialize)]
struct Node {
    id: String,
    site: String,
    order: usize,
    rank: u8,
    bounds: [f64; 4],
}

#[derive(Deserialize)]
struct Edge {
    id: String,
    from_id: Option<String>,
    to_id: Option<String>,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
struct Request {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    captions: HashMap<String, f64>,
    font: f64,
    scale: f64,
    aspect: f64,
}

#[derive(Default)]
struct Site {
    name: String,
    nodes: Vec<(usize, Point)>,
    wires: Vec<(usize, Vec<Point>)>,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    caption_x: f64,
    caption_width: f64,
    ports: usize,
    satellite: bool,
}

impl Site {
    fn root(&self) -> Point {
        let [x, y] = self.nodes[0].1;
        [self.x + x, self.y + y]
    }
}

struct Pair {
    sites: [usize; 2],
    edges: Vec<usize>,
}

// Greedy rows are shared by children, independent trees and the satellite band.
struct Row {
    items: Vec<usize>,
    width: f64,
    height: f64,
}

fn rows(
    items: &[usize],
    size: impl Fn(usize) -> Point,
    gap: f64,
    aspect: f64,
    min_width: f64,
) -> Vec<Row> {
    let mut limit = min_width;
    let mut area = 0.;
    for &id in items {
        let [w, h] = size(id);
        limit = limit.max(w);
        area += (w + gap) * (h + gap);
    }
    limit = limit.max((area * aspect).sqrt());
    let mut result: Vec<Row> = Vec::new();
    for &id in items {
        let [w, h] = size(id);
        if let Some(row) = result.last_mut()
            && row.width + gap + w <= limit
        {
            row.items.push(id);
            row.width += gap + w;
            row.height = row.height.max(h);
        } else {
            result.push(Row {
                items: vec![id],
                width: w,
                height: h,
            });
        }
    }
    result
}

#[derive(Serialize)]
struct Caption {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    scale: f64,
}

#[derive(Serialize)]
struct Group {
    name: String,
    bounds: [f64; 4],
    caption: Caption,
}

#[derive(Serialize)]
struct Position {
    x: f64,
    y: f64,
    bounds: [f64; 4],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Layout<'a> {
    positions: Vec<(usize, Position)>,
    routes: Vec<(&'a str, Vec<Point>)>,
    sites: Vec<Group>,
    site_links: Vec<routing::Link<'a>>,
    site_bars: Vec<routing::Bar>,
    link_bounds: Vec<routing::LinkBounds>,
}

pub(crate) fn layout(input: &[u8]) -> serde_json::Result<Vec<u8>> {
    let request: Request = serde_json::from_slice(input)?;
    let height = 30. * request.font * request.scale;
    let (mut sites, pairs) = tree::build(&request, height);
    sites::arrange(&mut sites, &pairs, request.aspect);
    let (site_links, site_bars) = routing::connect(&sites, pairs, &request.edges);
    let mut layout = Layout {
        positions: Vec::with_capacity(request.nodes.len()),
        routes: Vec::new(),
        sites: Vec::new(),
        link_bounds: routing::bounds(&site_links, &site_bars),
        site_links,
        site_bars,
    };
    for block in sites {
        for (i, [px, py]) in block.nodes {
            let (x, y) = (px + block.x, py + block.y);
            let [l, t, r, b] = request.nodes[i].bounds;
            layout.positions.push((
                i,
                Position {
                    x,
                    y,
                    bounds: [l + x, t + y, r + x, b + y],
                },
            ));
        }
        for (edge, mut points) in block.wires {
            for [x, y] in &mut points {
                *x += block.x;
                *y += block.y;
            }
            layout.routes.push((&request.edges[edge].id, points));
        }
        if request.scale > 0. {
            layout.sites.push(Group {
                name: block.name,
                bounds: [
                    block.x,
                    block.y,
                    block.x + block.width,
                    block.y + block.height,
                ],
                caption: Caption {
                    x: block.x + block.caption_x,
                    y: block.y,
                    width: block.caption_width,
                    height,
                    scale: request.scale,
                },
            });
        }
    }
    layout.sites.sort_by(|a, b| {
        a.bounds[1]
            .total_cmp(&b.bounds[1])
            .then_with(|| a.bounds[0].total_cmp(&b.bounds[0]))
    });
    serde_json::to_vec(&layout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn fractional_caption_scale_is_independent_of_input_order() -> serde_json::Result<()> {
        let mut nodes =
            [("a", "Core", 40), ("b", "Core", 42), ("c", "Main", 45)].map(|(id, site, count)| {
                json!({
                    "id":id, "site":site, "kind":"Hub", "name":8,
                    "addresses":vec![json!(["test",null,157,0]);count]
                })
            });
        let scale = |nodes: &[Value]| -> serde_json::Result<f64> {
            let data = json!({"font":1.3, "multisite":true, "nodes":nodes});
            let (_, scale): (Value, f64) =
                serde_json::from_slice(&metrics(&serde_json::to_vec(&data)?)?)?;
            Ok(scale)
        };
        let expected = scale(&nodes)?;
        assert!(expected > 1.);
        nodes.reverse();
        assert_eq!(scale(&nodes)?, expected);
        Ok(())
    }

    #[test]
    fn gateway_tree_and_parallel_links_match_browser_coordinates() -> serde_json::Result<()> {
        // The gateway outranks the local router. Free lines and the third side of a
        // triangle are left to the SVG renderer. Each text character is six pixels here.
        let names = ["Hub", "Cloud", "Switch", "Router"];
        let measures = names.map(|kind| {
            json!({
                "id":kind,"site":if kind=="Cloud" {"Satellite"} else {"Core"},
                "kind":kind,"name":kind.len()*6,"addresses":[]
            })
        });
        let data = json!({"font":1,"multisite":true,"nodes":measures});
        let (labels, scale): (Vec<Value>, f64) =
            serde_json::from_slice(&metrics(&serde_json::to_vec(&data)?)?)?;
        let nodes: Vec<_> = labels
            .iter()
            .enumerate()
            .map(|(i, l)| {
                json!({
                    "id":format!("n{i}"),"site":if i==1 {"Satellite"} else {"Core"},
                    "order":i,"rank":l["rank"],"bounds":l["bounds"]
                })
            })
            .collect();
        let data = json!({
            "font":1,"aspect":1.6,"scale":scale,"nodes":nodes,"captions":{"Core":24,"Satellite":54},
            "edges":[
                {"id":"e0","from_id":"n0","to_id":"n1","label":"WAN"},
                {"id":"e1","from_id":"n1","to_id":"n0","label":"LAN"},
                {"id":"e2","from_id":"n0","to_id":"n2"},
                {"id":"e3","from_id":"n0","to_id":"n3"},
                {"id":"e4","from_id":"n2","to_id":"n3"},
                {"id":"free","from_id":null,"to_id":null}
            ]
        });
        let result: Value = serde_json::from_slice(&layout(&serde_json::to_vec(&data)?)?)?;
        assert_eq!(
            result["positions"][0],
            json!([0,{"x":133.,"y":255.5,"bounds":[97.,228.,169.,300.]}])
        );
        assert_eq!(result["routes"].as_array().unwrap().len(), 2);
        assert_eq!(
            result["routes"][0],
            json!([
                "e3",
                [
                    [103., 255.5],
                    [38., 255.5],
                    [38., 316.],
                    [86., 316.],
                    [86., 334.]
                ]
            ])
        );
        assert_eq!(
            result["siteLinks"],
            json!([{
                "sites":["Core","Satellite"],"label":"LAN ×2","edges":["e0","e1"],"routing":"dedicated",
                "points":[[130.,190.],[130.,170.],[100.,170.],[100.,150.]]
            }])
        );
        assert_eq!(
            result["linkBounds"],
            json!([{"bounds":[100.,134.,140.,232.]}])
        );
        Ok(())
    }

    #[test]
    fn deep_branching_tail_and_folded_chain_keep_all_bindings() {
        let count = 2048;
        let request = Request {
            nodes: (0..count)
                .map(|i| Node {
                    id: i.to_string(),
                    site: String::new(),
                    order: i,
                    rank: if i == 0 { 0 } else { 1 },
                    bounds: [-36., -27.5, 36., 44.5],
                })
                .collect(),
            edges: (1..count)
                .map(|i| Edge {
                    id: i.to_string(),
                    from_id: Some((if i > 16 && i % 2 == 0 { i - 2 } else { i - 1 }).to_string()),
                    to_id: Some(i.to_string()),
                    label: String::new(),
                })
                .collect(),
            font: 1.,
            scale: 0.,
            aspect: 1.6,
            captions: HashMap::new(),
        };
        let (sites, _) = tree::build(&request, 0.);
        let site = &sites[0];
        let mut nodes: Vec<_> = site.nodes.iter().map(|(i, _)| *i).collect();
        let mut wires: Vec<_> = site.wires.iter().map(|(i, _)| *i).collect();
        nodes.sort_unstable();
        wires.sort_unstable();
        assert!(nodes.into_iter().eq(0..count));
        assert!(wires.into_iter().eq(0..count - 1));
    }
}
