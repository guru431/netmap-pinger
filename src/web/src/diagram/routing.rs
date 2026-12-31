//! Group parallel inter-site links, assign a port to each endpoint and route the shortest pairs first.
use super::{CELL, Edge, ICON_HEIGHT, Pair, Point, Site, by_text};
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::HashMap;

mod grid;
use grid::Grid;

#[derive(Serialize)]
pub(super) struct Link<'a> {
    sites: [String; 2],
    edges: Vec<&'a str>,
    points: Vec<Point>,
    routing: &'static str,
    label: String,
}

#[derive(Serialize)]
pub(super) struct Bar {
    site: String,
    points: [Point; 2],
    bar: [Point; 2],
}

#[derive(Serialize)]
pub(super) struct LinkBounds {
    bounds: [f64; 4],
}

// Inter-site paths can leave the rectangle of all sites. Give Fit and Export
// one additional box without spreading every point as a JavaScript argument.
pub(super) fn bounds(links: &[Link<'_>], bars: &[Bar]) -> Vec<LinkBounds> {
    if links.is_empty() {
        return vec![];
    }
    let points = links
        .iter()
        .flat_map(|link| link.points.iter().copied())
        .chain(
            bars.iter()
                .flat_map(|bar| bar.points.into_iter().chain(bar.bar)),
        );
    vec![LinkBounds {
        bounds: crate::geometry::bounds(points),
    }]
}

#[derive(Clone, Copy, Default)]
struct Port {
    column: i32,
    row: i32,
    side: i32,
}

impl Port {
    fn point(self) -> Point {
        [self.column as f64 * CELL, self.row as f64 * CELL]
    }
}

fn floor(value: f64) -> i32 {
    (value / CELL).floor() as i32
}
fn ceil(value: f64) -> i32 {
    (value / CELL).ceil() as i32
}

fn ports(sites: &[Site], pairs: &[Pair]) -> (Vec<[Port; 2]>, Vec<Bar>) {
    let mut ends = vec![[Port::default(); 2]; pairs.len()];
    let mut by_site = IndexMap::<usize, Vec<(usize, usize)>>::new();
    for (i, pair) in pairs.iter().enumerate() {
        let [a, b] = pair.sites;
        by_site.entry(a).or_default().push((i, b));
        by_site.entry(b).or_default().push((i, a));
    }

    let mut bars = Vec::new();
    let centre = |i: usize| sites[i].x + sites[i].width / 2.;
    for (i, mut neighbors) in by_site {
        let site = &sites[i];
        neighbors.sort_by(|&(_, a), &(_, b)| {
            centre(a)
                .total_cmp(&centre(b))
                .then_with(|| by_text(&sites[a].name, &sites[b].name))
        });
        let [root_x, root_y] = site.root();
        // Satellite ports point downwards, all other ports point up from the gateway.
        let (row, side, hub) = if site.satellite {
            (ceil(site.y + site.height + 8.), 1, site.y + site.height)
        } else {
            (floor(site.y - 8.), -1, root_y - ICON_HEIGHT / 2.)
        };
        let span = neighbors.len() as i32 - 1;
        let first = ((root_x / CELL).round() as i32 - span / 2)
            .min(floor(site.x + site.width) - span)
            .max(ceil(site.x));
        for (offset, (p, _)) in neighbors.into_iter().enumerate() {
            let end = usize::from(pairs[p].sites[1] == i);
            ends[p][end] = Port {
                column: first + offset as i32,
                row,
                side,
            };
        }
        let y = row as f64 * CELL;
        let left = first.min(floor(root_x));
        let right = (first + span).max(ceil(root_x));
        bars.push(Bar {
            site: site.name.clone(),
            points: [[root_x, hub], [root_x, y]],
            bar: [[left as f64 * CELL, y], [right as f64 * CELL, y]],
        });
    }
    (ends, bars)
}

fn label(pair: &Pair, edges: &[Edge]) -> String {
    let mut counts = HashMap::<&str, usize>::new();
    for &i in &pair.edges {
        if !edges[i].label.is_empty() {
            *counts.entry(&edges[i].label).or_default() += 1;
        }
    }
    let label = counts
        .into_iter()
        .min_by(|(a, ca), (b, cb)| cb.cmp(ca).then_with(|| by_text(a, b)))
        .map_or("", |(label, _)| label);
    if pair.edges.len() > 1 {
        format!("{label} ×{}", pair.edges.len()).trim().to_owned()
    } else {
        label.to_owned()
    }
}

fn route(grid: &mut Grid, ports: [Port; 2]) -> (Vec<Point>, &'static str) {
    if let Some(points) = grid.route(ports, true) {
        (points, "dedicated")
    } else if let Some(points) = grid.route(ports, false) {
        (points, "shared")
    } else {
        (ports.map(Port::point).to_vec(), "direct")
    }
}

pub(super) fn connect<'a>(
    sites: &[Site],
    mut pairs: Vec<Pair>,
    edges: &'a [Edge],
) -> (Vec<Link<'a>>, Vec<Bar>) {
    if pairs.is_empty() {
        return (vec![], vec![]);
    }
    // Preserve the original tie-breaker, including quotes and escapes in a site name.
    pairs.sort_by_cached_key(|pair| {
        let names = pair.sites.map(|i| sites[i].name.as_str());
        serde_json::to_string(&names)
            .unwrap()
            .encode_utf16()
            .collect::<Vec<_>>()
    });
    let (ends, bars) = ports(sites, &pairs);
    let mut order: Vec<_> = (0..pairs.len()).collect();
    order.sort_by_cached_key(|&i| {
        let [a, b] = ends[i];
        let distance = a.column.abs_diff(b.column) + a.row.abs_diff(b.row);
        let names = pairs[i]
            .sites
            .iter()
            .flat_map(|&idx| sites[idx].name.encode_utf16())
            .collect::<Vec<_>>();
        (distance, names)
    });
    let mut grid = Grid::new(sites, pairs.len());
    grid.reserve(&bars, &ends, 1);
    let mut paths: Vec<_> = order.iter().map(|&i| route(&mut grid, ends[i])).collect();
    if grid.budget > 0 && paths.iter().any(|(_, mode)| *mode != "dedicated") {
        // A longer exit can clear crowded ports. Retry inside the same total budget.
        grid.reserve(&bars, &ends, 2);
        let retry: Option<Vec<_>> = order
            .iter()
            .map(|&i| grid.route(ends[i], true).map(|p| (p, "dedicated")))
            .collect();
        if let Some(retry) = retry {
            paths = retry;
        }
    }
    let links = order
        .into_iter()
        .zip(paths)
        .map(|(i, (points, routing))| {
            let pair = &pairs[i];
            Link {
                sites: pair.sites.map(|s| sites[s].name.clone()),
                label: label(pair, edges),
                edges: pair
                    .edges
                    .iter()
                    .map(|&idx| edges[idx].id.as_str())
                    .collect(),
                points,
                routing,
            }
        })
        .collect();
    (links, bars)
}
