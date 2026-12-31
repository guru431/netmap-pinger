//! Root each connected component at its gateway, then place children along rows of a bus.
use super::{
    CELL, ICON_HEIGHT, ICON_WIDTH, Node, Pair, Point, Request, Site, by_text, groups, rows,
};
use indexmap::IndexMap;
use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};

const GAP: f64 = 22.;
const ROW: f64 = 20.;
const BUS: f64 = 16.;
const DROP: f64 = 14.;
const TRUNK: f64 = 18.;

#[derive(Default)]
struct Vertex {
    site: usize,
    adjacent: Vec<(usize, usize)>,
    external: usize,
    seen: bool,
    edge: usize,
    children: Vec<usize>,
}

// Children keep a local offset. An iterative walk at the end adds it to each point once,
// even for a map shaped like a deep tree with a short branch at every level.
#[derive(Default)]
struct Block {
    size: Point,
    root: Point,
    offset: Point,
    count: usize,
    parts: Vec<Part>,
}

enum Part {
    Node(usize, Point),
    Wire(usize, Vec<Point>),
    Child(usize),
}

pub(super) fn build(request: &Request, caption_height: f64) -> (Vec<Site>, Vec<Pair>) {
    let nodes = &request.nodes;
    let ids: HashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    let groups = groups(nodes.iter().map(|n| (n.id.as_str(), n.site.as_str())));
    let mut vertices: Vec<_> = (0..nodes.len()).map(|_| Vertex::default()).collect();
    for (site, members) in groups.values().enumerate() {
        for &i in members {
            vertices[i].site = site;
        }
    }
    let mut pairs = IndexMap::<[usize; 2], Vec<usize>>::new();
    for (edge, item) in request.edges.iter().enumerate() {
        let find = |id: &Option<String>| id.as_deref().and_then(|id| ids.get(id).copied());
        let (Some(a), Some(b)) = (find(&item.from_id), find(&item.to_id)) else {
            continue;
        };
        if a == b {
            continue;
        }
        if vertices[a].site == vertices[b].site {
            vertices[a].adjacent.push((b, edge));
            vertices[b].adjacent.push((a, edge));
        } else {
            vertices[a].external += 1;
            vertices[b].external += 1;
            let mut key = [vertices[a].site, vertices[b].site];
            if by_text(&nodes[a].site, &nodes[b].site).is_gt() {
                key.swap(0, 1);
            }
            pairs.entry(key).or_default().push(edge);
        }
    }

    let mut blocks: Vec<_> = (0..nodes.len()).map(|_| Block::default()).collect();
    let mut sites: Vec<_> = groups
        .into_iter()
        .map(|(name, members)| {
            let roots = forest(members, nodes, &mut vertices);
            let width = if request.scale > 0. {
                request.captions.get(name).copied().unwrap_or_default() + 12.
            } else {
                0.
            };
            place(
                name,
                roots,
                nodes,
                &vertices,
                &mut blocks,
                [width, caption_height],
            )
        })
        .collect();
    let pairs = pairs
        .into_iter()
        .map(|(pair, edges)| {
            for i in pair {
                sites[i].ports += 1;
            }
            Pair { sites: pair, edges }
        })
        .collect();
    for site in &mut sites {
        site.width = site.width.max((site.ports + 1) as f64 * CELL);
    }
    (sites, pairs)
}

fn forest(mut members: Vec<usize>, nodes: &[Node], vertices: &mut [Vertex]) -> Vec<usize> {
    members.sort_by_key(|&i| {
        (
            Reverse(vertices[i].external),
            nodes[i].rank,
            Reverse(vertices[i].adjacent.len()),
        )
    });
    let mut roots = vec![];
    for start in members {
        if vertices[start].seen {
            continue;
        }
        roots.push(start);
        vertices[start].seen = true;
        let mut queue = VecDeque::from([start]);
        while let Some(i) = queue.pop_front() {
            let mut adjacent = std::mem::take(&mut vertices[i].adjacent);
            adjacent.sort_by(|&(a, _), &(b, _)| {
                nodes[a]
                    .rank
                    .cmp(&nodes[b].rank)
                    .then_with(|| by_text(&nodes[a].id, &nodes[b].id))
            });
            for (child, edge) in adjacent {
                if vertices[child].seen {
                    continue;
                }
                vertices[child].seen = true;
                vertices[child].edge = edge;
                vertices[i].children.push(child);
                queue.push_back(child);
            }
        }
    }
    roots
}

fn place(
    name: &str,
    mut roots: Vec<usize>,
    nodes: &[Node],
    vertices: &[Vertex],
    blocks: &mut [Block],
    caption: Point,
) -> Site {
    let mut plan = vec![];
    let mut pending = roots.clone();
    while let Some(i) = pending.pop() {
        let mut path = vec![i];
        let mut end = i;
        while let [child] = vertices[end].children[..] {
            path.push(child);
            end = child;
        }
        // Fold a long unbranched path into a snake. A branching tail keeps its own bus.
        if path.len() >= 8 {
            let tail = if vertices[end].children.is_empty() {
                None
            } else {
                path.pop()
            };
            pending.extend(tail);
            plan.push((i, Some((path, tail))));
        } else {
            pending.extend(&vertices[i].children);
            plan.push((i, None));
        }
    }
    for (i, corridor) in plan.into_iter().rev() {
        blocks[i] = if let Some((path, tail)) = corridor {
            chain(path, tail, nodes, vertices, blocks)
        } else {
            branch(i, nodes, vertices, blocks)
        };
    }

    roots.sort_by_key(|&i| {
        (
            Reverse(vertices[i].external),
            Reverse(blocks[i].count),
            nodes[i].rank,
            nodes[i].order,
        )
    });
    let mut site = Site {
        name: name.into(),
        caption_width: caption[0],
        ..Site::default()
    };
    let mut y = caption[1];
    let mut stack = vec![];
    for row in rows(&roots, |i| blocks[i].size, GAP * 2., 1.8, 0.) {
        let mut x = 0.;
        site.width = site.width.max(row.width);
        for id in row.items {
            stack.push((Part::Child(id), [x, y]));
            while let Some((part, [dx, dy])) = stack.pop() {
                match part {
                    Part::Child(i) => {
                        let [ox, oy] = blocks[i].offset;
                        stack.extend(
                            std::mem::take(&mut blocks[i].parts)
                                .into_iter()
                                .rev()
                                .map(|part| (part, [ox + dx, oy + dy])),
                        );
                    }
                    Part::Node(i, [x, y]) => site.nodes.push((i, [x + dx, y + dy])),
                    Part::Wire(edge, mut points) => {
                        for [x, y] in &mut points {
                            *x += dx;
                            *y += dy;
                        }
                        site.wires.push((edge, points));
                    }
                }
            }
            x += blocks[id].size[0] + GAP * 2.;
        }
        y += row.height + ROW * 2.;
    }
    site.height = y - ROW * 2.;
    // Keep the caption away from the riser to the gateway.
    let x = site.root()[0];
    if caption[0] > x - 10. {
        site.caption_x = x + 10.;
    }
    site.width = site.width.max(site.caption_x + caption[0]);
    site
}

fn branch(i: usize, nodes: &[Node], vertices: &[Vertex], blocks: &mut [Block]) -> Block {
    let [l, t, r, b] = nodes[i].bounds;
    let mut children = vertices[i].children.clone();
    if children.is_empty() {
        return Block {
            size: [r - l, b - t],
            root: [-l, -t],
            count: 1,
            parts: vec![Part::Node(i, [-l, -t])],
            ..Block::default()
        };
    }
    children.sort_by_key(|&c| (nodes[c].rank, Reverse(blocks[c].count), nodes[c].order));
    let rows = rows(&children, |c| blocks[c].size, GAP, 1.8, 0.);
    let inner = rows.iter().map(|row| row.width).fold(0., f64::max);
    let x = TRUNK + if r - l > inner { -l } else { inner / 2. };
    let root = [x, -t];
    let mut result = Block {
        root,
        count: 1,
        parts: vec![Part::Node(i, root)],
        ..Block::default()
    };
    let exit = [x - ICON_WIDTH / 2., -t];
    let mut y = b - t + BUS;
    for row in rows {
        let top = y + DROP;
        let mut x = TRUNK;
        for child in row.items {
            let block = &mut blocks[child];
            block.offset = [x, top];
            result.count += block.count;
            let cx = block.root[0] + x;
            let cy = block.root[1] + top - ICON_HEIGHT / 2.;
            result.parts.push(Part::Child(child));
            result.parts.push(Part::Wire(
                vertices[child].edge,
                vec![exit, [6., exit[1]], [6., y], [cx, y], [cx, cy]],
            ));
            x += block.size[0] + GAP;
        }
        y = top + row.height + ROW;
    }
    result.size = [TRUNK + inner.max(r - l), y - ROW];
    result
}

fn chain(
    path: Vec<usize>,
    tail: Option<usize>,
    nodes: &[Node],
    vertices: &[Vertex],
    blocks: &mut [Block],
) -> Block {
    let size = |i: &usize| nodes[*i].bounds;
    let width = path
        .iter()
        .map(size)
        .map(|[l, _, r, _]| r - l)
        .fold(0., f64::max);
    let height = path
        .iter()
        .map(size)
        .map(|bounds| bounds[3])
        .fold(0., f64::max)
        - nodes[path[0]].bounds[1];
    let (step_x, step_y) = (width + GAP * 2., height + ROW);
    let columns =
        ((path.len() as f64 * step_y * 1.35 / step_x).sqrt().round() as usize).clamp(2, path.len());
    let mut result = Block {
        size: [
            step_x * columns as f64 + 2. * TRUNK - GAP * 2.,
            (path.len().div_ceil(columns) - 1) as f64 * step_y + height,
        ],
        count: path.len(),
        ..Block::default()
    };
    let (mut x, mut y, mut dir) = (0., 0., 1.);
    for (index, i) in path.into_iter().enumerate() {
        let (row, pos) = (index / columns, index % columns);
        dir = if row % 2 == 0 { 1. } else { -1. };
        let column = if dir > 0. { pos } else { columns - 1 - pos };
        let (px, py) = (x, y);
        x = TRUNK + width / 2. + column as f64 * step_x;
        y = row as f64 * step_y - nodes[i].bounds[1];
        if index == 0 {
            result.root = [x, y];
        } else {
            let shift = dir * ICON_WIDTH / 2.;
            let points = if pos > 0 {
                vec![[px + shift, py], [x - shift, y]]
            } else {
                let side = if dir > 0. {
                    TRUNK / 2.
                } else {
                    result.size[0] - TRUNK / 2.
                };
                vec![[px - shift, py], [side, py], [side, y], [x - shift, y]]
            };
            result.parts.push(Part::Wire(vertices[i].edge, points));
        }
        result.parts.push(Part::Node(i, [x, y]));
    }
    if let Some(tail) = tail {
        let child = &mut blocks[tail];
        let side = x + dir * step_x / 2.;
        let top = result.size[1] + BUS + DROP;
        let cx = TRUNK + child.root[0];
        result.parts.push(Part::Wire(
            vertices[tail].edge,
            vec![
                [x + dir * ICON_WIDTH / 2., y],
                [side, y],
                [side, top - DROP],
                [cx, top - DROP],
                [cx, top + child.root[1] - ICON_HEIGHT / 2.],
            ],
        ));
        child.offset = [TRUNK, top];
        result.parts.push(Part::Child(tail));
        result.count += child.count;
        result.size[0] = result.size[0].max(TRUNK + child.size[0]);
        result.size[1] = top + child.size[1];
    }
    result
}
