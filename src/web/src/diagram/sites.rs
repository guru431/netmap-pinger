//! Pack site blocks into a skyline, with single-device sites in a band above it.
use super::{CELL, Pair, Site, by_text, rows};

pub(super) fn arrange(sites: &mut [Site], pairs: &[Pair], aspect: f64) {
    let gap = (56. + 8. * (pairs.len() as f64).sqrt().ceil()).min(160.);
    let (mut satellites, mut main): (Vec<_>, Vec<_>) = (0..sites.len())
        .partition(|&i| sites.len() > 1 && sites[i].nodes.len() == 1 && !sites[i].name.is_empty());
    if main.len() > 1 {
        pack(sites, &mut main, aspect, gap);
    } else if let Some(&i) = main.first() {
        sites[i].x = gap / 2.;
        sites[i].y = gap / 2.;
    }
    if satellites.is_empty() {
        return;
    }
    for &i in &satellites {
        sites[i].satellite = true;
    }
    let width = main
        .iter()
        .map(|&i| sites[i].x + sites[i].width + gap / 2.)
        .fold(0., f64::max);
    // Each physical link pulls a satellite towards its peer's gateway.
    let mut targets = vec![(0., 0usize); sites.len()];
    for pair in pairs {
        let [a, b] = pair.sites;
        for (i, peer) in [(a, b), (b, a)] {
            if sites[i].satellite && !sites[peer].satellite {
                targets[i].0 += sites[peer].root()[0] * pair.edges.len() as f64;
                targets[i].1 += pair.edges.len();
            }
        }
    }
    let target = |i: usize| {
        let (sum, n) = targets[i];
        if n > 0 { sum / n as f64 } else { f64::INFINITY }
    };
    satellites.sort_by(|&a, &b| {
        target(a)
            .total_cmp(&target(b))
            .then_with(|| by_text(&sites[a].name, &sites[b].name))
    });
    let mut y = gap / 2.;
    for row in rows(
        &satellites,
        |i| [sites[i].width, sites[i].height],
        gap,
        aspect * 2.,
        width - gap,
    ) {
        let mut x = ((width - row.width) / 2.).max(gap / 2.);
        for i in row.items {
            sites[i].x = x;
            sites[i].y = y + row.height - sites[i].height;
            x += sites[i].width + gap;
        }
        y += row.height + gap;
    }
    let ports = main
        .iter()
        .map(|&i| sites[i].ports)
        .max()
        .unwrap_or_default();
    let band = gap.max(((ports as f64 * 0.6).ceil() + 4.) * CELL);
    for i in main {
        sites[i].y += y - gap / 2. + band - gap;
    }
}

#[derive(Clone, Copy)]
struct Segment {
    x: f64,
    width: f64,
    y: f64,
}

fn pack(sites: &mut [Site], order: &mut [usize], aspect: f64, gap: f64) {
    order.sort_by(|&a, &b| {
        let (a, b) = (&sites[a], &sites[b]);
        b.height
            .total_cmp(&a.height)
            .then_with(|| b.width.total_cmp(&a.width))
            .then_with(|| by_text(&a.name, &b.name))
    });
    let area: f64 = order
        .iter()
        .map(|&i| (sites[i].width + gap) * (sites[i].height + gap))
        .sum();
    let limit = order
        .iter()
        .map(|&i| sites[i].width + gap)
        .fold((area * aspect).sqrt(), f64::max);
    let mut sky = vec![Segment {
        x: 0.,
        width: limit,
        y: 0.,
    }];
    for &i in order.iter() {
        let site = &mut sites[i];
        let need = site.width + gap;
        let (mut x, mut y) = (0., f64::INFINITY);
        for (start, segment) in sky.iter().enumerate() {
            if segment.x + need > limit + 0.01 {
                break;
            }
            let top = sky[start..]
                .iter()
                .take_while(|other| other.x < segment.x + need - 0.01)
                .map(|other| other.y)
                .fold(0., f64::max);
            if top < y {
                x = segment.x;
                y = top;
            }
        }
        site.x = x + gap / 2.;
        site.y = y + gap / 2.;
        let end = x + need;
        let mut next = Vec::new();
        for segment in sky.drain(..) {
            let right = segment.x + segment.width;
            if right <= x + 0.01 || segment.x >= end - 0.01 {
                next.push(segment);
                continue;
            }
            if segment.x < x {
                next.push(Segment {
                    width: x - segment.x,
                    ..segment
                });
            }
            if right > end {
                next.push(Segment {
                    x: end,
                    width: right - end,
                    ..segment
                });
            }
        }
        next.push(Segment {
            x,
            width: need,
            y: y + site.height + gap,
        });
        next.sort_by(|a, b| a.x.total_cmp(&b.x));
        for segment in next {
            if let Some(last) = sky.last_mut()
                && (last.y - segment.y).abs() < 0.01
            {
                last.width += segment.width;
            } else {
                sky.push(segment);
            }
        }
    }
}
