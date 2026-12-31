//! Direction-aware A* on a bounded grid. The same scratch buffers serve every connection.
use super::{Bar, CELL, Point, Port, Site, ceil, floor};

const MAX_CELLS: usize = 1_500_000;
const SEARCH_BUDGET: usize = 4_000_000;
const PER_ROUTE: usize = 250_000;
const HORIZONTAL: u8 = 1;
const VERTICAL: u8 = 2;

#[derive(Clone, Copy, Default)]
struct Visit {
    generation: u32,
    cost: u32,
    previous: usize,
}

// For equal priorities the original diagrams keep the parent on insert, the left child
// on removal. Changing that order changes which lanes remain for subsequent links.
#[derive(Default)]
struct Queue(Vec<(usize, u32)>);

impl Queue {
    fn push(&mut self, state: usize, score: u32) {
        let q = &mut self.0;
        let mut i = q.len();
        q.push((state, score));
        while i > 0 {
            let parent = (i - 1) / 2;
            if q[parent].1 <= score {
                break;
            }
            q[i] = q[parent];
            i = parent;
        }
        q[i] = (state, score);
    }

    fn pop(&mut self) -> Option<(usize, u32)> {
        let q = &mut self.0;
        let result = *q.first()?;
        let last = q.pop()?;
        if !q.is_empty() {
            let mut i = 0;
            while i * 2 + 1 < q.len() {
                let left = i * 2 + 1;
                let child = if left + 1 < q.len() && q[left + 1].1 < q[left].1 {
                    left + 1
                } else {
                    left
                };
                if last.1 <= q[child].1 {
                    break;
                }
                q[i] = q[child];
                i = child;
            }
            q[i] = last;
        }
        Some(result)
    }
}

#[derive(Default)]
pub(super) struct Grid {
    left: i32,
    top: i32,
    width: usize,
    height: usize,
    blocked: Vec<u8>,
    used: Vec<u8>,
    visits: Vec<Visit>,
    generation: u32,
    queue: Queue,
    steps: i32,
    pub budget: usize,
}

impl Grid {
    pub fn new(sites: &[Site], pairs: usize) -> Self {
        let margin = 6 + pairs.div_ceil(2).min(48) as i32;
        let left = sites.iter().map(|s| floor(s.x)).min().unwrap() - margin;
        let top = sites.iter().map(|s| floor(s.y)).min().unwrap() - margin;
        let right = sites.iter().map(|s| ceil(s.x + s.width)).max().unwrap();
        let bottom = sites.iter().map(|s| ceil(s.y + s.height)).max().unwrap();
        let width = (right as i64 - left as i64 + margin as i64) as usize;
        let height = (bottom as i64 - top as i64 + margin as i64) as usize;
        let cells = width.saturating_mul(height);
        if cells > MAX_CELLS {
            return Self::default();
        }
        let mut grid = Self {
            left,
            top,
            width,
            height,
            blocked: vec![0; cells],
            used: vec![0; cells],
            visits: vec![Visit::default(); cells * 4],
            budget: SEARCH_BUDGET,
            ..Self::default()
        };
        for site in sites {
            for y in ceil(site.y - 4.)..=floor(site.y + site.height + 4.) {
                let start = grid.index(ceil(site.x - 4.), y);
                let end = grid.index(floor(site.x + site.width + 4.), y);
                grid.blocked[start..=end].fill(1);
            }
        }
        grid
    }

    fn index(&self, x: i32, y: i32) -> usize {
        (y - self.top) as usize * self.width + (x - self.left) as usize
    }

    fn exit(&self, port: Port) -> usize {
        self.index(port.column, port.row + self.steps * port.side)
    }

    // Store each segment at its left or upper endpoint.
    fn reserve_ends(&mut self, ports: [Port; 2], active: bool) {
        for p in ports {
            let first = self.index(p.column, p.row).min(self.exit(p));
            for step in 0..self.steps {
                let cell = &mut self.used[first + step as usize * self.width];
                if active {
                    *cell |= VERTICAL;
                } else {
                    *cell &= !VERTICAL;
                }
            }
        }
    }

    pub fn reserve(&mut self, bars: &[Bar], ends: &[[Port; 2]], steps: i32) {
        if self.budget == 0 {
            return;
        }
        self.steps = steps;
        self.used.fill(0);
        for bar in bars {
            let [[left, y], [right, _]] = bar.bar;
            let start = self.index(floor(left), floor(y));
            let end = self.index(floor(right), floor(y));
            self.used[start..end].fill(HORIZONTAL);
        }
        for &ports in ends {
            self.reserve_ends(ports, true);
        }
    }

    pub fn route(&mut self, ports: [Port; 2], strict: bool) -> Option<Vec<Point>> {
        if self.budget == 0 {
            return None;
        }
        self.reserve_ends(ports, false);
        let found = self.search(ports, strict);
        self.reserve_ends(ports, true);
        let mut state = found?;
        let mut path = vec![ports[1].point()];
        while state != usize::MAX {
            let cell = state / 4;
            let x = cell % self.width;
            let y = cell / self.width;
            path.push([
                (x as i32 + self.left) as f64 * CELL,
                (y as i32 + self.top) as f64 * CELL,
            ]);
            state = self.visits[state].previous;
            if state != usize::MAX {
                let prev = state / 4;
                self.used[prev.min(cell)] |= if prev.abs_diff(cell) == 1 {
                    HORIZONTAL
                } else {
                    VERTICAL
                };
            }
        }
        path.push(ports[0].point());
        path.reverse();
        let mut points = vec![path[0]];
        for section in path.windows(3) {
            if !(0..2).any(|axis| {
                section[0][axis] == section[1][axis] && section[1][axis] == section[2][axis]
            }) {
                points.push(section[1]);
            }
        }
        points.push(ports[1].point());
        Some(points)
    }

    fn search(&mut self, [from, to]: [Port; 2], strict: bool) -> Option<usize> {
        // States encode the cell and arrival direction, clockwise from north.
        let start = self.exit(from);
        let goal = self.exit(to);
        let away = if from.side < 0 { 0 } else { 2 };
        let towards = if to.side < 0 { 2 } else { 0 };
        let initial = start * 4 + away;
        self.generation += 1;
        let generation = self.generation;
        self.visits[initial] = Visit {
            generation,
            cost: 0,
            previous: usize::MAX,
        };
        let (gx, gy) = (goal % self.width, goal / self.width);
        let distance = |x: usize, y: usize| (x.abs_diff(gx) + y.abs_diff(gy)) as u32;
        self.queue.0.clear();
        self.queue
            .push(initial, distance(start % self.width, start / self.width));
        for _ in 0..PER_ROUTE.min(self.budget) {
            let (state, score) = self.queue.pop()?;
            self.budget -= 1;
            let cell = state / 4;
            let dir = state % 4;
            let (x, y) = (cell % self.width, cell / self.width);
            let cost = self.visits[state].cost;
            if score > cost + distance(x, y) {
                continue;
            }
            if cell == goal && dir != towards ^ 2 {
                return Some(state);
            }
            for turn in 0..4 {
                if turn == dir ^ 2 {
                    continue;
                }
                let (nx, ny, next, axis) = match turn {
                    0 if y > 0 => (x, y - 1, cell - self.width, VERTICAL),
                    1 if x + 1 < self.width => (x + 1, y, cell + 1, HORIZONTAL),
                    2 if y + 1 < self.height => (x, y + 1, cell + self.width, VERTICAL),
                    3 if x > 0 => (x - 1, y, cell - 1, HORIZONTAL),
                    _ => continue,
                };
                if self.blocked[next] != 0 {
                    continue;
                }
                let occupied = self.used[cell.min(next)] & axis != 0;
                if strict && occupied {
                    continue;
                }
                let step = 1
                    + if turn != dir { 6 } else { 0 }
                    + if occupied {
                        1000
                    } else if self.used[next] != 0 {
                        3
                    } else {
                        0
                    }
                    + if next == goal && turn != towards {
                        12
                    } else {
                        0
                    };
                let id = next * 4 + turn;
                let visit = &mut self.visits[id];
                if visit.generation != generation || cost + step < visit.cost {
                    *visit = Visit {
                        generation,
                        cost: cost + step,
                        previous: state,
                    };
                    self.queue.push(id, visit.cost + distance(nx, ny));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::route;
    use super::*;

    #[test]
    fn shared_corridor_then_direct_fallback_without_search_budget() {
        let ends = [
            Port {
                column: 1,
                row: 2,
                side: 1,
            },
            Port {
                column: 5,
                row: 6,
                side: -1,
            },
        ];
        let mut grid = Grid::new(&[Site::default()], 1);
        grid.steps = 1;
        grid.used.fill(HORIZONTAL | VERTICAL);
        let (points, mode) = route(&mut grid, ends);
        assert_eq!(mode, "shared");
        assert_eq!(points[0], [10., 20.]);
        assert_eq!(points.last(), Some(&[50., 60.]));
        assert!(
            points
                .windows(2)
                .all(|p| p[0][0] == p[1][0] || p[0][1] == p[1][1])
        );
        grid.budget = 0;
        assert_eq!(
            route(&mut grid, ends),
            (vec![[10., 20.], [50., 60.]], "direct")
        );
    }

    #[test]
    fn excessively_large_grid_keeps_the_direct_route_and_skips_allocation() {
        let grid = Grid::new(
            &[Site {
                width: 3_000_000.,
                height: 3_000_000.,
                ..Site::default()
            }],
            1,
        );
        assert_eq!(grid.budget, 0);
        assert!(grid.visits.is_empty());
    }
}
