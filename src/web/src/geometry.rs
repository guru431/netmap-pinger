//! Saved bends belong to the classic map. Attached endpoints always follow their nodes.
use serde::Deserialize;
use serde_json::{Result, json};

type Point = [f64; 2];

pub fn edge_points(mut points: Vec<Point>, from: Option<Point>, to: Option<Point>) -> Vec<Point> {
    if points.len() < 2 {
        points = vec![[0.; 2]; 2];
    }
    if let Some(p) = from {
        points[0] = p;
    }
    if let Some(p) = to {
        let last = points.len() - 1;
        points[last] = p;
    }
    points
}

#[derive(Deserialize)]
struct End(f64, f64, bool);

impl End {
    fn at(&self, [dx, dy]: Point) -> Point {
        if self.2 {
            [self.0 + dx, self.1 + dy]
        } else {
            [self.0, self.1]
        }
    }
}

#[derive(Deserialize)]
struct Line(String, Vec<Point>, Option<End>, Option<End>);

pub(crate) fn edges(data: &[u8]) -> Result<Vec<u8>> {
    let (shift, lines): (Point, Vec<Line>) = serde_json::from_slice(data)?;
    let result: Vec<_> = lines
        .into_iter()
        .map(|Line(id, mut points, from, to)| {
            // Only a group move translates the entire line. A free end stays put.
            if from.as_ref().is_some_and(|p| p.2) && to.as_ref().is_some_and(|p| p.2) {
                for [x, y] in &mut points {
                    *x += shift[0];
                    *y += shift[1];
                }
            }
            let points = edge_points(points, from.map(|p| p.at(shift)), to.map(|p| p.at(shift)));
            (id, points)
        })
        .collect();
    serde_json::to_vec(&result)
}

pub(crate) fn bounds(points: impl Iterator<Item = Point>) -> [f64; 4] {
    points.fold(
        [
            f64::INFINITY,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NEG_INFINITY,
        ],
        |[l, t, r, b], [x, y]| [l.min(x), t.min(y), r.max(x), b.max(y)],
    )
}

#[derive(Deserialize)]
struct Viewport {
    boxes: Vec<[f64; 4]>,
    paths: Vec<Vec<Point>>,
    padding: f64,
    min: Point,
}

pub(crate) fn viewport(data: &[u8]) -> Result<Vec<u8>> {
    let Viewport {
        boxes,
        paths,
        padding,
        min,
    } = serde_json::from_slice(data)?;
    let points = boxes
        .into_iter()
        .flat_map(|[l, t, r, b]| [[l, t], [r, b]])
        .chain(paths.into_iter().flatten());
    let [l, t, r, b] = bounds(points);
    if !l.is_finite() {
        return serde_json::to_vec(&());
    }
    let w = (r - l + 2. * padding).max(min[0]);
    let h = (b - t + 2. * padding).max(min[1]);
    serde_json::to_vec(&json!({"x":(l+r-w)/2.,"y":(t+b-h)/2.,"w":w,"h":h}))
}

/// Classic selection and Watch navigation have different margins. The
/// incident view keeps the first participant near the top left.
pub(crate) fn focus(data: &[u8]) -> Result<Vec<u8>> {
    let (incident, nodes): (bool, Vec<Point>) = serde_json::from_slice(data)?;
    let [l, t, r, b] = bounds(nodes.into_iter());
    if !l.is_finite() {
        return serde_json::to_vec(&());
    }
    let (dx, dy) = if incident { (110., 100.) } else { (250., 200.) };
    serde_json::to_vec(&json!({
        "x":l-dx,"y":t-dy,
        "w":(r-l+2.*dx).max(400.),"h":(b-t+2.*dy).max(300.)
    }))
}

pub(crate) fn preview(data: &[u8]) -> Result<Vec<u8>> {
    let mut lines: [Vec<Point>; 2] = serde_json::from_slice(data)?;
    let [l, t, r, b] = bounds(lines.iter().flatten().copied());
    let scale = (270. / (r - l).max(1.)).min(98. / (b - t).max(1.));
    for [x, y] in lines.iter_mut().flatten() {
        *x = 15. + (*x - l) * scale;
        *y = 15. + (*y - t) * scale;
    }
    serde_json::to_vec(&lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn move_preserves_free_ends_and_translates_bends_only_with_both_nodes() -> Result<()> {
        let lines = json!([
            [5, 10],
            [
                [
                    "group",
                    [[0, 0], [1, 1], [9, 9]],
                    [0, 2, true],
                    [3, 4, true]
                ],
                ["free", [[0, 0], [1, 1], [9, 9]], null, [3, 4, true]],
                ["single", [[1, 1]], [0, 2, true], [3, 4, false]]
            ]
        ]);
        let result: Vec<(String, Vec<Point>)> =
            serde_json::from_slice(&edges(&serde_json::to_vec(&lines)?)?)?;
        assert_eq!(result[0].1, [[5., 12.], [6., 11.], [8., 14.]]);
        assert_eq!(result[1].1, [[0., 0.], [1., 1.], [8., 14.]]);
        assert_eq!(result[2].1, [[5., 12.], [3., 4.]]);
        Ok(())
    }
}
