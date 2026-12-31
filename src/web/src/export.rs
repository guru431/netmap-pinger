//! Browser images stay local. The JPEG itself never needs to cross the Wasm boundary.
use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::{Result, json};

type Point = [f64; 2];

pub(crate) fn size(data: &[u8]) -> Result<Vec<u8>> {
    let [w, h]: Point = serde_json::from_slice(data)?;
    // Bound the SVG decoder and the canvas, including on mobile WebKit.
    let scale = 3f64
        .min(8192. / w.max(h))
        .min((16_000_000. / (w * h)).sqrt());
    serde_json::to_vec(&[w, h].map(|d| (d * scale).floor().max(1.) as u32))
}

pub(crate) fn pdf(data: &[u8]) -> Result<Vec<u8>> {
    let [width, height, size]: [u32; 3] = serde_json::from_slice(data)?;
    let (page_w, page_h) = if width > height {
        (842., 595.)
    } else {
        (595., 842.)
    };
    let scale = ((page_w - 36.) / f64::from(width)).min((page_h - 36.) / f64::from(height));
    let (w, h) = (f64::from(width) * scale, f64::from(height) * scale);
    let (x, y) = ((page_w - w) / 2., (page_h - h) / 2.);
    let draw = format!("q\n{w:.3} 0.000 0.000 {h:.3} {x:.3} {y:.3} cm\n/Map Do\nQ\n");

    // One A4 page. PDF cross-reference entries are byte offsets, including
    // the JPEG blob which the browser inserts between these two strings.
    let mut before = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for object in [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_owned(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] /Resources << /XObject << /Map 4 0 R >> >> /Contents 5 0 R >>"
        ),
    ] {
        offsets.push(before.len());
        before.push_str(&format!("{} 0 obj\n{object}\nendobj\n", offsets.len()));
    }
    offsets.push(before.len());
    before.push_str(&format!(
        "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {size} >>\nstream\n"
    ));
    let mut after = String::from("\nendstream\nendobj\n");
    let base = before.len() + size as usize;
    offsets.push(base + after.len());
    after.push_str(&format!(
        "5 0 obj\n<< /Length {} >>\nstream\n{draw}endstream\nendobj\n",
        draw.len()
    ));
    let xref = base + after.len();
    after.push_str("xref\n0 6\n0000000000 65535 f \n");
    for offset in offsets {
        after.push_str(&format!("{offset:010} 00000 n \n"));
    }
    after.push_str(&format!(
        "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    ));
    serde_json::to_vec(&(before, after))
}

#[derive(Deserialize)]
struct Diagram {
    revision: u64,
    positions: Vec<(String, Point)>,
    captions: Vec<(String, Point)>,
    routes: Vec<(String, String, Vec<Point>)>,
}

fn pixels(point: Point) -> [i64; 2] {
    // Match Math.round, including negative half pixels.
    point.map(|n| (n + 0.5).floor() as i64)
}

pub(crate) fn friendly(data: &[u8]) -> Result<Vec<u8>> {
    let Diagram {
        revision,
        positions,
        captions,
        routes,
    } = serde_json::from_slice(data)?;
    let centres: IndexMap<_, _> = positions.into_iter().collect();
    let mut bends = IndexMap::new();
    for (id, from, points) in routes {
        if points.len() <= 2 {
            continue;
        }
        let [x, y] = centres.get(&from).ok_or_else(|| {
            <serde_json::Error as serde::de::Error>::custom("missing edge endpoint")
        })?;
        let distance = |[px, py]: Point| (px - x).hypot(py - y);
        let last = points.len() - 1;
        let mut corners: Vec<_> = points[1..last].iter().copied().map(pixels).collect();
        // Wires run from the root outwards, even for an edge stored in reverse.
        if distance(points[0]) >= distance(points[last]) {
            corners.reverse();
        }
        bends.insert(id, corners);
    }
    let place = |(key, p)| (key, pixels(p));
    let positions: IndexMap<_, _> = centres.into_iter().map(place).collect();
    let captions: IndexMap<_, _> = captions.into_iter().map(place).collect();
    serde_json::to_vec(
        &json!({"revision":revision,"positions":positions,"bends":bends,"captions":captions}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raster_and_pdf_share_bounded_pixel_dimensions_and_binary_offsets() -> Result<()> {
        assert_eq!(size(b"[10000,10000]")?, b"[4000,4000]");
        assert_eq!(size(b"[10000,1]")?, b"[8192,1]");
        let [before, after]: [String; 2] = serde_json::from_slice(&pdf(b"[200,400,5]")?)?;
        let bytes = [before.as_bytes(), b"\xff\xd8\0\xff\xd9", after.as_bytes()].concat();
        assert!(before.contains("/MediaBox [0 0 595 842]"));
        let xref: usize = after
            .split("startxref\n")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let table = std::str::from_utf8(&bytes[xref..]).unwrap();
        assert!(table.starts_with("xref\n0 6\n"));
        for (i, row) in table.lines().skip(3).take(5).enumerate() {
            let at = row[..10].parse::<usize>().unwrap();
            assert!(bytes[at..].starts_with(format!("{} 0 obj\n", i + 1).as_bytes()));
        }
        Ok(())
    }

    #[test]
    fn reversed_link_keeps_its_corners_in_saved_edge_order() -> Result<()> {
        let data = json!({"revision":2,"positions":[["a",[-0.5,20.5]]],"captions":[],
            "routes":[["link","a",[[90,80],[90,50],[0,50],[0,20]]]]});
        let result: serde_json::Value =
            serde_json::from_slice(&friendly(&serde_json::to_vec(&data)?)?)?;
        assert_eq!(result["positions"]["a"], json!([0, 21]));
        assert_eq!(result["bends"]["link"], json!([[0, 50], [90, 50]]));
        Ok(())
    }
}
