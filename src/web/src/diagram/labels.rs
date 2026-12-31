//! Device footprints use browser font metrics, including the displayed form of IDNA names.
use super::{ICON_HEIGHT, ICON_WIDTH};
use serde::{Deserialize, Serialize};

const LABEL_Y: f64 = ICON_HEIGHT / 2. + 3.;
const LABEL_LIMIT: f64 = 190.;

fn symbol(kind: &str) -> &'static str {
    let kind = kind.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|&word| kind.contains(word));
    if has(&[
        "firewall",
        "pfsense",
        "opnsense",
        "межсетев",
        "файрвол",
        "фаервол",
    ]) {
        "diagram-firewall"
    } else if kind == "hub" || has(&["switch", "bridge", "коммутатор"]) {
        "diagram-switch"
    } else if has(&[
        "router",
        "gateway",
        "modem",
        "маршрутизатор",
        "шлюз",
        "модем",
    ]) {
        "diagram-router"
    } else if kind == "ap"
        || has(&["wireless ap", "точка доступа", "wifi", "wi-fi", "wi fi"])
        || kind.match_indices("access").any(|(i, _)| {
            let suffix = &kind[i + 6..];
            suffix.starts_with("point")
                || suffix.chars().next().is_some_and(|c| {
                    !matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}')
                        && c.len_utf16() == 1
                        && suffix[c.len_utf8()..].starts_with("point")
                })
        })
    {
        "diagram-access-point"
    } else if has(&["storage", "disk array", "хранилище"])
        || kind
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word == "nas")
    {
        "diagram-storage"
    } else if kind == "vps" || has(&["server", "mainframe", "hypervisor", "сервер"]) {
        "diagram-server"
    } else if has(&["print", "принтер"]) {
        "diagram-printer"
    } else if has(&["camera", "камер"]) {
        "diagram-camera"
    } else if has(&["phone", "pda", "телефон"]) {
        "diagram-phone"
    } else if has(&[
        "computer",
        "workstation",
        "desktop",
        "laptop",
        "notebook",
        "компьютер",
        "станция",
    ]) {
        "diagram-workstation"
    } else if kind.ends_with("network")
        || matches!(kind.as_str(), "vpn" | "сеть")
        || has(&["cloud", "internet", "облако", "интернет"])
    {
        "diagram-cloud"
    } else {
        "diagram-device"
    }
}

fn rank(symbol: &str) -> u8 {
    match symbol {
        "diagram-router" => 0,
        "diagram-firewall" => 1,
        "diagram-cloud" => 2,
        "diagram-switch" => 3,
        "diagram-access-point" => 4,
        "diagram-server" => 5,
        "diagram-storage" => 6,
        "diagram-workstation" => 7,
        _ => 8,
    }
}

#[derive(Deserialize)]
pub(super) struct Measure {
    pub id: String,
    pub site: String,
    kind: String,
    name: f64,
    addresses: Vec<(String, Option<String>, f64, f64)>,
}

#[derive(Serialize)]
struct Row {
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel: Option<String>,
    x: f64,
    y: f64,
    width: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Labels {
    symbol: &'static str,
    rank: u8,
    name_width: f64,
    name_height: f64,
    row_height: f64,
    rows: Vec<Row>,
    pub bounds: [f64; 4],
}

impl Measure {
    pub fn labels(self, scale: f64) -> Labels {
        let symbol = symbol(&self.kind);
        let name_width = (self.name.ceil() + 8.).min(LABEL_LIMIT);
        let name_height = 16. * scale;
        let row_height = 13. * scale;
        let n = self.addresses.len();
        let columns = n.div_ceil(6).min(3);
        let per_column = n.div_ceil(columns.max(1));
        let mut widths = vec![0f64; columns];
        for (i, (_, channel, address, channel_width)) in self.addresses.iter().enumerate() {
            let extra = if channel.is_some() {
                channel_width.ceil() + 4.
            } else {
                0.
            };
            let width = (address.ceil() + extra + 16.).min(LABEL_LIMIT);
            widths[i / per_column] = widths[i / per_column].max(width);
        }
        let rows_width = widths.iter().sum::<f64>() + 8. * columns.saturating_sub(1) as f64;
        let rows = self
            .addresses
            .into_iter()
            .enumerate()
            .map(|(i, (target, channel, _, _))| {
                let column = i / per_column;
                Row {
                    target,
                    channel,
                    x: -rows_width / 2. + widths[..column].iter().sum::<f64>() + 8. * column as f64,
                    y: LABEL_Y + name_height + (i % per_column) as f64 * row_height,
                    width: widths[column],
                }
            })
            .collect();
        let half = (ICON_WIDTH + 12.).max(name_width).max(rows_width) / 2.;
        Labels {
            symbol,
            rank: rank(symbol),
            name_width,
            name_height,
            row_height,
            rows,
            bounds: [
                -half,
                -ICON_HEIGHT / 2. - 4.,
                half,
                LABEL_Y + name_height + per_column as f64 * row_height + 2.,
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbols_and_wrapped_channel_labels() {
        assert_eq!(symbol("NAS-сервер"), "diagram-storage");
        assert_eq!(symbol("gnash"), "diagram-device");
        assert_eq!(symbol("Access-point"), "diagram-access-point");
        assert_eq!(symbol("Шлюз"), "diagram-router");
        let labels = Measure {
            id: "n".into(),
            site: String::new(),
            kind: "WiFi".into(),
            name: 280.,
            addresses: vec![("test".into(), Some("WG".into()), 70.2, 12.7); 13],
        }
        .labels(1.);
        assert_eq!(labels.name_width, 190.);
        assert_eq!(labels.rows[0].width, 104.);
        assert_eq!(labels.rows[0].x, -164.);
        assert_eq!(labels.rows[0].y, labels.rows[10].y);
        assert_eq!(labels.bounds, [-164., -27.5, 164., 109.5]);
    }
}
