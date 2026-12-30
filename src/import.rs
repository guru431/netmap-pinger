//! Prepared Friendly Pinger JSON bundles. Preserve INI order and ambiguous line ends.
use crate::{
    model::{self, Graph},
    store::{self, Map, Store},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
};

#[derive(Deserialize)]
struct Bundle {
    map: String,
    config: String,
    #[serde(default = "default_source")]
    source: String,
    #[serde(default)]
    image_sizes: HashMap<String, [f64; 2]>,
}

fn default_source() -> String {
    "Friendly Pinger".into()
}

fn sections(text: &str, config: bool) -> Result<Vec<(String, Value)>> {
    let mut list = Vec::<(String, Value)>::new();
    let mut names = HashSet::new();
    let mut nested = None;
    let lines = text.lines().flat_map(|line| {
        line.split([
            '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}',
        ])
    });
    for (i, line) in lines.enumerate() {
        let line = line.trim_end();
        let number = i + 1;
        if let Some(header) = line.trim_start().strip_prefix('[') {
            let name = header
                .strip_suffix(']')
                .filter(|s| !s.is_empty() && !s.contains(']'))
                .with_context(|| format!("Некорректная секция, строка {number}"))?;
            if line.starts_with('[') {
                ensure!(
                    names.insert(name),
                    "Повторяющиеся секции Friendly Pinger: {name}, строка {number}"
                );
                list.push((name.into(), json!({})));
                nested = None;
            } else {
                let (section, fields) = list
                    .last_mut()
                    .with_context(|| format!("Нет родительской секции, строка {number}"))?;
                ensure!(
                    fields.get(name).is_none()
                        && !matches!(
                            name,
                            "ID" | "Group"
                                | "Address"
                                | "Addresses"
                                | "MainImage"
                                | "Left"
                                | "Top"
                                | "Color"
                                | "Nodes"
                                | "PingPeriod"
                                | "PingTimeOut"
                        )
                        && !(name == "Name" && config),
                    "{section}: повтор или конфликт поля {name}, строка {number}"
                );
                fields[name] = json!({});
                nested = Some(name);
            }
        } else if let Some((name, section)) = list.last_mut()
            && let Some((key, value)) = line.trim_start().split_once('=')
        {
            let fields = if let Some(name) =
                nested.filter(|_| line.starts_with("  ") || line.starts_with("\t\t"))
            {
                &mut section[name]
            } else {
                section
            };
            ensure!(
                fields.get(key).is_none(),
                "{name}: повтор или конфликт поля {key}, строка {number}"
            );
            fields[key] = json!(value);
        }
    }
    Ok(list)
}

fn number(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
}

fn color(v: &str) -> String {
    match v {
        "clRed" => "#dc5252",
        "clLime" | "clGreen" => "#32b98a",
        "clYellow" => "#d7ad39",
        "clWhite" => "#cbd5e1",
        "clBlue" => "#4c8bdf",
        "clAqua" => "#29adb5",
        "clFuchsia" => "#c66bd3",
        "clBlack" => "#64748b",
        _ if v.len() == 9
            && v.starts_with('$')
            && v[1..].bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            return format!("#{}{}{}", &v[7..], &v[5..7], &v[3..5]);
        }
        _ => "#7894a5",
    }
    .into()
}

fn label<'a>(key: &str, v: &'a Value, notes: &mut Vec<String>) -> Vec<&'a str> {
    if let Some(s) = v.as_str() {
        return vec![s];
    }
    let Some(fields) = v.as_object() else {
        return vec![];
    };
    let count = v["Count"]
        .as_str()
        .unwrap_or("0")
        .trim()
        .parse::<usize>()
        .ok();
    if !count.is_some_and(|c| {
        c <= fields.len() && (0..c).all(|i| fields.contains_key(&format!("Item{i}")))
    }) {
        notes.push(format!("{key}: некорректный Count или отсутствует Item в Name; имя заменено адресом устройства."));
        return vec![];
    }
    let mut items: Vec<_> = fields.iter().filter(|(k, _)| number(k, "Item")).collect();
    if items.len() != count.unwrap() {
        notes.push(format!(
            "{key}: Count отсутствует или занижен; лишние строки Name включены по индексам."
        ));
    }
    items.sort_by_key(|(k, _)| k[4..].parse::<usize>().unwrap_or(usize::MAX));
    items.into_iter().filter_map(|(_, v)| v.as_str()).collect()
}

fn numeric(obj: &Value, key: &str, default: &str) -> Result<f64> {
    model::coerce::decimal_number(obj[key].as_str().unwrap_or(default).trim())
        .with_context(|| format!("{key}: некорректное число"))
}
fn convert(input: &str) -> Result<Graph> {
    let bundle: Bundle =
        model::parse_object(input.strip_prefix('\u{feff}').unwrap_or(input).as_bytes())?;
    let raw = STANDARD.decode(bundle.map)?;
    ensure!(!raw.contains(&0x98), "Некорректная кодировка Windows-1251");
    let (text, err) = encoding_rs::WINDOWS_1251.decode_without_bom_handling(&raw);
    ensure!(!err, "Некорректная кодировка Windows-1251");
    let source = sections(&text, false)?;
    let config = sections(&bundle.config, true)?;
    let types: HashMap<_, _> = config
        .iter()
        .filter(|(k, _)| number(k, "Device"))
        .map(|(_, v)| (v["ID"].as_str(), v))
        .collect();
    let mut notes = vec![];
    let mut nodes = vec![];
    let mut edges = vec![];
    let mut boxes = vec![];
    for (key, fields) in source.iter().filter(|(k, _)| number(k, "Device")) {
        let id = fields["ID"]
            .as_str()
            .filter(|v| !v.is_empty())
            .with_context(|| format!("{key}: отсутствует ID устройства"))?;
        let ident = format!("fp-{id}");
        let kind = types
            .get(&fields["Group"].as_str())
            .copied()
            .unwrap_or(&Value::Null);
        let [w, h] = bundle
            .image_sizes
            .get(kind["MainImage"].as_str().unwrap_or(""))
            .copied()
            .unwrap_or([32., 32.]);
        let x = numeric(fields, "Left", "0")?;
        let y = numeric(fields, "Top", "0")?;
        let primary = fields["Address"].as_str().unwrap_or("").trim();
        let addresses: Vec<_> = std::iter::once(primary)
            .chain(
                fields["Addresses"]
                    .as_str()
                    .unwrap_or("")
                    .split(|c: char| c == ';' || c == ',' || c.is_whitespace()),
            )
            .filter(|v| !v.is_empty())
            .collect();
        let lines = label(key, &fields["Name"], &mut notes);
        let mut name = lines.first().unwrap_or(&"").replace("%Address", primary);
        if name.is_empty() {
            if !lines.is_empty() {
                notes.push(format!("{key}: пустая подпись Name; имя заменено адресом или идентификатором устройства."))
            }
            name = if primary.is_empty() {
                key.clone()
            } else {
                primary.into()
            };
        }
        let comment = lines
            .iter()
            .skip(1)
            .map(|s| s.replace("%Address", primary))
            .collect::<Vec<_>>()
            .join("\n");
        nodes.push(json!({"id":ident,"name":name,"x":x+w/2.,"y":y+h/2.,"kind":kind["Name"].as_str().unwrap_or("computer"),"addresses":addresses,"notes":comment}));
        boxes.push((ident, x, y, x + w, y + h));
    }
    let endpoint = |[x, y]: [f64; 2]| {
        let mut candidates = boxes.iter().filter(|(_, l, t, r, b)| {
            (l - x).max(0.).max(x - r).powi(2) + (t - y).max(0.).max(y - b).powi(2) <= 64.
        });
        let first = candidates.next()?;
        candidates.next().is_none().then_some(&first.0)
    };
    let coordinate = regex::Regex::new(r"^\s*\[(-?\d+(?:\.\d+)?);(-?\d+(?:\.\d+)?)\]")?;
    for (key, fields) in source.iter().filter(|(k, _)| number(k, "Line")) {
        let mut s = fields["Nodes"].as_str().unwrap_or("").trim_end();
        let mut points = vec![];
        while !s.is_empty() {
            let m = coordinate.captures(s).with_context(|| {
                format!(
                    "{key}: повреждённые координаты около {:?}",
                    s.chars().take(40).collect::<String>()
                )
            })?;
            points.push([m[1].parse::<f64>()?, m[2].parse::<f64>()?]);
            s = &s[m[0].len()..];
        }
        ensure!(points.len() >= 2, "{key}: не удалось прочитать линию");
        let from = endpoint(points[0]);
        let to = endpoint(points[points.len() - 1]);
        if from.is_none() || to.is_none() {
            notes.push(format!(
                "{key}: исходная линия сохранена; привязку концов нужно проверить в редакторе."
            ))
        }
        edges.push(json!({"id":format!("fp-{}",key.to_lowercase()),"from_id":from,"to_id":to,"points":points,"color":color(fields["Color"].as_str().unwrap_or(""))}));
    }
    if nodes.is_empty() && edges.is_empty() {
        bail!("Нет секций устройств или линий Friendly Pinger")
    }
    let cfg = config
        .iter()
        .find(|(k, _)| k == "Config")
        .map_or(&Value::Null, |(_, v)| v);
    Graph::parse(&serde_json::to_vec(
        &json!({"nodes":nodes,"edges":edges,"settings":{"interval":numeric(cfg,"PingPeriod","15")?,"timeout":numeric(cfg,"PingTimeOut","3")?},
        "source":bundle.source,"import_notes":notes}),
    )?)
}

pub fn convert_file(bundle: &Path, db: Option<&Path>, json_path: Option<&Path>) -> Result<()> {
    let dest = db.or(json_path).context("Укажите --db или --output-json")?;
    ensure!(
        !dest.try_exists()? && !dest.is_symlink(),
        "Импорт разрешён только в новый файл. Существующий файл не изменён"
    );
    let mut graph = convert(&fs::read_to_string(bundle)?)?;
    #[cfg(unix)]
    if let Some(parent) = dest.parent() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    store::publish(dest, |staged| {
        if db.is_some() {
            let store = Store::open(staged)?;
            let map = Map {
                db: &store.db,
                id: 1,
            };
            graph.revision = 1;
            map.save(&Graph::default(), &graph, crate::wall(), 45., false)?;
        } else {
            serde_json::to_writer_pretty(store::private_file(staged)?, &graph)?;
        }
        Ok(())
    })?;
    println!(
        "{}",
        json!({"nodes":graph.nodes.len(),"edges":graph.edges.len(),"addresses":graph.nodes.iter().map(|n|n.addresses.len()).sum::<usize>(),"import_notes":graph.import_notes})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_requires_named_fields_and_accepts_python_numeric_forms() -> Result<()> {
        let data = STANDARD.encode("[Device0]\n ID=0\n Left=1_000.5\n Top= -4\n");
        let bundle = json!({"map":data,"config":"[Config]\n PingPeriod=1_5"});
        let graph = convert(&bundle.to_string())?;
        assert_eq!(graph.nodes[0].x, 1016.5);
        assert_eq!(graph.settings.interval, 15.);
        // Serde also accepts positional arrays for structs by default.
        assert!(convert(&json!([data, ""]).to_string()).is_err());
        Ok(())
    }

    #[test]
    fn legacy_line_breaks_and_nested_labels_survive_import() -> Result<()> {
        let text = "[Device1]\r ID=test\r Address=192.0.2.3\r [Name]\r  Count=1\r  Item0=Узел %Address\r  Item1=Примечание\r";
        let mut bundle =
            json!({"config":"", "map":STANDARD.encode(encoding_rs::WINDOWS_1251.encode(text).0)});
        let graph = convert(&bundle.to_string())?;
        assert_eq!(graph.nodes[0].name, "Узел 192.0.2.3");
        assert_eq!(graph.nodes[0].notes, "Примечание");
        assert_eq!(graph.import_notes.len(), 1);
        assert_eq!(graph.source, "Friendly Pinger");
        bundle["source"] = Value::Null;
        assert!(convert(&bundle.to_string()).is_err());
        Ok(())
    }

    #[test]
    fn refuses_existing_output_before_reading_the_bundle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let output = temp.path().join("existing.json");
        fs::write(&output, "original")?;
        let error =
            convert_file(&temp.path().join("missing.json"), None, Some(&output)).unwrap_err();
        assert!(error.to_string().contains("новый файл"));
        assert_eq!(fs::read_to_string(output)?, "original");
        Ok(())
    }
}
