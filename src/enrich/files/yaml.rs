//! Decode registry YAML with the scalar and merge rules used by PyYAML.
use anyhow::{Context, Result, bail, ensure};
use saphyr::{Scalar, ScalarStyle, Tag, Yaml, YamlLoader};
use saphyr_parser::{Event, Parser, SpannedEventReceiver};
use serde_json::{Map, Value};
use std::borrow::Cow;

pub(super) fn parse(text: &str, groups: bool) -> Result<Value> {
    let mut loader = YamlLoader::<Yaml>::default();
    loader.early_parse(false);
    loader.allow_duplicate_keys(true); // Last declaration wins in safe_load.
    loader.alias_depth_limit(128);
    let mut depth = 0;
    for event in Parser::new_from_str(text) {
        let (event, span) = event?;
        match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
                ensure!(depth <= 128, "YAML nesting is too deep");
            }
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            _ => {}
        }
        loader.on_event(event, span);
        if let Some(error) = loader.error() {
            bail!("{error}");
        }
    }
    let mut docs = loader.into_documents();
    ensure!(docs.len() <= 1, "Expected a single YAML document");
    decode(docs.pop().context("expected an object")?, groups)
}

fn scalar<'a>(raw: Cow<'a, str>, style: ScalarStyle, tag: Option<Cow<'a, Tag>>) -> Result<Value> {
    let explicit = tag.as_deref().map(|t| t.suffix.as_str());
    if let Some(tag) = tag.as_deref() {
        ensure!(tag.is_yaml_core_schema(), "Unsupported YAML tag");
    } else if style != ScalarStyle::Plain {
        return Ok(Value::String(raw.into_owned()));
    }
    // Only unquoted, implicitly typed words (or explicit !!bool) are
    // booleans. A quoted "no" is a nonempty string, including in an alias.
    if matches!(explicit, None | Some("bool")) {
        match raw.as_ref() {
            "yes" | "Yes" | "YES" | "on" | "On" | "ON" => return Ok(Value::Bool(true)),
            "no" | "No" | "NO" | "off" | "Off" | "OFF" => return Ok(Value::Bool(false)),
            _ => {}
        }
    }
    if matches!(explicit, None | Some("int")) {
        let digits = raw.trim_start_matches(['-', '+']);
        if digits.starts_with('0') && digits.len() > 1 && digits.bytes().all(|c| c.is_ascii_digit())
        {
            // Legacy octal numbers and unquoted text such as 08.
            if digits.contains(['8', '9']) && explicit.is_none() {
                return Ok(Value::String(raw.into_owned()));
            }
            return Ok(i64::from_str_radix(&raw, 8)?.into());
        }
    }
    let value = Scalar::parse_from_cow_and_metadata(raw, ScalarStyle::Plain, tag.as_ref())
        .context("Invalid YAML scalar or tag")?;
    Ok(match value {
        Scalar::Null => Value::Null,
        Scalar::Boolean(v) => Value::Bool(v),
        Scalar::Integer(v) => v.into(),
        Scalar::FloatingPoint(v) => v.0.into(),
        Scalar::String(v) => Value::String(v.into_owned()),
    })
}

fn decode(node: Yaml<'_>, groups: bool) -> Result<Value> {
    match node {
        Yaml::Representation(raw, style, tag) => scalar(raw, style, tag),
        Yaml::Sequence(items) => items
            .into_iter()
            .map(|v| decode(v, groups))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        Yaml::Mapping(fields) => {
            let mut merged = Map::new();
            let mut local = Map::new();
            for (key, value) in fields {
                let value = decode(value, groups)?;
                if matches!(&key, Yaml::Representation(s, ScalarStyle::Plain, None) if s == "<<") {
                    // Expand inherited fields before local ones. For a merge
                    // list the leftmost source has priority over later ones.
                    match value {
                        Value::Object(map) => merged.extend(map),
                        Value::Array(values) => {
                            for item in values.into_iter().rev() {
                                let Value::Object(map) = item else {
                                    bail!("Expected a mapping in the YAML merge list");
                                };
                                merged.extend(map);
                            }
                        }
                        _ => bail!("Expected a mapping or a list of mappings for YAML merge"),
                    }
                    continue;
                }
                let name = match decode(key, groups)? {
                    Value::String(s) => s,
                    _ if groups => bail!("Invalid SmokePing group or channel"),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(true) => "True".into(),
                    Value::Bool(false) => "False".into(),
                    Value::Null => "None".into(),
                    _ => bail!("Expected a scalar YAML key"),
                };
                local.insert(name, value);
            }
            merged.extend(local);
            Ok(Value::Object(merged))
        }
        _ => bail!("Unsupported YAML tag or alias"),
    }
}
