//! Input forms accepted by non-strict Pydantic fields in Netmap JSON.
//! Diagnostic ports, iperf options and Netwatch thresholds stay strict.
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::Value;
use std::borrow::Cow;

pub fn flag(input: &str) -> Option<bool> {
    match input.to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "t" | "yes" | "y" => Some(true),
        "false" | "0" | "off" | "f" | "no" | "n" => Some(false),
        _ => None,
    }
}

pub fn boolean<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    match Value::deserialize(d)? {
        Value::Bool(v) => Some(v),
        Value::Number(v) => match v.as_f64() {
            Some(0.) => Some(false),
            Some(1.) => Some(true),
            _ => None,
        },
        Value::String(s) => flag(&s),
        _ => None,
    }
    .ok_or_else(|| D::Error::custom("expected boolean"))
}

fn decimal(input: &str) -> Option<Cow<'_, str>> {
    if input.bytes().any(|b| b < 32) {
        return None;
    }
    let s = input.trim();
    if !s.contains('_') {
        return Some(Cow::Borrowed(s));
    }
    let digits = s.as_bytes();
    if s.match_indices('_').any(|(i, _)| {
        i == 0
            || !digits[i - 1].is_ascii_digit()
            || !digits.get(i + 1).is_some_and(u8::is_ascii_digit)
    }) {
        return None;
    }
    Some(Cow::Owned(s.replace('_', "")))
}

pub fn whole_number(input: &str) -> Option<i64> {
    let s = decimal(input)?;
    match s.split_once('.') {
        Some((n, zeros))
            if !zeros.is_empty()
                && zeros.bytes().all(|b| b == b'0')
                && !input.split_once('.')?.1.contains('_') =>
        {
            n.parse().ok()
        }
        _ => s.parse().ok(),
    }
}

fn whole(value: Value) -> Option<i64> {
    match value {
        Value::Bool(v) => Some(i64::from(v)),
        Value::Number(v) if v.is_f64() => {
            let n = v.as_f64()?;
            (n.fract() == 0. && (i64::MIN as f64..-(i64::MIN as f64)).contains(&n))
                .then_some(n as i64)
        }
        Value::Number(v) => v.as_i64(),
        Value::String(s) => whole_number(&s),
        _ => None,
    }
}

pub fn integer<'de, D: Deserializer<'de>, T: TryFrom<i64>>(d: D) -> Result<T, D::Error> {
    whole(Value::deserialize(d)?)
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| D::Error::custom("expected integer"))
}

pub fn optional_integer<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Option::<Value>::deserialize(d)?
        .map(|v| whole(v).ok_or_else(|| D::Error::custom("expected integer")))
        .transpose()
}

pub fn decimal_number(input: &str) -> Option<f64> {
    decimal(input)?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

pub fn float<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
    match Value::deserialize(d)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => decimal_number(&s),
        Value::Bool(v) => Some(f64::from(v)),
        _ => None,
    }
    .filter(|n| n.is_finite())
    .ok_or_else(|| D::Error::custom("expected finite number"))
}

pub(super) fn points<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[f64; 2]>, D::Error> {
    #[derive(Deserialize)]
    struct Coordinate(#[serde(deserialize_with = "float")] f64);
    Ok(Vec::<[Coordinate; 2]>::deserialize(d)?
        .into_iter()
        .map(|[x, y]| [x.0, y.0])
        .collect())
}
