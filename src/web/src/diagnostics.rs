//! Limits checked on the server and used by both diagnostic forms.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;

pub const IPERF_PORT: u16 = 5201;
const TCP_BLOCK: std::ops::RangeInclusive<u32> = 1..=1048576;
const UDP_BLOCK: std::ops::RangeInclusive<u32> = 16..=65507;

pub fn ports(values: &mut Vec<u16>) -> Result<()> {
    ensure!(
        values.len() <= 16 && !values.contains(&0),
        "Некорректные TCP-порты"
    );
    let mut seen = HashSet::new();
    values.retain(|p| seen.insert(*p));
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Iperf {
    pub protocol: String,
    pub streams: u8,
    pub duration: u16,
    pub bandwidth_mbps: f64,
    pub block_size: Option<u32>,
}

impl Default for Iperf {
    fn default() -> Self {
        Self {
            protocol: "tcp".into(),
            streams: 1,
            duration: 10,
            bandwidth_mbps: 10.,
            block_size: None,
        }
    }
}
impl Iperf {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.protocol.as_str(), "tcp" | "udp")
                && (1..=16).contains(&self.streams)
                && (1..=300).contains(&self.duration)
                && (0.0..=1e6).contains(&self.bandwidth_mbps),
            "Проверьте параметры iperf3"
        );
        if let Some(b) = self.block_size {
            ensure!(TCP_BLOCK.contains(&b), "Проверьте значения полей");
            ensure!(
                self.protocol != "udp" || UDP_BLOCK.contains(&b),
                "Размер пакета UDP должен быть от 16 до 65507 байт"
            );
        }
        Ok(())
    }
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

pub(crate) fn defaults() -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&json!({
        "iperf":Iperf::default(),"port":IPERF_PORT,
        "tcp":[TCP_BLOCK.start(),TCP_BLOCK.end()],
        "udp":[UDP_BLOCK.start(),UDP_BLOCK.end()]
    }))
}

pub(crate) fn parse(data: &[u8]) -> serde_json::Result<Vec<u8>> {
    let text: String = serde_json::from_slice(data)?;
    let parsed = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '\u{feff}'))
        .filter(|s| !s.is_empty())
        .take(17)
        .map(|s| {
            if s.as_bytes()[0].is_ascii_digit() {
                s.parse::<u16>().ok()
            } else {
                None
            }
        })
        .collect::<Option<Vec<_>>>()
        .filter(|values| !values.is_empty())
        .and_then(|mut values| ports(&mut values).ok().map(|()| values));
    serde_json::to_vec(&parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_port_list_obeys_server_limits_before_deduplication() {
        let read = |s: &str| parse(&serde_json::to_vec(s).unwrap()).unwrap();
        assert_eq!(read("022; 443, 22\t65535"), b"[22,443,65535]");
        for value in ["-1", "+1", "", "0", "80,65536", "1.5", &"1;".repeat(17)] {
            assert_eq!(read(value), b"null");
        }
    }
}
