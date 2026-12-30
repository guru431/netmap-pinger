use super::{Body, Bytes, CHUNK, HeaderMap, HttpDate, Response, Result, StatusCode, header};
use futures_util::stream;
use std::{
    collections::VecDeque,
    io::{self, SeekFrom},
    ops::Range,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
};

pub(super) enum Source {
    Embedded(&'static [u8]),
    Watch(File, u64),
}

enum Part {
    Text(Bytes),
    Data(Range<u64>),
}

fn bounds(part: &str, size: u64) -> Option<Range<u64>> {
    let (a, b) = part.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    let number = |s: &str| match s.parse::<u64>() {
        Ok(n) => Some(n),
        Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => Some(u64::MAX),
        _ => None,
    };
    if a.is_empty() {
        return Some(size.saturating_sub(number(b)?)..size);
    }
    let end = if b.is_empty() {
        size
    } else {
        number(b)?.saturating_add(1).min(size)
    };
    Some(number(a)?..end)
}

fn parse(raw: &str, size: u64) -> Result<Vec<Range<u64>>, (StatusCode, &'static str)> {
    let bad = StatusCode::BAD_REQUEST;
    let (units, values) = raw
        .split_once('=')
        .ok_or((bad, "Malformed range header."))?;
    if !units.trim().eq_ignore_ascii_case("bytes") {
        return Err((bad, "Only support bytes range"));
    }
    // Match FileResponse's cap before parsing, allocating or merging parts.
    if values.matches(',').count() >= 100 {
        return Ok(Vec::new());
    }
    let mut ranges: Vec<_> = values.split(',').filter_map(|s| bounds(s, size)).collect();
    if ranges.is_empty() {
        return Err((bad, "Range header: range must be requested"));
    }
    if ranges.iter().any(|r| r.start >= size) {
        return Err((StatusCode::RANGE_NOT_SATISFIABLE, ""));
    }
    if ranges.iter().any(Range::is_empty) {
        return Err((bad, "Range header: start must be less than end"));
    }
    ranges.sort_unstable_by_key(|r| r.start);
    let mut merged = Vec::<Range<u64>>::new();
    for r in ranges {
        if let Some(last) = merged.last_mut().filter(|last| r.start <= last.end) {
            last.end = last.end.max(r.end);
        } else {
            merged.push(r);
        }
    }
    Ok(merged)
}

impl Source {
    pub(super) fn response(
        self,
        headers: &HeaderMap,
        head: bool,
        mime: &str,
        etag: &str,
        modified: Option<HttpDate>,
    ) -> Result<Response> {
        let size = match &self {
            Self::Embedded(bytes) => bytes.len() as u64,
            Self::Watch(_, size) => *size,
        };
        let mut response = Response::builder()
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::ETAG, etag);
        let date = modified.map(|stamp| stamp.to_string());
        if let Some(date) = &date {
            response = response.header(header::LAST_MODIFIED, date);
        }
        let requested = headers.get(header::RANGE).filter(|_| {
            headers
                .get(header::IF_RANGE)
                .is_none_or(|v| v == etag || date.as_deref().is_some_and(|date| v == date))
        });
        let ranges = match requested.map(|v| parse(v.to_str().unwrap_or(""), size)) {
            None => Vec::new(),
            Some(Ok(ranges)) => ranges,
            Some(Err((status, message))) => {
                let mut error = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
                if status == StatusCode::RANGE_NOT_SATISFIABLE {
                    error = error.header(header::CONTENT_RANGE, format!("bytes */{size}"));
                }
                return Ok(error
                    .header(header::CONTENT_LENGTH, message.len())
                    .body(if head {
                        Body::empty()
                    } else {
                        Body::from(message)
                    })?);
            }
        };
        let mut parts = VecDeque::new();
        let label = |r: &Range<u64>| format!("bytes {}-{}/{size}", r.start, r.end - 1);
        if !ranges.is_empty() {
            response = response.status(StatusCode::PARTIAL_CONTENT);
        }
        if ranges.len() < 2 {
            response = response.header(header::CONTENT_TYPE, mime);
            if let Some(range) = ranges.first() {
                response = response.header(header::CONTENT_RANGE, label(range));
            }
            parts.push_back(Part::Data(ranges.into_iter().next().unwrap_or(0..size)));
        } else {
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("{e}"))?;
            let boundary = format!("{:032x}", u128::from_le_bytes(random));
            response = response.header(
                header::CONTENT_TYPE,
                format!("multipart/byteranges; boundary={boundary}"),
            );
            for range in ranges {
                parts.push_back(Part::Text(
                    format!(
                        "--{boundary}\r\nContent-Type: {mime}\r\nContent-Range: {}\r\n\r\n",
                        label(&range)
                    )
                    .into(),
                ));
                parts.push_back(Part::Data(range));
                parts.push_back(Part::Text(Bytes::from_static(b"\r\n")));
            }
            parts.push_back(Part::Text(format!("--{boundary}--").into()));
        }
        let length: u64 = parts
            .iter()
            .map(|p| match p {
                Part::Data(r) => r.end - r.start,
                Part::Text(bytes) => bytes.len() as u64,
            })
            .sum();
        Ok(response
            .header(header::CONTENT_LENGTH, length)
            .body(if head || length == 0 {
                Body::empty()
            } else {
                self.body(parts)
            })?)
    }

    fn body(self, parts: VecDeque<Part>) -> Body {
        // Multipart headers are small. File data is fetched only as the
        // HTTP client consumes each chunk, with one seek per disjoint range.
        Body::from_stream(stream::try_unfold(
            (self, parts, 0),
            |(mut source, mut parts, mut offset)| async move {
                let Some(part) = parts.pop_front() else {
                    return Ok::<_, io::Error>(None);
                };
                let bytes = match part {
                    Part::Text(bytes) => bytes,
                    Part::Data(r) => match source {
                        Self::Embedded(data) => {
                            Bytes::from_static(&data[r.start as usize..r.end as usize])
                        }
                        Self::Watch(ref mut file, _) => {
                            if r.start != offset {
                                file.seek(SeekFrom::Start(r.start)).await?;
                            }
                            let n = (r.end - r.start).min(CHUNK);
                            let mut bytes = vec![0; n as usize];
                            file.read_exact(&mut bytes).await?;
                            offset = r.start + n;
                            if offset < r.end {
                                parts.push_front(Part::Data(offset..r.end));
                            }
                            Bytes::from(bytes)
                        }
                    },
                };
                Ok(Some((bytes, (source, parts, offset))))
            },
        ))
    }
}
