//! Public embedded files and the account-only Watch index.
use super::{Access, App, fail, missing};
use anyhow::{Result, ensure};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use httpdate::HttpDate;
use include_dir::{Dir, include_dir};
use ring::digest::{SHA256, digest};
use std::{
    collections::HashMap,
    path::Path,
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::fs;

mod ranges;
use ranges::Source;

struct Asset {
    data: &'static [u8],
    etag: String,
    modified: Option<HttpDate>,
}

fn http_date(time: SystemTime) -> Option<HttpDate> {
    // HttpDate accepts only years 1970 through 9999.
    (time.duration_since(UNIX_EPOCH).ok()?.as_secs() < 253_402_300_800).then(|| time.into())
}

// A content tag survives rebuilds with unchanged assets, including builds
// on filesystems where include_dir cannot collect all metadata.
static STATIC: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/netmap/static");
static ASSETS: LazyLock<HashMap<&'static Path, Asset>> = LazyLock::new(|| {
    let mut files = HashMap::new();
    let mut add = |name, data: &'static [u8], modified| {
        let hash = URL_SAFE_NO_PAD.encode(digest(&SHA256, data).as_ref());
        files.insert(
            name,
            Asset {
                data,
                etag: format!(r#""{hash}""#),
                modified,
            },
        );
    };
    add(
        Path::new("netmap.wasm"),
        include_bytes!(concat!(
            env!("OUT_DIR"),
            "/wasm32-unknown-unknown/browser/netmap_core.wasm"
        )),
        None,
    );
    let mut pending = vec![&STATIC];
    while let Some(dir) = pending.pop() {
        pending.extend(dir.dirs());
        for file in dir.files() {
            add(
                file.path(),
                file.contents(),
                file.metadata().and_then(|m| http_date(m.modified())),
            );
        }
    }
    files
});

fn not_modified(headers: &HeaderMap, asset: &Asset) -> bool {
    if !headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .any(|v| !v.is_empty())
    {
        return headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok()?.parse::<HttpDate>().ok())
            .is_some_and(|date| asset.modified.is_some_and(|modified| modified <= date));
    }
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|list| {
            list.trim() == "*"
                || list
                    .split(',')
                    .map(str::trim)
                    .any(|tag| tag.strip_prefix("W/").unwrap_or(tag) == asset.etag)
        })
}

pub(super) fn asset(path: &str, method: &Method, headers: &HeaderMap) -> Result<Response> {
    let name = if path == "/" {
        "index.html"
    } else {
        path.strip_prefix("/static/").ok_or_else(missing)?
    };
    if method != Method::GET && method != Method::HEAD {
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET, HEAD")
            .body(Body::empty())?);
    }
    let mime = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        Some("webmanifest") => "application/manifest+json",
        _ => return Err(missing()),
    };
    let asset = ASSETS.get(Path::new(name)).ok_or_else(missing)?;
    if path != "/" && not_modified(headers, asset) {
        return Ok(Response::builder()
            .header(header::ETAG, asset.etag.as_str())
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())?);
    }
    Source::Embedded(asset.data).response(
        headers,
        method == Method::HEAD,
        mime,
        &asset.etag,
        asset.modified,
    )
}

const CHUNK: u64 = 64 * 1024;

pub(super) async fn watch(app: &App, access: Access, headers: &HeaderMap) -> Result<Response> {
    let unavailable = || fail(404, "Индекс watch недоступен");
    app.work(move |core| {
        let scope = access.resolve(core, "GET", "/api/watch")?;
        ensure!(scope.user.is_some() && scope.id == 1, unavailable());
        Ok(())
    })
    .await?;

    // Both the filesystem and a slow reader must stay outside the writer lock.
    let path = app.watch.as_deref().ok_or_else(unavailable)?;
    ensure!(
        fs::metadata(path).await.is_ok_and(|m| m.is_file()),
        unavailable()
    );
    let file = fs::File::open(path).await.map_err(|_| unavailable())?;
    let metadata = file.metadata().await?;
    ensure!(metadata.is_file(), unavailable());
    let modified = metadata.modified()?;
    let stamp = modified
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let etag = format!(r#""{stamp:x}-{:x}""#, metadata.len());
    Source::Watch(file, metadata.len()).response(
        headers,
        false,
        "application/json",
        &etag,
        http_date(modified),
    )
}

#[cfg(test)]
mod tests;
