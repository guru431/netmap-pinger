use super::*;
use crate::{Store, accounts, api::router};
use axum::{body::to_bytes, http::Request};
use futures_util::StreamExt;
use std::sync::Arc;
use tower::ServiceExt;

fn application(managed: bool) -> Result<App> {
    let path = Path::new(":memory:");
    let mut store = Store::open(path)?;
    if managed {
        accounts::init_at(&mut store.db, 1200.)?;
        // Same synthetic token as the cross-language digest test.
        store.db.execute_batch(
            "INSERT INTO users(username,password_hash,admin) VALUES('viewer','fixture',0);
             INSERT INTO sessions VALUES('66d34fba71f8f450f7e45598853e53bfc23bbd129027cbb131a2f4ffd7878cd0',1,1800,1200,1200);
             INSERT INTO topology SELECT 2,revision,body FROM topology WHERE id=1;
             INSERT INTO map_users VALUES(1,1,1),(2,1,1);"
        )?;
    }
    let app = App::new(store, path, false, chrono_tz::UTC, None)?;
    app.core.lock().unwrap().clock = || 1200.;
    Ok(app)
}

#[tokio::test]
async fn conditional_requests_keep_asset_headers_and_never_hide_the_entry_page() -> Result<()> {
    let app = router(application(false)?);
    let get = |path| Request::get(path).header(header::HOST, "localhost");
    let url = "/static/app.js";
    let js = app.clone().oneshot(get(url).body(Body::empty())?).await?;
    assert_eq!(js.status(), StatusCode::OK);
    assert_eq!(js.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(
        js.headers()[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    let tag = js.headers()[header::ETAG].to_str()?.to_owned();
    let len = to_bytes(js.into_body(), usize::MAX).await?.len();
    let head = Request::head(url)
        .header(header::HOST, "localhost")
        .body(Body::empty())?;
    let response = app.clone().oneshot(head).await?;
    assert_eq!(response.headers()[header::CONTENT_LENGTH], len.to_string());
    assert_eq!(response.headers()[header::ETAG], tag);
    assert!(to_bytes(response.into_body(), 0).await?.is_empty());
    for candidate in [tag.clone(), format!(r#""stale", W/{tag}"#), "*".into()] {
        let request = get(url)
            .header(header::IF_NONE_MATCH, candidate)
            .body(Body::empty())?;
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(response.headers()[header::ETAG], tag);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        assert!(to_bytes(response.into_body(), 0).await?.is_empty());
    }
    let other = get("/static/pwa/icon-192.png")
        .header(header::IF_NONE_MATCH, &tag)
        .body(Body::empty())?;
    let icon = app.clone().oneshot(other).await?;
    assert_eq!(icon.status(), StatusCode::OK);
    assert_eq!(icon.headers()[header::CONTENT_TYPE], "image/png");
    assert_ne!(icon.headers()[header::ETAG], tag);
    let wasm = app
        .clone()
        .oneshot(get("/static/netmap.wasm").body(Body::empty())?)
        .await?;
    assert_eq!(wasm.headers()[header::CONTENT_TYPE], "application/wasm");
    assert_ne!(wasm.headers()[header::ETAG], tag);
    assert!(
        to_bytes(wasm.into_body(), usize::MAX)
            .await?
            .starts_with(b"\0asm")
    );
    let root = get("/")
        .header(header::IF_NONE_MATCH, "*")
        .body(Body::empty())?;
    let index = app.oneshot(root).await?;
    assert_eq!(index.status(), StatusCode::OK);
    let policy = index.headers()["content-security-policy"].to_str()?;
    assert!(policy.contains("'wasm-unsafe-eval'"));
    assert!(!policy.contains("'unsafe-eval'"));
    assert_eq!(index.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        to_bytes(index.into_body(), usize::MAX).await?.as_ref(),
        STATIC.get_file("index.html").unwrap().contents()
    );
    Ok(())
}

#[tokio::test]
async fn cache_validation_follows_the_host_and_proxy_boundary() -> Result<()> {
    let mut app = application(false)?;
    app.proxy = true;
    for (host, forwarded, status) in [
        ("invalid.example", "https", 400),
        ("localhost", "http", 403),
        ("localhost", "https", 304),
    ] {
        let request = Request::get("/static/app.css")
            .header(header::HOST, host)
            .header("x-forwarded-proto", forwarded)
            .header(header::IF_NONE_MATCH, "*")
            .body(Body::empty())?;
        let response = router(app.clone()).oneshot(request).await?;
        assert_eq!(response.status().as_u16(), status);
    }
    Ok(())
}

#[tokio::test]
async fn range_selection_respects_both_validators_and_head() -> Result<()> {
    let url = "/static/app.js";
    let data = STATIC.get_file("app.js").unwrap().contents();
    let mut headers = HeaderMap::new();
    let full = asset(url, &Method::GET, &headers)?;
    assert_eq!(full.headers()[header::ACCEPT_RANGES], "bytes");
    let tag = &full.headers()[header::ETAG];
    if let Some(date) = full.headers().get(header::LAST_MODIFIED) {
        headers.insert(header::IF_MODIFIED_SINCE, date.clone());
        assert_eq!(
            asset(url, &Method::GET, &headers)?.status(),
            StatusCode::NOT_MODIFIED
        );
        headers.insert(header::IF_NONE_MATCH, r#""stale""#.parse()?);
        assert_eq!(asset(url, &Method::GET, &headers)?.status(), StatusCode::OK);
        headers.clear();
        headers.insert(header::IF_RANGE, date.clone());
        headers.insert(header::RANGE, "bytes=-4".parse()?);
        let response = asset(url, &Method::GET, &headers)?;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            to_bytes(response.into_body(), 4).await?.as_ref(),
            &data[data.len() - 4..]
        );
    }
    headers.insert(header::IF_RANGE, tag.clone());
    headers.insert(header::RANGE, "bytes=3-5,0-2,4-7".parse()?);
    for method in [Method::GET, Method::HEAD] {
        let response = asset(url, &method, &headers)?;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers()[header::CONTENT_RANGE],
            format!("bytes 0-7/{}", data.len())
        );
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "8");
        let end = if method == Method::HEAD { 0 } else { 8 };
        assert_eq!(
            to_bytes(response.into_body(), 8).await?.as_ref(),
            &data[..end]
        );
    }
    headers.insert(header::IF_RANGE, format!("W/{}", tag.to_str()?).parse()?);
    assert_eq!(asset(url, &Method::GET, &headers)?.status(), StatusCode::OK);
    headers.clear();
    headers.insert(header::RANGE, "bytes=8-5".parse()?);
    assert_eq!(
        asset(url, &Method::GET, &headers)?.status(),
        StatusCode::BAD_REQUEST
    );
    headers.insert(header::RANGE, format!("bytes={}-", data.len()).parse()?);
    let response = asset(url, &Method::GET, &headers)?;
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        response.headers()[header::CONTENT_RANGE],
        format!("bytes */{}", data.len())
    );
    headers.insert(
        header::RANGE,
        format!("bytes={}0-1", "1-2,".repeat(100)).parse()?,
    );
    assert_eq!(asset(url, &Method::GET, &headers)?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn watch_streams_only_to_authorized_readers_of_the_initial_map() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = Arc::new(temp.path().join("watch.json"));
    let index = format!(r#"{{"reports":["{}"]}}"#, "x".repeat(CHUNK as usize));
    std::fs::write(path.as_ref(), &index)?;
    let cookie = format!("netmap_session={}", "a".repeat(43));
    let get =
        |id: u8| Request::get(format!("/api/watch?map_id={id}")).header(header::HOST, "localhost");
    let mut local = application(false)?;
    local.watch = Some(path.clone());
    assert_eq!(
        router(local)
            .oneshot(get(1).body(Body::empty())?)
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut app = application(true)?;
    app.watch = Some(path);
    let service = router(app.clone());
    let anonymous = service.clone().oneshot(get(1).body(Body::empty())?).await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let signed_in = |id| get(id).header(header::COOKIE, &cookie).body(Body::empty());
    let mut request = signed_in(2)?;
    request
        .headers_mut()
        .insert(header::RANGE, "bytes=0-4".parse()?);
    let other = service.clone().oneshot(request).await?;
    assert_eq!(other.status(), StatusCode::NOT_FOUND);
    assert!(!other.headers().contains_key("x-netmap-error"));
    let response = service.clone().oneshot(signed_in(1)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        index.len().to_string()
    );
    let tag = response.headers()[header::ETAG].clone();
    let mut body = response.into_body().into_data_stream();
    let first = body.next().await.unwrap()?;
    assert_eq!(first.len(), CHUNK as usize);
    assert!(app.core.try_lock().is_ok());
    let last = body.next().await.unwrap()?;
    assert_eq!([first.as_ref(), last.as_ref()].concat(), index.as_bytes());
    assert!(body.next().await.is_none());

    let mut request = signed_in(1)?;
    request.headers_mut().insert(header::IF_RANGE, tag);
    request
        .headers_mut()
        .insert(header::RANGE, "bytes=-4,0-7".parse()?);
    let partial = service.oneshot(request).await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    let boundary = partial.headers()[header::CONTENT_TYPE]
        .to_str()?
        .strip_prefix("multipart/byteranges; boundary=")
        .unwrap();
    let size = index.len();
    let mut expected = String::new();
    for (a, b) in [(0, 8), (size - 4, size)] {
        expected.push_str(&format!("--{boundary}\r\nContent-Type: application/json\r\nContent-Range: bytes {a}-{}/{size}\r\n\r\n{}\r\n", b-1,&index[a..b]));
    }
    expected.push_str(&format!("--{boundary}--"));
    assert_eq!(
        partial.headers()[header::CONTENT_LENGTH],
        expected.len().to_string()
    );
    assert_eq!(
        to_bytes(partial.into_body(), expected.len())
            .await?
            .as_ref(),
        expected.as_bytes()
    );
    Ok(())
}
