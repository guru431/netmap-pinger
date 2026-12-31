use super::*;
use api::Query;
use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request},
};
use history::Filters;
use monitor::Sample;
use serde_json::{Value, json};
use tower::ServiceExt;

fn flush(c: &mut Core, revision: i64, batch: &mut [(String, Sample)]) -> Result<bool> {
    let map = Map {
        db: &c.store.db,
        id: 1,
    };
    c.maps
        .get_mut(&1)
        .unwrap()
        .flush(map, c.clock, revision, batch)
}
fn fixture() -> App {
    let path = Path::new(":memory:");
    let app = App::new(
        Store::open(path).unwrap(),
        path,
        false,
        chrono_tz::UTC,
        None,
    )
    .unwrap();
    app.core.lock().unwrap().clock = || 1200.;
    app
}
#[test]
fn cli_separates_socket_and_offline_modes() {
    let proxy = Args::try_parse_from([
        "netmap-pinger",
        "--fd",
        "3",
        "--root-path",
        "/netmap",
        "--db",
        "test.sqlite",
    ])
    .unwrap();
    assert_eq!(proxy.fd, Some(3));
    for combination in [
        ["--fd", "3", "--port", "80"],
        ["--db", "x", "--root-path", "/site"],
        ["--db", "x", "--create-admin", "rehearse"],
    ] {
        assert!(Args::try_parse_from(std::iter::once("netmap-pinger").chain(combination)).is_err());
    }
}

#[test]
fn policy_change_retires_old_collector_and_clears_its_permissions() -> Result<()> {
    let app = fixture();
    let mut c = app.core.lock().unwrap();
    c.store
        .db
        .execute_batch("CREATE TABLE map_probe_policy(map_id,networks);")?;
    let old = c.maps[&1].lifetime.subscribe();
    let serial = c.maps[&1].serial;
    c.store
        .db
        .execute("INSERT INTO map_probe_policy VALUES(1,'[]')", [])?;
    c.sync_maps()?;
    assert!(old.has_changed().is_err());
    assert_ne!(serial, c.maps[&1].serial);
    assert!(c.maps[&1].policy.blocked());
    Ok(())
}
fn graph() -> Value {
    json!({"nodes":[{"id":"a","name":"Маршрутизатор","site":"HQ","addresses":["192.0.2.1","HOST.EXAMPLE."],
        "address_channels":{"host.example":"wan"},"tcp_ports":[80,80,443],"x":30,"y":50}]})
}
pub(super) async fn request(
    app: &App,
    method: &str,
    url: &str,
    data: Value,
    generation: Option<&str>,
) -> (u16, HeaderMap, Value) {
    request_with_headers(app, method, url, data, generation, &[]).await
}

async fn request_with_headers(
    app: &App,
    method: &str,
    url: &str,
    data: Value,
    generation: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(url)
        .header("content-type", "application/json")
        .header("host", "localhost");
    if let Some(g) = generation {
        req = req
            .header("x-netmap-request", "1")
            .header("x-netmap-generation", g)
    }
    for &(key, value) in headers {
        req = req.header(key, value);
    }
    let res = api::router(app.clone())
        .oneshot(req.body(Body::from(data.to_string())).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let raw = to_bytes(body, model::MAX_BODY).await.unwrap();
    (
        parts.status.as_u16(),
        parts.headers,
        serde_json::from_slice(&raw).unwrap_or_default(),
    )
}

fn managed_fixture() -> Result<App> {
    let path = Path::new(":memory:");
    let mut store = Store::open(path)?;
    accounts::init_at(&mut store.db, 1200.)?;
    let hash = "10$000102030405060708090a0b0c0d0e0feb3bf4596fb1cadf901952987b5cc5c542514894ce6803e616afb74ef9ac8da4";
    store.db.execute(
        "INSERT INTO users(username,password_hash,admin) VALUES('admin',?1,1),('member',?1,0)",
        [hash],
    )?;
    let app = App::new(store, path, false, chrono_tz::UTC, None)?;
    app.core.lock().unwrap().clock = || 1200.;
    Ok(app)
}

struct Session<'a> {
    app: &'a App,
    cookie: String,
}

impl<'a> Session<'a> {
    async fn login(app: &'a App, name: &str) -> Result<Self> {
        // A direct client cannot opt into the private proxy's cookie scope.
        let (status, headers, _) = request_with_headers(
            app,
            "POST",
            "/api/login",
            json!({"username":name,"password":"synthetic-user"}),
            Some(&app.generation),
            &[
                ("x-forwarded-proto", "https"),
                ("x-forwarded-prefix", "/other"),
                ("x-forwarded-for", "192.0.2.77"),
            ],
        )
        .await;
        assert_eq!(status, 200);
        let cookie = headers["set-cookie"].to_str()?;
        assert!(cookie.starts_with("netmap_session="));
        assert!(cookie.ends_with("; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax"));
        Ok(Self {
            app,
            cookie: cookie.split(';').next().unwrap().to_owned(),
        })
    }

    async fn call(&self, method: &str, path: &str, data: Value, expected: u16) -> Value {
        let (status, headers, response) = request_with_headers(
            self.app,
            method,
            path,
            data,
            Some(&self.app.generation),
            &[("cookie", &self.cookie)],
        )
        .await;
        assert_eq!(status, expected, "{method} {path}: {response}");
        if expected == 404 {
            assert_eq!(headers["x-netmap-error"], "map-unavailable", "{path}");
        }
        response
    }

    async fn get(&self, path: &str) -> Value {
        self.call("GET", path, Value::Null, 200).await
    }
}

#[tokio::test]
async fn shared_edits_protect_mail_and_revocation_blocks_cached_reads() -> Result<()> {
    let app = managed_fixture()?;
    for path in ["/api/state", "/api/export", "/api/watch"] {
        assert_eq!(request(&app, "GET", path, Value::Null, None).await.0, 401);
    }
    let (status, _, health) = request(&app, "GET", "/api/health", Value::Null, None).await;
    assert_eq!(status, 503);
    let public = [
        "alive",
        "ready",
        "status",
        "last_completed",
        "last_progress",
    ];
    assert_eq!(health.as_object().unwrap().len(), public.len());
    assert!(public.iter().all(|key| health.get(key).is_some()));

    let admin = Session::login(&app, "admin").await?;
    let member = Session::login(&app, "member").await?;
    let mut draft = graph();
    draft["settings"] =
        json!({"netwatch_recipient":"private@example.invalid","netwatch_minutes":15});
    let saved = admin.call("PUT", "/api/map", draft, 200).await;
    let access = "/api/admin/maps/1/access";
    let grant = |level: Value| json!({"kind":"user","principal_id":2,"access":level});
    admin.call("PUT", access, grant(json!("view")), 200).await;
    let mut state = member.get("/api/state").await;
    assert_eq!(state["graph"]["settings"]["netwatch_recipient"], "");
    assert_eq!(
        member.get("/api/export").await["settings"]["netwatch_recipient"],
        ""
    );
    let operations = member.get("/api/operations").await;
    assert!(operations["storage"].is_null() && operations["mail"].is_null());
    for (method, path) in [
        ("GET", "/api/map/versions"),
        ("POST", "/api/diagnostics"),
        ("POST", "/api/netwatch/test"),
    ] {
        member.call(method, path, json!({}), 403).await;
    }
    admin.call("PUT", access, grant(json!("edit")), 200).await;
    let draft = &mut state["graph"];
    draft["name"] = json!("Edited");
    draft["nodes"][0]["netwatch"] = json!(false);
    draft["settings"]["netwatch_recipient"] = json!("ignored@example.invalid");
    draft["settings"]["netwatch_minutes"] = json!(42);
    let edited = member
        .call("PUT", "/api/map?import_revision=1", draft.take(), 200)
        .await;
    assert_eq!(edited["nodes"][0]["netwatch"], true);
    assert_eq!(edited["settings"]["netwatch_recipient"], "");
    assert_eq!(
        member.get("/api/map/versions/1").await["settings"]["netwatch_recipient"],
        ""
    );
    assert_eq!(
        admin.get("/api/export").await["settings"],
        saved["settings"]
    );
    let window =
        json!({"site":"HQ","reason":"Fixture","since":1000,"until":1300,"suppress_mail":true});
    member
        .call("POST", "/api/maintenance", window.clone(), 403)
        .await;
    let id = admin.call("POST", "/api/maintenance", window, 201).await["id"].clone();
    member
        .call(
            "DELETE",
            &format!("/api/maintenance/{id}"),
            Value::Null,
            403,
        )
        .await;

    let latest = member.get("/api/state").await;
    let cached = format!(
        "/api/state?map_id=1&generation={}&revision={}&state_version={}",
        app.generation,
        latest["revision"],
        latest["state_version"].as_str().unwrap()
    );
    assert!(member.get(&cached).await.get("graph").is_none());
    admin.call("PUT", access, grant(Value::Null), 200).await;
    member.call("GET", &cached, Value::Null, 404).await;
    Ok(())
}

#[tokio::test]
async fn personal_reports_stay_private_and_over_quota_imports_roll_back() -> Result<()> {
    let app = managed_fixture()?;
    let admin = Session::login(&app, "admin").await?;
    let owner = Session::login(&app, "member").await?;
    let created = owner
        .call("POST", "/api/maps", json!({"name":"Private"}), 201)
        .await;
    let id = created["id"].as_i64().unwrap();
    let before = owner.get("/api/export").await;
    let quota = owner.get("/api/maps").await["quota"].clone();
    assert_eq!(before["name"], "Private");
    for path in [
        "state",
        "statistics",
        "history",
        "history/sites",
        "map/versions",
        "export",
        "maintenance",
        "watch",
    ] {
        admin
            .call("GET", &format!("/api/{path}?map_id={id}"), Value::Null, 404)
            .await;
    }
    let limit = quota["target_limit"].as_u64().unwrap();
    let mut proposed = graph();
    proposed["nodes"][0]["address_channels"] = json!({});
    proposed["nodes"][0]["addresses"] = json!(
        (0..=limit)
            .map(|i| format!("host{i}.invalid"))
            .collect::<Vec<_>>()
    );
    let preview = owner
        .call("POST", "/api/map/preview", proposed.clone(), 200)
        .await;
    assert_eq!(preview["quota"]["blocked"], true);
    let refused = owner
        .call("PUT", "/api/map?import_revision=0", proposed, 409)
        .await;
    assert_eq!(refused["detail"]["params"], json!([limit]));
    assert_eq!(owner.get("/api/map/versions").await["versions"], json!([]));
    assert_eq!(owner.get("/api/export").await, before);
    assert_eq!(owner.get("/api/maps").await["quota"], quota);
    let audit = admin
        .get(&format!("/api/admin/audit?map_id={id}&action=import"))
        .await;
    assert_eq!(audit["entries"], json!([]));
    let c = app.core.lock().unwrap();
    for table in ["probe_bindings", "probe_memberships", "node_context"] {
        assert!(
            !c.store
                .db
                .prepare(&format!("SELECT 1 FROM {table} WHERE map_id=?"))?
                .exists([id])?
        );
    }
    Ok(())
}

#[tokio::test]
async fn personal_maps_require_explicit_local_access_and_suspend_checks_on_archive() -> Result<()> {
    let app = managed_fixture()?;
    let admin = Session::login(&app, "admin").await?;
    let owner = Session::login(&app, "member").await?;
    let created = owner
        .call("POST", "/api/maps", json!({"name":"Private"}), 201)
        .await;
    let id = created["id"].as_i64().unwrap();
    let policy = format!("/api/admin/maps/{id}/probe-policy");
    let check = "/api/map/target-check";
    let target = |ip: &str| json!({"target":ip});
    let local = "::ffff:127.0.0.1";
    assert_eq!(
        owner.call("POST", check, target("192.0.2.1"), 200).await["status"],
        "denied"
    );
    let update = admin
        .call("PUT", &policy, json!({"revision":0,"networks":null}), 200)
        .await;
    for ip in [local, "::1", "169.254.1.1", "fe80::1", "ff02::1", "0.0.0.0"] {
        assert_eq!(
            owner.call("POST", check, target(ip), 200).await["status"],
            "denied",
            "{ip}"
        );
    }
    assert_eq!(
        owner.call("POST", check, target("192.0.2.1"), 200).await["status"],
        "allowed"
    );
    let explicit = json!({"revision":update["revision"],"networks":["127.0.0.0/8"]});
    admin.call("PUT", &policy, explicit, 200).await;
    assert_eq!(
        owner.call("POST", check, target(local), 200).await["status"],
        "allowed"
    );
    let refused = owner.call("PUT", "/api/map", graph(), 422).await;
    assert_eq!(refused["detail"]["params"], json!(["192.0.2.1"]));
    owner
        .call(
            "PUT",
            &format!("/api/maps/{id}/archive"),
            json!({"archived":true}),
            200,
        )
        .await;
    owner
        .call("POST", &format!("{check}?map_id={id}"), target(local), 409)
        .await;
    Ok(())
}

#[tokio::test]
async fn cross_site_access_and_deployment_during_upload_block_writes() -> Result<()> {
    let mut app = fixture();
    let dir = tempfile::tempdir()?;
    let guard = dir.path().join("fixture.sqlite.deploying");
    app.guard = Some(guard.clone());
    for (method, path) in [("GET", "/api/history?download=true"), ("PUT", "/api/map")] {
        let result = request_with_headers(
            &app,
            method,
            path,
            graph(),
            Some(&app.generation),
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
        assert_eq!(result.0, 403);
    }
    let req = Request::put("/api/map")
        .header("host", "localhost")
        .header("x-netmap-request", "1")
        .header("content-type", "application/json")
        .body(Body::from_stream(futures_util::stream::once(async move {
            std::fs::write(guard, "")?;
            Ok::<_, std::io::Error>(graph().to_string())
        })))?;
    let response = api::router(app.clone()).oneshot(req).await?;
    assert_eq!(response.status(), 503);
    let (status, _, graph) = request(&app, "GET", "/api/export", Value::Null, None).await;
    assert_eq!(status, 200);
    assert_eq!(graph["revision"], 0);
    Ok(())
}
#[tokio::test]
async fn declared_size_and_streamed_body_use_the_same_route_limit() {
    let app = fixture();
    for (url, size, status) in [
        ("/api/map/addresses", 512 * 1024 + 1, 413),
        ("/api/diagnostics", 8193, 413),
        ("/api/map?map_id=2", model::MAX_BODY + 1, 404),
        ("/api/map/preview", model::MAX_BODY + 1, 413),
    ] {
        let body = Body::from_stream(futures_util::stream::poll_fn(
            |_| -> std::task::Poll<Option<Result<String, std::io::Error>>> {
                panic!("rejected request body was polled")
            },
        ));
        let res = api::router(app.clone())
            .oneshot(
                Request::post(url)
                    .header("host", "localhost")
                    .header("content-type", "application/json")
                    .header("content-length", size)
                    .header("x-netmap-request", "1")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), status);
    }
    let req = Request::post("/api/maintenance")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("x-netmap-request", "1")
        .body(Body::from_stream(futures_util::stream::iter([
            Ok::<_, std::io::Error>(" ".repeat(4096)),
            Ok(" ".to_owned()),
        ])))
        .unwrap();
    assert_eq!(api::router(app).oneshot(req).await.unwrap().status(), 413);
}

#[tokio::test]
async fn map_body_requires_json_after_authorization() {
    let app = fixture();
    for (url, content, expected) in [
        ("/api/map?map_id=2", None, 404),
        ("/api/map", None, 422),
        ("/api/map", Some("text/plain"), 422),
        (
            "/api/map",
            Some("Application/vnd.netmap+json; charset=UTF-8"),
            200,
        ),
    ] {
        let mut req = Request::builder()
            .method("PUT")
            .uri(url)
            .header("host", "localhost")
            .header("x-netmap-request", "1");
        if let Some(content) = content {
            req = req.header("content-type", content);
        }
        let res = api::router(app.clone())
            .oneshot(req.body(Body::from(graph().to_string())).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), expected, "{url} {content:?}");
    }
}

#[tokio::test]
async fn map_boundary_and_conflicts() {
    let app = fixture();
    let g = Some(app.generation.as_ref());
    let put = |epoch| request(&app, "PUT", "/api/map", graph(), epoch);
    assert_eq!(put(None).await.0, 403);
    let stale = put(Some("old")).await;
    assert_eq!(stale.0, 409);
    assert_eq!(stale.1["x-netmap-error"], "revision-conflict");
    let lost = request(&app, "PUT", "/api/map?map_id=2", json!({}), g).await;
    assert_eq!(lost.1["x-netmap-error"], "map-unavailable");
    let saved = put(g).await;
    assert_eq!(saved.0, 200);
    assert_eq!(saved.2["nodes"][0]["addresses"][1], "host.example");
    assert_eq!(saved.2["nodes"][0]["tcp_ports"], json!([80, 443]));
    assert_eq!(put(g).await.0, 409);
    let snapshot = request(&app, "GET", "/api/state", Value::Null, None)
        .await
        .2;
    assert_eq!(snapshot["counts"]["unknown"], 1);
    let url = format!(
        "/api/state?generation={}&revision=1&state_version={}",
        app.generation,
        snapshot["state_version"].as_str().unwrap()
    );
    let unchanged = request(&app, "GET", &url, Value::Null, None).await.2;
    assert!(unchanged.get("nodes").is_none() && unchanged.get("graph").is_none());
    let preview = request(
        &app,
        "POST",
        "/api/map/preview?import_revision=1",
        json!({}),
        g,
    )
    .await
    .2;
    assert_eq!(
        preview["stopped_targets"],
        json!(["192.0.2.1", "host.example"])
    );
    assert_eq!(
        request(&app, "PUT", "/api/map?import_revision=1", json!({}), g)
            .await
            .0,
        200
    );
    let version = request(&app, "GET", "/api/map/versions/1", Value::Null, None)
        .await
        .2;
    assert_eq!(version["revision"], 2);
    assert_eq!(version["nodes"], saved.2["nodes"]);
    for key in ["0", "2", "99999999999999999999999"] {
        let url = format!("/api/map/versions/{key}");
        let result = request(&app, "GET", &url, Value::Null, None).await;
        assert_eq!(result.0, 404);
        assert_eq!(result.2["detail"], "Версия карты не найдена");
        assert!(!result.1.contains_key("x-netmap-error"));
    }
}

#[tokio::test]
async fn maintenance_changes_check_both_generation_and_window_version() {
    let app = fixture();
    let generation = Some(app.generation.as_ref());
    assert_eq!(
        request(&app, "PUT", "/api/map", graph(), generation)
            .await
            .0,
        200
    );
    let window = json!({"site":"HQ","since":1400,"until":1600,"reason":"  work  "});
    let created = request(&app, "POST", "/api/maintenance", window, generation).await;
    assert_eq!(created.0, 201);
    let path = format!("/api/maintenance/{}", created.2["id"]);
    let mail = format!("{path}/mail");
    let mute = json!({"suppress_mail":true, "version":0});
    assert_eq!(
        request(&app, "PUT", &mail, mute.clone(), Some("old"))
            .await
            .0,
        409
    );
    assert_eq!(
        request(&app, "PUT", &mail, mute.clone(), generation)
            .await
            .0,
        200
    );
    assert_eq!(request(&app, "PUT", &mail, mute, generation).await.0, 409);
    assert_eq!(
        request(
            &app,
            "DELETE",
            &format!("{path}?version=0"),
            Value::Null,
            generation
        )
        .await
        .0,
        409
    );
    let list = request(
        &app,
        "GET",
        "/api/maintenance?since=0&until=100&upcoming=true",
        Value::Null,
        None,
    )
    .await
    .2;
    assert_eq!(list["generation"], app.generation.as_ref());
    assert_eq!(list["items"][0]["reason"], "work");
    assert_eq!(list["items"][0]["suppress_mail"], 1);
    assert_eq!(list["items"][0]["version"], 1);
    assert_eq!(
        request(
            &app,
            "DELETE",
            &format!("{path}?version=1"),
            Value::Null,
            generation
        )
        .await
        .0,
        204
    );
    let missing = request(&app, "DELETE", &path, Value::Null, generation).await;
    assert_eq!(missing.0, 404);
    assert_eq!(missing.2["detail"], "Окно работ не найдено");
}

#[test]
fn validates_before_normalization() {
    assert_eq!(
        model::address("::ffff:192.0.2.1").unwrap(),
        "::ffff:c000:201"
    );
    assert_eq!(model::address("straße.example").unwrap(), "strasse.example");
    for s in [
        "-V",
        "0x1:80",
        "host\n",
        "fe80::1%12",
        "10.001.2.1",
        "999.999.999.999",
        "http://host",
        "a..b",
    ] {
        assert!(model::address(s).is_err(), "{s}")
    }
    assert_eq!(
        model::address("пример.рф").unwrap(),
        "xn--e1afmkfd.xn--p1ai"
    );
    let mut value = graph();
    value["nodes"][0]["address_comments"] = json!({"HOST.EXAMPLE.":"a","host.example":"b"});
    assert!(Graph::parse(value.to_string().as_bytes()).is_err());
    let mut v = graph();
    v["settings"] = json!({"iperf":{"protocol":"udp","block_size":65508}});
    assert!(Graph::parse(v.to_string().as_bytes()).is_err());
}
#[tokio::test]
async fn history_authorization_and_invalid_filters_precede_the_sqlite_snapshot() -> Result<()> {
    let app = fixture();
    // Deliberately leave the in-memory revision behind. Opening a report
    // reader for this map would return a conflict.
    app.core
        .lock()
        .unwrap()
        .store
        .db
        .execute("UPDATE topology SET revision=1 WHERE id=1", [])?;
    for (url, status) in [
        ("/api/history?since=5&until=4&map_id=2", 404),
        ("/api/history?since=5&until=4", 400),
        ("/api/history?download=true&until=NaN", 400),
        ("/api/history/sites?since=0&until=Infinity", 400),
        ("/api/history?cursor=invalid", 400),
        ("/api/history/objects?q=x", 422),
        ("/api/history/objects?q=ab&cursor=invalid", 400),
        ("/api/statistics?period=10m", 422),
        ("/api/statistics?channel=bogus", 422),
        ("/api/statistics?page=2.1", 422),
        ("/api/statistics/compare?series=x:one&series=x:one", 422),
        ("/api/statistics/compare?series=x:one&series=y", 422),
        ("/api/statistics?page=2.0", 409),
        ("/api/history?since=1_000&until=2_000&limit=1.0", 409),
        ("/api/history?since=4&until=5", 409),
    ] {
        assert_eq!(
            request(&app, "GET", url, Value::Null, None).await.0,
            status,
            "{url}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn reports_take_logical_time_from_their_sqlite_snapshot() -> Result<()> {
    let app = fixture();
    let generation = Some(app.generation.as_ref());
    assert_eq!(
        request(&app, "PUT", "/api/map", graph(), generation)
            .await
            .0,
        200
    );
    {
        let c = app.core.lock().unwrap();
        let map = c.map(1);
        map.record(("a", "A", "192.0.2.1"), "up", 1600., 45., "")?;
        map.aggregate("192.0.2.1", "up", 1600., Some(1.))?;
    }
    // The test clock is still at 1200. Both reports include the last real sample.
    let history = request(&app, "GET", "/api/history?download=true", Value::Null, None).await;
    assert_eq!(history.0, 200);
    assert!(
        history.1["content-disposition"]
            .to_str()?
            .contains("netmap-history.json")
    );
    assert_eq!(history.2["until"], 1600_f64.next_up());
    assert_eq!(history.2["since"], 1200. - 86400.);
    assert_eq!(history.2["items"][0]["status"], "up");
    let stats = request(&app, "GET", "/api/statistics", Value::Null, None).await;
    assert_eq!(stats.0, 200);
    assert_eq!(stats.2["until"], history.2["until"]);
    assert_eq!(stats.2["items"][0]["summary"]["sent"], 1);
    Ok(())
}
#[test]
fn atomic_probes_gaps_and_reassignment() -> Result<()> {
    let app = fixture();
    let mut c = app.core.lock().unwrap();
    let mut g = Graph::parse(graph().to_string().as_bytes())?;
    g.revision = 1;
    c.map(1).save(&c.maps[&1].graph, &g, 1000., 45., false)?;
    c.maps.get_mut(&1).unwrap().graph = g.clone();
    let t = "192.0.2.1";
    let mut data = [(t.to_owned(), Sample::new("up", Some(24.), "a"))];
    c.store.db.execute_batch(
        "CREATE TRIGGER broken BEFORE INSERT ON history BEGIN SELECT RAISE(ABORT,'failure'); END;",
    )?;
    assert!(flush(&mut c, 1, &mut data).is_err());
    for name in ["probes", "probe_statistics", "history"] {
        assert!(
            !c.store
                .db
                .prepare(&format!("SELECT 1 FROM {name}"))?
                .exists([])?
        );
    }
    c.store.db.execute_batch("DROP TRIGGER broken")?;
    assert!(flush(&mut c, 1, &mut data)?);
    c.clock = || 1205.;
    data[0].1 = Sample::new("down", None, "");
    flush(&mut c, 1, &mut data)?;
    let map = c.map(1);
    let query = Query::parse("node_id=a&target=192.0.2.1&since=1100&until=1300");
    let stats = map.statistics(&g, statistics::Filters::new(&query, false)?, 1300.)?;
    assert_eq!(stats["items"][0]["summary"]["loss"], 50.);
    assert_eq!(stats["items"][0]["summary"]["rtt_ms"]["p95"], 24.);
    let history = map.history(Filters::new(&query, 1300., false)?, 1300., 45.)?;
    // At a tie the measured point (positive id) precedes its projected gap (negative id).
    assert_eq!(history["items"][0]["status"], "down");
    assert_eq!(history["items"][1]["status"], "gap");
    assert_eq!(history["summary"]["states"]["gap"], 95.);
    let mut new = g.clone();
    new.nodes[0].id = "b".into();
    new.revision = 2;
    map.save(&g, &new, 1301., 45., false)?;
    c.maps.get_mut(&1).unwrap().graph = new;
    assert!(!flush(&mut c, 1, &mut data)?);
    assert_eq!(
        c.state(1, 1302., false, None, None, (0, 2))?["nodes"]["b"]["addresses"][0]["status"],
        "unknown"
    );
    assert_eq!(c.map(1).boundary("b", t)?, Some(1301.));
    Ok(())
}
#[tokio::test]
async fn policy_fails_closed_before_dns() -> Result<()> {
    let app = fixture();
    {
        let mut c = app.core.lock().unwrap();
        c.store.db.execute_batch("CREATE TABLE map_probe_policy(map_id,networks); INSERT INTO map_probe_policy VALUES(1,'[]');")?;
        c.maps.get_mut(&1).unwrap().policy = Policy::load(c.map(1))?;
        assert!(c.maps[&1].policy.blocked());
        c.maps.get_mut(&1).unwrap().graph = Graph::parse(graph().to_string().as_bytes())?;
    }
    let g = Some(app.generation.as_ref());
    let denied = request(
        &app,
        "POST",
        "/api/diagnostics",
        json!({"node_id":"a","command":"ping","target":"host.example"}),
        g,
    )
    .await;
    assert_eq!(denied.0, 403);
    let c = app.core.lock().unwrap();
    c.store.db.execute(
        "UPDATE map_probe_policy SET networks='[\"192.0.2.0/24\"]'",
        [],
    )?;
    let policy = Policy::load(c.map(1))?;
    assert!(policy.permits("::ffff:192.0.2.11".parse()?));
    assert!(!policy.permits("::ffff:127.0.0.1".parse()?));
    Ok(())
}
#[test]
fn incompatible_database_or_second_writer_cannot_start() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("fixture.sqlite");
    let backup = temp.path().join("backup.sqlite");
    let store = Store::open(&path)?;
    assert!(Store::open(&path).is_err());
    store::backup(&path, &backup)?;
    assert!(store::backup(&path, &backup).is_err());
    drop(store);
    let copy = Store::open(&backup)?;
    copy.db
        .execute_batch("CREATE TABLE users(id); INSERT INTO users VALUES(1);")?;
    assert!(Core::new(copy, false, netwatch::MailState::new(false, chrono_tz::UTC)).is_err());
    let store = Store::open(&path)?;
    store.db.pragma_update(None, "user_version", 999)?;
    drop(store);
    assert!(Store::open(&path).is_err());
    Ok(())
}

#[test]
fn shared_address_has_one_series_and_two_histories() -> Result<()> {
    let app = fixture();
    let mut c = app.core.lock().unwrap();
    let nodes = ["a", "b"].map(|id| {
        json!({
            "id":id,"name":id,"site":"Lab","x":0,"y":0,"addresses":["192.0.2.5"]
        })
    });
    let mut g = Graph::parse(&serde_json::to_vec(&json!({"nodes":nodes}))?)?;
    g.revision = 1;
    c.map(1).save(&c.maps[&1].graph, &g, 1000., 45., false)?;
    c.maps.get_mut(&1).unwrap().graph = g;
    let mut data = [("192.0.2.5".into(), Sample::new("down", None, ""))];
    flush(&mut c, 1, &mut data)?;
    c.clock = || 1210.;
    data[0].1 = Sample::new("up", Some(1.0), "");
    flush(&mut c, 1, &mut data)?;
    let q = Query::parse("series=a:192.0.2.5&series=b:192.0.2.5");
    let result = c.map(1).statistics(
        &c.maps[&1].graph,
        statistics::Filters::new(&q, true)?,
        1220.,
    )?;
    assert_eq!(result["items"][0]["summary"]["sent"], 2);
    assert_eq!(result["items"][0]["summary"], result["items"][1]["summary"]);
    for id in ["a", "b"] {
        let query = Query::parse(&format!("since=1190&until=1220&node_id={id}&limit=1"));
        let history = c
            .map(1)
            .history(Filters::new(&query, 1220., false)?, 1220., 45.)?;
        assert_eq!(history["items"][0]["status"], "up");
        let more = Query::parse(&format!(
            "since=1190&until=1220&node_id={id}&cursor={}",
            history["next_cursor"].as_str().unwrap()
        ));
        assert_eq!(
            c.map(1)
                .history(Filters::new(&more, 1220., false)?, 1220., 45.)?["items"][0]["status"],
            "down"
        );
    }
    Ok(())
}

#[test]
fn site_overlap_retention_and_history_details() -> Result<()> {
    let app = fixture();
    let c = app.core.lock().unwrap();
    let map = c.map(1);
    let mut g = Graph::parse(graph().to_string().as_bytes())?;
    let mut second = g.nodes[0].clone();
    second.id = "b".into();
    g.nodes.push(second);
    g.revision = 1;
    map.save(&c.maps[&1].graph, &g, 1000., 45., false)?;
    for (node, ts) in [("a", 1100.), ("b", 1105.)] {
        map.record((node, node, ""), "down", ts, 45., "initial")?;
        map.record((node, node, ""), "down", ts + 6., 45., "new")?;
        map.record((node, node, ""), "up", ts + 10., 45., "")?;
    }
    let q = Query::parse("since=1090&until=1120");
    let group = map.history(Filters::new(&q, 1120., true)?, 1120., 45.)?;
    assert_eq!(group["items"][0]["overlap_seconds"], 5.);
    assert_eq!(group["items"][0]["peak_nodes"], 2);
    let q = Query::parse("since=1101&until=1104&level=node&node_id=a");
    let past = map.history(Filters::new(&q, 1120., false)?, 1120., 45.)?;
    assert_eq!(past["items"][0]["detail"], "initial");
    map.prune_history(1116.)?;
    assert_eq!(map.since()?, Some(1110.));
    assert_eq!(
        map.db
            .query_row("SELECT count(*) FROM node_context", [], |r| r
                .get::<_, usize>(0))?,
        2
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires local ICMP for IPv4 and IPv6"]
async fn collector_round_end_to_end() -> Result<()> {
    let app = fixture();
    let g = Some(app.generation.as_ref());
    let graph = json!({"nodes":[{"id":"local","name":"Fixture","x":0,"y":0,"addresses":["127.0.0.1","::1"]}]});
    assert_eq!(request(&app, "PUT", "/api/map", graph, g).await.0, 200);
    app.core
        .lock()
        .unwrap()
        .maps
        .get_mut(&1)
        .unwrap()
        .monitor
        .running = true;
    assert_eq!(
        request(&app, "POST", "/api/poll", Value::Null, g).await.0,
        200
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(8),
        monitor::initial_round(&app),
    )
    .await??;
    let state = request(&app, "GET", "/api/state", Value::Null, None)
        .await
        .2;
    assert_eq!(state["nodes"]["local"]["status"], "up");
    assert_eq!(state["monitor"]["completed"], 2);
    assert!(state["monitor"]["manual_completions"]["1"].is_number());
    let info = request(&app, "GET", "/api/health", Value::Null, None)
        .await
        .2;
    assert_eq!(info["round_timings"][0]["phases"]["probe"]["count"], 2);
    let stats = request(&app, "GET", "/api/statistics", Value::Null, None)
        .await
        .2;
    assert_eq!(stats["items"][0]["summary"]["received"], 1);
    let history = request(
        &app,
        "GET",
        "/api/history?level=node&node_id=local",
        Value::Null,
        None,
    )
    .await
    .2;
    assert_eq!(history["items"][0]["status"], "up");
    Ok(())
}

#[tokio::test]
#[ignore = "opens a TCP listener on loopback"]
async fn manual_tcp_uses_the_saved_port_and_never_publishes_a_measurement() -> Result<()> {
    let app = fixture();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let map = json!({"nodes":[{"id":"local","name":"Local","x":0,"y":0,"tcp_ports":[port],"addresses":["127.0.0.1"]}]});
    let saved = request(&app, "PUT", "/api/map", map, Some(&app.generation)).await;
    assert_eq!(saved.0, 200);
    let diagnostic = Request::post("/api/diagnostics")
        .header("host", "localhost")
        .header("x-netmap-request", "1")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"node_id":"local","command":"tcp","target":"127.0.0.1"}"#,
        ))?;
    let bytes = tokio::time::timeout(Duration::from_secs(5), async {
        let response = api::router(app.clone()).oneshot(diagnostic).await.unwrap();
        assert_eq!(response.status(), 200);
        to_bytes(response.into_body(), 8192).await
    })
    .await??;
    let events: Vec<Value> = serde_json::Deserializer::from_slice(&bytes)
        .into_iter()
        .collect::<Result<_, _>>()?;
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["type"], "start");
    assert_eq!(
        events[1],
        json!({"type":"port","port":port,"status":"open"})
    );
    assert_eq!(events[2]["type"], "done");
    assert_eq!(events[2]["open_ports"], 1);
    let stats = request(&app, "GET", "/api/statistics", Value::Null, None).await;
    assert_eq!(stats.2["items"][0]["summary"]["sent"], 0);
    Ok(())
}

#[tokio::test]
#[ignore = "writes to a second SQLite connection"]
async fn external_writer_blocks_cached_reads_and_writes_even_at_the_same_revision() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fixture.sqlite");
    let app = App::new(Store::open(&path)?, &path, false, chrono_tz::UTC, None)?;
    app.core.lock().unwrap().clock = || 1200.;
    let external = rusqlite::Connection::open(path)?;
    external.execute(
        "UPDATE topology SET body=json_set(body,'$.name','External') WHERE id=1",
        [],
    )?;
    for (method, path) in [("GET", "/api/state"), ("PUT", "/api/map")] {
        assert_eq!(
            request(&app, method, path, graph(), Some(&app.generation))
                .await
                .0,
            503
        );
    }
    let stored = Map {
        db: &external,
        id: 1,
    }
    .graph()?;
    assert_eq!(stored.name, "External");
    assert_eq!(stored.revision, 0);
    Ok(())
}
