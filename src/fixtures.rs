//! Browser integration and gallery data. Only built with --features fixtures.
use crate::{App, Map, Store, accounts, api, model::Graph, monitor::Sample};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::{env, io::Write, path::Path};
use tokio::{io::AsyncReadExt, net::TcpListener};

mod diagrams;

const DIAGRAMS: &str = "/fixtures/diagrams.json";
const NOW: i64 = 1_773_833_400; // 2026-03-18 14:30 in Moscow
const START: i64 = NOW - 3 * 3600;
const WAN: &str = "203.0.113.14";

#[derive(Clone, Copy, clap::ValueEnum, PartialEq)]
pub enum Scene {
    Login,
    En,
    Ru,
}

fn login(store: &mut Store) -> Result<()> {
    accounts::init(&mut store.db)?;
    store.db.execute(
        "INSERT INTO users(username,password_hash,admin) VALUES('fixture',?,1)",
        [bcrypt::hash("synthetic-browser-only", 4)?],
    )?;
    let graph = Graph::parse(
        r#"{
        "revision":1,
        "nodes":[
          {"id":"test","name":"Fixture","addresses":["192.0.2.1"],"x":0,"y":0},
          {"id":"aliases","name":"Aliases","kind":"Radio Modem","enabled":false,"x":200,"y":0,
           "addresses":["2001:db8::1","пример.рф","straße.example"]}
        ],
        "edges":[{"id":"reverse","from_id":"test","to_id":"aliases"}]
    }"#
        .as_bytes(),
    )?;
    Map {
        db: &store.db,
        id: 1,
    }
    .save(&Graph::default(), &graph, 1200., 45., false)
}

fn atlas(ru: bool) -> Result<Graph> {
    let office = if ru { "Офис" } else { "Office" };
    let dc = if ru {
        "Дата-центр"
    } else {
        "Harbour DC"
    };
    let mut nodes = vec![];
    let mut edges = vec![];
    #[rustfmt::skip]
    let devices = [
        (office, "north", "North Gate", "Router", 230, 55, "", WAN),
        (office, "sw1", "Office SW", "Switch", 120, 225, "north", "192.0.2.2"),
        (office, "ap", "Wi-Fi", "Access point", 65, 400, "sw1", "192.0.2.103"),
        (office, "printer", "Print Room", "Printer", 175, 400, "sw1", "192.0.2.105"),
        (office, "fw", "Office FW", "Firewall", 340, 225, "north", "192.0.2.10"),
        (office, "files", "Files", "Server", 285, 400, "fw", "192.0.2.111"),
        (office, "backup", "Backup", "NAS", 395, 400, "fw", "192.0.2.112"),
        (dc, "harbour", "Harbour Gate", "Router", 710, 55, "", "203.0.113.18"),
        (dc, "sw2", "Core SW", "Switch", 600, 225, "harbour", "198.51.100.2"),
        (dc, "db", "Database", "Server", 545, 400, "sw2", "198.51.100.5"),
        (dc, "nas", "Storage", "NAS", 655, 400, "sw2", "198.51.100.6"),
        (dc, "edge", "Edge FW", "Firewall", 820, 225, "harbour", "198.51.100.8"),
        (dc, "app", "Web", "Server", 765, 400, "edge", "web.example"),
        (dc, "api", "API", "Server", 875, 400, "edge", "api.example"),
    ];
    for (site, id, name, kind, x, y, parent, target) in devices {
        let mut node = json!({"site":site, "id":id, "name":name, "kind":kind, "x":x, "y":y});
        if parent.is_empty() {
            let (lan, vpn) = if id == "north" {
                ("192.0.2.1", "vpn.example")
            } else {
                ("198.51.100.1", "dc.example")
            };
            node["addresses"] = json!([target, lan, vpn]);
            node["address_channels"] = json!({(target):"wan", (lan):"lan", (vpn):"sites-vpn"});
            if id == "north" {
                node["address_comments"] = json!({
                    (target):if ru {"Основной канал"} else {"Primary uplink"},
                    (lan):if ru {"Шлюз офиса"} else {"Office gateway"},
                    (vpn):if ru {"Связь с ЦОД"} else {"Tunnel to Harbour DC"}
                });
            }
        } else {
            node["addresses"] = json!([target]);
            node["address_channels"] = json!({(target):"lan"});
            edges.push(json!({"id":id,"from_id":parent,"to_id":id}));
        }
        nodes.push(node);
    }
    edges.push(
        json!({"id":"tunnel","from_id":"north","to_id":"harbour","label":"VPN","color":"#569ad4"}),
    );
    Graph::parse(&serde_json::to_vec(&json!({
        "name":if ru {"Атлас"} else {"Atlas"}, "revision":1, "settings":{"interval":30},
        "nodes":nodes, "edges":edges
    }))?)
}

fn seed(store: &Store, graph: &Graph) -> Result<()> {
    let tx = store.db.unchecked_transaction()?;
    let map = Map { db: &tx, id: 1 };
    map.save(&Graph::default(), graph, START as f64, 90., false)?;
    for node in &graph.nodes {
        let first = if node.id == "north" { START } else { NOW - 30 };
        for (i, target) in node.addresses.iter().enumerate() {
            for t in (first..NOW).step_by(30) {
                let minute = (t - START) as f64 / 60.;
                let down = node.id == "printer"
                    || (target == WAN
                        && matches!((t-START)/60, 48..51 | 125..128 | 149..154 | 174..));
                let mut rtt = [17., 3., 26.][i] + 1.5 * (minute / 7.).sin() + (minute * 4.).sin();
                if target == WAN {
                    rtt += (16. + 7. * (minute / 11.).sin()) * (minute / 13.).sin().powi(8)
                        + 4. * (minute * 2.).sin();
                }
                let mut sample = if down {
                    Sample::new("down", None, "")
                } else {
                    Sample::new("up", Some((rtt * 100.).round_ties_even() / 100.), "")
                };
                sample.checked_at = t as f64;
                ensure!(map.sample(target, &sample, &[node], 90.)?);
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn application(scene: Scene) -> Result<App> {
    let path = Path::new(":memory:");
    let mut store = Store::open(path)?;
    match scene {
        Scene::Login => login(&mut store)?,
        Scene::En | Scene::Ru => seed(&store, &atlas(scene == Scene::Ru)?)?,
    }
    let mut app = App::new(store, path, false, chrono_tz::Europe::Moscow, None)?;
    app.fixture = true;
    app.hosts = vec!["127.0.0.1".into()].into();
    if scene != Scene::Login {
        let mut core = app.core.lock().unwrap();
        core.clock = || NOW as f64;
        let state = core.maps.get_mut(&1).unwrap();
        state
            .monitor
            .demo_round(NOW as f64, state.graph.targets().len());
    }
    Ok(app)
}

// Keep even a manually opened fixture from starting real interactive DNS or mail.
async fn restrict(req: Request, next: Next) -> Response {
    match (req.method().as_str(), req.uri().path()) {
        ("GET" | "HEAD", _)
        | (
            "POST",
            "/api/login" | "/api/export/diagram" | "/api/diagnostics" | "/api/map/addresses",
        ) => next.run(req).await,
        _ => StatusCode::FORBIDDEN.into_response(),
    }
}

fn router(scene: Scene) -> Result<Router> {
    let app = application(scene)?;
    let mut router = api::router(app.clone());
    if scene == Scene::Login {
        // Generate independent inputs for Playwright without reading saved maps.
        router = router.route(
            DIAGRAMS,
            axum::routing::get(move |mut headers: HeaderMap| async move {
                api::boundary(&mut headers, false, &app, DIAGRAMS)
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                Ok::<_, StatusCode>(Json(diagrams::cases()))
            }),
        );
    }
    Ok(router.layer(middleware::from_fn(restrict)))
}

#[tokio::main(flavor = "current_thread")]
pub async fn serve(scene: Scene) -> Result<()> {
    ensure!(
        !env::vars_os().any(|(key, _)| key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("NETMAP_")),
        "Start browser fixtures without NETMAP_* settings"
    );
    let router = router(scene)?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!("{}", json!({"port":listener.local_addr()?.port()}));
    std::io::stdout().flush()?;
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::io::stdin().read_u8().await;
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[tokio::test]
    async fn diagram_cases_require_login_scene_and_loopback_host() -> Result<()> {
        let request = |host: &str| {
            Request::builder()
                .uri(DIAGRAMS)
                .header("host", host)
                .body(Body::empty())
                .unwrap()
        };
        let login = router(Scene::Login)?;
        assert_eq!(
            login
                .clone()
                .oneshot(request("other.example"))
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            login.oneshot(request("127.0.0.1:8080")).await?.status(),
            StatusCode::OK
        );
        assert_eq!(
            router(Scene::En)?
                .oneshot(request("127.0.0.1"))
                .await?
                .status(),
            StatusCode::NOT_FOUND
        );
        Ok(())
    }

    #[test]
    fn gallery_uses_real_history_and_address_memberships() -> Result<()> {
        let app = application(Scene::Ru)?;
        let c = app.core.lock().unwrap();
        let snapshot = c.state(1, NOW as f64, false, None, None, (0, 2))?;
        assert_eq!(snapshot["monitor"]["targets"], 18);
        assert_eq!(snapshot["nodes"]["printer"]["status"], "down");
        assert_eq!(snapshot["nodes"]["north"]["status"], "partial");
        assert_eq!(snapshot["counts"]["up"], 12);
        let count: usize = c.store.db.query_row(
            "SELECT count(*) FROM history WHERE target=? AND status='down'",
            [WAN],
            |r| r.get(0),
        )?;
        assert_eq!(count, 4);
        Ok(())
    }
}
