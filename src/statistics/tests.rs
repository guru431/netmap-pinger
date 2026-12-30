use super::*;
use crate::store::Store;
use std::path::Path;

fn graph() -> Result<Graph> {
    Graph::parse(br#"{"nodes":[{"id":"a","name":"A","x":0,"y":0,"addresses":["a.example"]}]}"#)
}

#[test]
fn sqlite_histograms_merge_in_the_upsert_without_recounting_retries() -> Result<()> {
    let store = Store::open(Path::new(":memory:"))?;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    let histogram: String = map.db.query_row(
        "SELECT merge_rtt_histograms(?, ?)",
        (r#"{"0":3,"12":2}"#, r#"{"12":1,"15":4}"#),
        |r| r.get(0),
    )?;
    assert_eq!(
        serde_json::from_str::<Value>(&histogram)?,
        json!({"0":3,"12":3,"15":4})
    );
    for (status, at, rtt) in [
        ("down", 5., None),
        ("up", 10., Some(10.)),
        ("up", 15., Some(30.)),
        ("up", 15., Some(900.)),
        ("up", 9., Some(800.)),
        ("error", 605., Some(300.)),
        ("down", 905., None),
    ] {
        map.aggregate("a.example", status, at, rtt)?;
    }
    let report = map.statistics(&graph()?, Filters::new(&Query::parse(""), false)?, 1000.)?;
    let series = &report["items"][0];
    let summary = &series["summary"];
    assert_eq!(summary["sent"], 4);
    assert_eq!(summary["received"], 2);
    assert_eq!(summary["errors"], 1);
    assert_eq!(summary["loss"], 50.);
    assert_eq!(summary["rtt_ms"]["mean"], 20.);
    assert_eq!(summary["rtt_ms"]["stddev"], 10.);
    assert_eq!(series["points"].as_array().unwrap().len(), 3);
    assert_eq!(series["points"][1]["loss"], Value::Null);
    assert_eq!(series["points"][2]["loss"], 100.);
    Ok(())
}

#[test]
fn decimal_rounding_matches_python_at_the_binary_midpoint() -> Result<()> {
    let store = Store::open(Path::new(":memory:"))?;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    map.aggregate("a.example", "up", 10., Some(0.0005))?;
    let report = map.statistics(&graph()?, Filters::new(&Query::parse(""), false)?, 20.)?;
    let timing = &report["items"][0]["summary"]["rtt_ms"];
    assert_eq!(timing["median"], 0.001);
    assert_eq!(timing["mean"], 0.001);
    Ok(())
}

#[test]
fn retention_and_coarser_buckets_follow_all_five_periods() -> Result<()> {
    let store = Store::open(Path::new(":memory:"))?;
    let map = Map {
        db: &store.db,
        id: 1,
    };
    let day = 86400;
    let now = f64::from(400 * day + 3612);
    for age in [370 * day, 360 * day, 29 * day, 6 * day, 7200, 1] {
        map.aggregate("a.example", "up", now - f64::from(age), Some(40.))?;
    }
    map.prune_stats(now)?;
    let graph = graph()?;
    for (period, expected) in [("3h", 2), ("1d", 2), ("1w", 3), ("1m", 4), ("1y", 5)] {
        let query = Query::parse(&format!("period={period}"));
        let report = map.statistics(&graph, Filters::new(&query, false)?, now)?;
        assert_eq!(report["items"][0]["summary"]["sent"], expected);
    }
    for (step, count) in [(300, 2), (3600, 4), (86400, 5)] {
        let rows: usize = map.db.query_row(
            "SELECT count(*) FROM probe_statistics WHERE resolution=?",
            [step],
            |r| r.get(0),
        )?;
        assert_eq!(rows, count);
    }
    Ok(())
}
