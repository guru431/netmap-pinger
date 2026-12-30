use super::*;
use crate::model::Graph;
use clap::Parser;
use std::fs;

#[test]
fn mapped_addresses_match_registry_and_smokeping_without_changing_their_saved_keys() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let file = |name| temp.path().join(name);
    let source = file("map.json");
    let network = file("network.json");
    let targets = file("Targets");
    let output = file("updated.json");
    let report = file("report.json");
    let target = "::ffff:192.0.2.1";
    fs::write(
        &source,
        json!({"nodes":[{"id":"n","name":"n","x":0,"y":0,
                                        "addresses":[target]}]})
        .to_string(),
    )?;
    fs::write(
        &network,
        json!({
            "routers":{"edge":{"ip":"::ffff:c000:201/0120",
                "interfaces":{"wg0":{"ip":"::ffff:c000:201","type":"wireguard"}},
                "alt_ip":"192.0.2.7/024"}},
            "sites":{"HQ":{"wan_gateway":"::ffff:c000:201"}}
        })
        .to_string(),
    )?;
    fs::write(
        &targets,
        "probe=FPing6\n+ LAN\n++ mapped\nhost=::ffff:c000:201\n",
    )?;
    let args = crate::Args::try_parse_from([
        "netmap-pinger",
        "enrich",
        "--map",
        source.to_str().unwrap(),
        "--network",
        network.to_str().unwrap(),
        "--smokeping-targets",
        targets.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
    ])?;
    let Some(crate::Command::Enrich(command)) = args.command else {
        unreachable!()
    };
    command.run()?;
    let graph: Value = serde_json::from_slice(&fs::read(output)?)?;
    let report: Value = serde_json::from_slice(&fs::read(report)?)?;
    let node = &graph["nodes"][0];
    assert_eq!(node["addresses"], json!([target, "192.0.2.7"]));
    assert_eq!(node["site"], "HQ");
    assert_eq!(node["address_channels"][target], "lan");
    assert_eq!(node["address_comments"][target], "WireGuard · wg0");
    assert_eq!(report["addresses"][0]["address"], target);
    assert_eq!(report["reports"]["labels"]["smokeping_missing"], json!({}));
    assert_eq!(
        report["reports"]["inventory"]["changed_nodes"][0]["added"],
        json!(["192.0.2.7"])
    );
    Ok(())
}

#[test]
fn yaml_registry_keeps_quoted_labels_and_resolves_nested_defaults() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let registry = temp.path().join("registry.yaml");
    fs::write(
        &registry,
        r#"
fallback: &fallback {wan_domain_stale: YES, name: "no", priority: 012}
first: &first {<<: *fallback, wan_domain_stale: Off, site: East}
sites:
  east: {<<: [*first, *fallback], name: !!str yes}
  west: {<<: *fallback, wan_domain_stale: 'no', site: n}
"#,
    )?;
    let doc = files::mapping(&registry, false)?;
    assert_eq!(
        doc["fallback"],
        json!({"wan_domain_stale":true,"name":"no","priority":10})
    );
    assert_eq!(
        doc["sites"]["east"],
        json!({"wan_domain_stale":false,"name":"yes","priority":10,"site":"East"})
    );
    assert_eq!(doc["sites"]["west"]["wan_domain_stale"], "no");
    assert_eq!(doc["sites"]["west"]["site"], "n");
    for bad in [
        "sites: !include private.yaml",
        "sites: {<<: [1]}",
        "{}\n---\n{}",
    ] {
        fs::write(&registry, bad)?;
        assert!(files::mapping(&registry, false).is_err());
    }
    fs::write(&registry, "off: wan\n")?;
    assert!(files::groups(Some(&registry)).is_err());
    fs::write(&registry, "'off': wan\n")?;
    assert_eq!(
        files::groups(Some(&registry))?,
        [("off".to_owned(), "wan".to_owned())]
    );
    Ok(())
}

#[test]
fn standalone_commands_keep_step_reports_and_require_their_inputs() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let file = |name| temp.path().join(name);
    let map = file("map.json");
    let network = file("network.yaml");
    let dns = file("dns.json");
    let targets = file("Targets");
    let groups = file("groups.yaml");
    let output = file("output.json");
    let report = file("report.json");
    let original =
        r#"{"revision":7,"nodes":[{"id":"a","name":"edge","x":0,"y":0,"addresses":["10.0.0.1"]}]}"#;
    fs::write(&map, original)?;
    fs::write(
        &network,
        "\u{feff}template: &base {site: STRASSE}\nrouters:\n  edge:\n    <<: *base\n    ip: 10.0.0.1\nsites:\n  Straße: {name: 42, subnets: [10.0.0.0/24]}\n",
    )?;
    fs::write(&dns, r#"{"edge.example":["10.0.0.1"]}"#)?;
    fs::write(
        &targets,
        "*** Targets ***\rprobe=FPing\r+ edge\r++ host\rhost=10.0.0.1\r",
    )?;
    fs::write(&groups, "edge: wan\na: wan\n")?;
    let base = |step: &'static str| {
        vec![
            "netmap-pinger",
            step,
            "--map",
            map.to_str().unwrap(),
            "--network",
            network.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ]
    };
    let read = || -> Result<(Graph, Value)> {
        Ok((
            Graph::parse(&fs::read(&output)?)?,
            serde_json::from_slice(&fs::read(&report)?)?,
        ))
    };
    assert!(crate::Args::try_parse_from(base("inventory")).is_err());
    assert!(crate::Args::try_parse_from(base("labels")).is_err());
    let mut args = base("inventory");
    args.extend(["--dns", dns.to_str().unwrap()]);
    let Some(crate::Command::Inventory(cmd)) = crate::Args::try_parse_from(args)?.command else {
        unreachable!()
    };
    cmd.run()?;
    let (graph, data) = read()?;
    assert_eq!(graph.revision, 7);
    assert_eq!(data["changed_nodes"][0]["added"], json!(["edge.example"]));
    assert!(data.get("reports").is_none());
    let mut args = base("labels");
    args.extend([
        "--smokeping-targets",
        targets.to_str().unwrap(),
        "--group-map",
        groups.to_str().unwrap(),
    ]);
    let Some(crate::Command::Labels(cmd)) = crate::Args::try_parse_from(&args)?.command else {
        unreachable!()
    };
    cmd.run()?;
    let (graph, data) = read()?;
    assert_eq!(graph.nodes[0].site, "Straße");
    assert_eq!(data["changes"][1]["group"], "edge");
    assert_eq!(data["site_conflicts"], json!([]));
    fs::write(&groups, "1: wan\nedge: wan\n")?;
    let Some(crate::Command::Labels(cmd)) = crate::Args::try_parse_from(args)?.command else {
        unreachable!()
    };
    assert!(cmd.run().is_err());
    assert_eq!(read()?, (graph, data));
    let Some(crate::Command::Comments(cmd)) =
        crate::Args::try_parse_from(base("comments"))?.command
    else {
        unreachable!()
    };
    cmd.run()?;
    let (graph, data) = read()?;
    assert_eq!(
        graph.nodes[0].address_comments["10.0.0.1"],
        "Основной адрес · 42 · 10.0.0.0/24"
    );
    assert_eq!(data["added"], 1);
    assert_eq!(fs::read_to_string(map)?, original);
    Ok(())
}

#[test]
fn artifact_checks_do_not_publish_half_a_pair_or_create_dry_run_directories() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("output");
    let report = temp.path().join("planned/report");
    fs::write(&output, "original")?;
    files::distinct_paths([&output, &report].into_iter())?;
    assert!(!report.parent().unwrap().exists());
    assert!(files::publish_pair((&output, "changed"), (&report, "summary")).is_err());
    assert_eq!(fs::read_to_string(&output)?, "original");
    assert_eq!(temp.path().read_dir()?.count(), 1);
    Ok(())
}

#[cfg(windows)]
#[test]
fn read_only_report_leaves_no_temporary_artifacts() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let output = temp.path().join("output");
    let report = temp.path().join("report");
    fs::write(&report, "original")?;
    let previous = report.metadata()?.permissions();
    let mut readonly = previous.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&report, readonly)?;
    let result = files::publish_pair((&output, "new"), (&report, "updated"));
    fs::set_permissions(&report, previous)?;
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&report)?, "original");
    assert!(!output.exists());
    assert_eq!(temp.path().read_dir()?.count(), 1);
    Ok(())
}

#[test]
fn contested_interfaces_and_partial_dns_require_review() -> Result<()> {
    let mut graph = Graph::parse(
        br#"{"nodes":[
        {"id":"a","name":"A","x":0,"y":0,"addresses":["192.0.2.1"]},
        {"id":"b","name":"B","x":0,"y":0,"addresses":["192.0.2.2"]},
        {"id":"d","name":"D","x":0,"y":0,"addresses":["gateway.example"]}
    ]}"#,
    )?;
    let original = graph.clone();
    let network = json!({"routers":{"gateway":{"ip":"192.0.2.1","alt_ip":"192.0.2.2","interfaces":{
        "old":{"ip":"192.0.2.2","note":"удалён"},
        "new":{"ip":"192.0.2.2","note":"не удалён"}
    }}}});
    let registry = inventory::Registry::read(&network)?;
    let dns = json!({"gateway.example":["192.0.2.3"], "GATEWAY.EXAMPLE.":["::ffff:127.0.0.1"]});
    let inventory = registry.enrich(&mut graph, &dns)?;
    assert_eq!(graph, original);
    assert_eq!(inventory["conflicts"][0]["nodes"], json!(["a", "b"]));
    assert_eq!(
        inventory["interface_conflicts"][0]["active"],
        json!(["new"])
    );
    let combined = report(&graph, json!({"inventory":inventory}));
    assert_eq!(
        combined["addresses"][2]["review"][0]["unconfirmed"],
        json!(["192.0.2.3", "::ffff:127.0.0.1"])
    );
    Ok(())
}

#[test]
fn smokeping_inherits_probes_and_ignores_nested_hosts_and_other_sections() {
    let targets = labels::smokeping_targets(
        "*** Targets ***\nprobe=FPing6\n+ edge\n++ a\nhost=2001:0db8::1\n+++ nested\nhost=192.0.2.1\n\
        ++ skip\nhost=192.0.2.2\nprobe=Other\n*** Alerts ***\n+ edge\n++ b\nhost=192.0.2.3\n",
        &[("edge".into(), "wan".into())],
        &["FPing6".into()],
    );
    assert_eq!(json!(targets), json!({"2001:db8::1":["wan"]}));
}
