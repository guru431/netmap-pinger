use super::*;
use crate::model::Graph;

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
        &json!({"edge":"wan"}),
        &["FPing6".into()],
    );
    assert_eq!(json!(targets), json!({"2001:db8::1":["wan"]}));
}
