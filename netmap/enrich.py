"""Prepare one reviewed map copy from selected registry, channel and comment steps."""

from . import comments, inventory, labels
from .enrichment_files import run_cli


def prepare(graph, network, steps, dns, targets, groups=labels.GROUPS):
    reports = {}
    if "inventory" in steps:
        graph, reports["inventory"] = inventory.enrich(graph, network, dns)
    if "labels" in steps:
        graph, reports["labels"] = labels.annotate(graph, network, targets, groups)
    if "comments" in steps:
        graph, reports["comments"] = comments.annotate(graph, network)
    rows = {(node.id, target): {"node_id": node.id, "name": node.name, "address": target,
                               "site": node.site, "channel": node.address_channels.get(target),
                               "comment": node.address_comments.get(target), "evidence": {}, "review": []}
            for node in graph.nodes for target in node.addresses}
    for change in reports.get("inventory", {}).get("changed_nodes", []):
        for target, info in change["evidence"].items():
            rows[change["id"], target]["evidence"]["inventory"] = info
    for step, report in reports.items():
        for change in report.get("changes", []):
            key = change["node_id"], change["address"]
            if key in rows:
                rows[key]["evidence"][change.get("field", step)] = change
        for kind in ("site_conflicts", "ambiguous_interfaces", "conflicts", "ambiguous_dns", "skipped_shared"):
            for problem in report.get(kind, []):
                ids = problem.get("nodes", [problem.get("node_id", problem.get("node"))])
                for (ident, target), row in rows.items():
                    if ident in ids and (kind == "skipped_shared" or target == problem.get("address", target)):
                        row["review"].append({"step": step, "kind": kind, **problem})
        for (_, target), row in rows.items():
            if target in report.get("smokeping_ambiguous", {}):
                row["review"].append({"step": step, "kind": "smokeping_ambiguous", "groups": report["smokeping_ambiguous"][target]})
    return graph, {"addresses": list(rows.values()), "reports": reports}


def main():
    run_cli("enrich", __doc__)


if __name__ == "__main__":
    main()
