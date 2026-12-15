"""Prepare one reviewed map copy from selected registry, channel and comment steps."""
import argparse
import json
from pathlib import Path

from . import comments, inventory, labels
from .enrichment_files import distinct_paths, publish_pair, read_graph


def prepare(graph, network, steps, dns, targets):
    reports = {}
    if "inventory" in steps:
        graph, reports["inventory"] = inventory.enrich(graph, network, dns)
    if "labels" in steps:
        graph, reports["labels"] = labels.annotate(graph, network, targets)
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
                    if ident in ids and target == problem.get("address", target):
                        row["review"].append({"step": step, "kind": kind, **problem})
        for (_, target), row in rows.items():
            if target in report.get("smokeping_ambiguous", {}):
                row["review"].append({"groups": report["smokeping_ambiguous"][target]})
    return graph, {"addresses": list(rows.values()), "reports": reports}


def main():
    import yaml

    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("network", "map", "output", "report"):
        parser.add_argument("--" + key, required=True, type=Path)
    parser.add_argument("--steps", nargs="+", choices=("inventory", "labels", "comments"),
                        default=["inventory", "labels", "comments"])
    parser.add_argument("--dns", type=Path)
    parser.add_argument("--smokeping-targets", type=Path)
    args = parser.parse_args()
    distinct_paths(parser, args.network, args.map, args.output, args.report,
                   *(path for path in (args.dns, args.smokeping_targets) if path))
    try:
        graph = read_graph(parser, args.map)
        network = yaml.safe_load(args.network.read_text(encoding="utf-8-sig"))
        dns = json.loads(args.dns.read_text(encoding="utf-8-sig")) if args.dns else {}
        targets = {}
        if args.smokeping_targets:
            targets = labels.smokeping_targets(args.smokeping_targets.read_text(encoding="utf-8-sig"))
            if not targets:
                parser.error("No FPing targets found in the supplied SmokePing groups.")
        updated, report = prepare(graph, network, args.steps, dns, targets)
        publish_pair((args.output, updated.model_dump_json(indent=2) + "\n"),
                     (args.report, json.dumps(report, ensure_ascii=False, indent=2) + "\n"))
    except (ValueError, OSError, yaml.YAMLError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
