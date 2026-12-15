"""Suggest site and ICMP channel labels for an existing Netmap export."""
from __future__ import annotations

import argparse
from collections import defaultdict
import ipaddress
import json
from pathlib import Path
import re

from .enrichment_files import distinct_paths, publish_pair, read_graph
from .inventory import address_owners, explicit_site, ip_value, match, names, provider_address, records, target_sites
from .model import Graph, address

GROUPS = {"Sites": "sites-vpn", "VPN-OVPN": "openvpn", "VPN-WG-My": "wg-my",
          "VPN-WG-Work": "wg-work", "LAN": "lan", "WAN": "wan", "Internet": "internet"}


def smokeping_targets(config: str) -> dict[str, set[str]]:
    """Read the FPing targets of the configured, two-level channel groups."""
    sections = {(0, ""): {}}
    root, group = (0, ""), ""
    section = root
    for raw in config.splitlines():
        line = raw.partition("#")[0].strip()
        if heading := re.fullmatch(r"(\++)\s+(\S+)", line):
            depth, name = len(heading[1]), heading[2]
            if depth == 1:
                group = name
            section = (depth, group) if depth == 1 else (depth, f"{group}/{name}")
            sections[section] = {}
        else:
            name, separator, value = line.partition("=")
            if separator:
                sections[section][name.strip()] = value.strip()
    targets = defaultdict(set)
    for (depth, path), fields in sections.items():
        group, _, _ = path.partition("/")
        if depth != 2 or group not in GROUPS or "host" not in fields:
            continue
        probe = fields.get("probe", sections[1, group].get("probe", sections[root].get("probe")))
        if probe == "FPing":
            try:
                targets[address(fields["host"])].add(GROUPS[group])
            except ValueError:
                continue
    return dict(targets)


def annotate(graph: Graph, network: dict, targets: dict[str, set[str]]) -> tuple[Graph, dict]:
    updated = graph.model_copy(deep=True)
    records_by_node = records(network)
    owners = address_owners(records_by_node)
    sites = network.get("sites") or {}
    subnets = {site: [ipaddress.ip_network(cidr) for cidr in entry.get("subnets") or []]
               for site, entry in sites.items()}
    report = {"site_updates": 0, "channel_updates": 0, "unlabeled_sites": [],
              "smokeping_missing": {}, "smokeping_ambiguous": {}, "site_conflicts": [], "changes": []}
    present = {target for node in graph.nodes for target in node.addresses}
    for target, channels in sorted(targets.items()):
        if target not in present:
            report["smokeping_missing"][target] = sorted(channels)
        if len(channels) > 1:
            report["smokeping_ambiguous"][target] = sorted(channels)

    for node in updated.nodes:
        device = match(node, records_by_node, owners)
        entry = network[device["section"]][device["key"]] if device else {}
        primary = node.addresses[0] if node.addresses else None
        declared = node.site or entry.get("site") or ""
        inferred = target_sites(primary, sites) if primary else []
        site = (explicit_site(declared, sites) if declared else
                inferred[0] if len(inferred) == 1 else None)
        vps = bool(device and device["section"] == "vpn-servers")
        if vps and not declared and not site:
            site = device["key"]
        label = str(site or declared or "").strip()
        if not node.site and label:
            node.site = label
            report["site_updates"] += 1
            report["changes"].append({
                "node_id": node.id, "field": "site", "value": label, "source": "network",
                "match": (f"{device['section']}/{device['key']}/site" if entry.get("site") else
                          f"sites/{site}" if inferred else f"{device['section']}/{device['key']}"),
                "address": primary,
            })
        if not node.site:
            report["unlabeled_sites"].append({"id": node.id, "name": node.name})

        site_fields = sites.get(site, {})
        wan = defaultdict(list)
        if gateway := ip_value(site_fields.get("wan_gateway")):
            wan[gateway].append(f"sites/{site}/wan_gateway")
        wan_ip = ip_value(site_fields.get("wan_ip"))
        if wan_ip and not provider_address(wan_ip, site_fields):
            wan[wan_ip].append(f"sites/{site}/wan_ip")
        if not site_fields.get("wan_domain_stale"):
            for domain in names(site_fields.get("wan_domain")):
                wan[domain].append(f"sites/{site}/wan_domain")
        if vps:
            public_ip = ip_value(entry.get("ip"))
            if public_ip and ipaddress.ip_address(public_ip).is_global:
                wan[public_ip].append(f"{device['section']}/{device['key']}/ip")
        for target in node.addresses:
            candidates = target_sites(target, sites)
            if len(candidates) > 1 or (label and candidates and site not in candidates):
                report["site_conflicts"].append({"node_id": node.id, "address": target,
                                                 "declared": declared, "selected": label, "inferred": candidates,
                                                 "review_required": True})
            if target in node.address_channels:
                continue
            configured = targets.get(target, set())
            if len(configured) > 1:
                continue
            channel = next(iter(configured), None)
            evidence = {"source": "SmokePing", "group": next((g for g, c in GROUPS.items() if c == channel), None)}
            if channel is None:
                if target in wan:
                    channel = "wan"
                    evidence = {"source": "network", "match": wan[target][0], "matches": wan[target]}
                elif any(ip_value(sites[key].get("wan_ip")) == target for key in candidates):
                    report["site_conflicts"].append({"node_id": node.id, "address": target, "inferred": candidates,
                                                     "declared": declared, "selected": label,
                                                     "reason": "wan_ip", "review_required": True})
                    continue
                elif (ip := ip_value(target)) and any(
                    ipaddress.ip_address(ip) in subnet for subnet in subnets.get(site, [])
                ):
                    channel = "lan"
                    evidence = {"source": "network", "match": f"sites/{site}/subnets",
                                "subnets": [str(s) for s in subnets[site] if ipaddress.ip_address(ip) in s]}
            if channel:
                node.address_channels[target] = channel
                report["channel_updates"] += 1
                report["changes"].append({"node_id": node.id, "field": "channel", "address": target,
                                          "value": channel, **evidence})
    return Graph.model_validate(updated.model_dump()), report


def main():
    import yaml

    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("network", "map", "smokeping-targets", "output", "report"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    args.network, args.map, args.smokeping_targets, args.output, args.report = distinct_paths(
        parser, args.network, args.map, args.smokeping_targets, args.output, args.report)
    graph = read_graph(parser, args.map)
    network = yaml.safe_load(args.network.read_text(encoding="utf-8-sig"))
    targets = smokeping_targets(args.smokeping_targets.read_text(encoding="utf-8-sig"))
    if not targets:
        parser.error("No FPing targets found in the supplied SmokePing groups.")
    from pydantic import ValidationError
    try:
        updated, report = annotate(graph, network, targets)
    except ValidationError as exc:
        parser.error("; ".join(f"{'.'.join(map(str, error['loc']))}: {error['msg']}"
                               for error in exc.errors()))
    publish_pair((args.output, updated.model_dump_json(indent=2) + "\n"),
                 (args.report, json.dumps(report, indent=2, ensure_ascii=False) + "\n"))


if __name__ == "__main__":
    main()
