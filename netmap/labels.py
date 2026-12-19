"""Suggest site and ICMP channel labels for an existing Netmap export."""
from __future__ import annotations

from collections import defaultdict
import ipaddress
import re

from .enrichment_files import run_cli
from .inventory import (declared_site, explicit_site, ip_value, match_nodes, names, provider_address,
                        records, target_sites, valid_sites)
from .model import Graph, address

GROUPS = {"Sites": "sites-vpn", "VPN-OVPN": "openvpn", "VPN-WG-My": "wg-my",
          "VPN-WG-Work": "wg-work", "LAN": "lan", "WAN": "wan", "Internet": "internet"}


def smokeping_targets(config: str, groups=GROUPS, probes=("FPing", "FPing6")) -> dict[str, set[str]]:
    """Read the FPing targets of the configured, two-level channel groups."""
    active = True
    targets = defaultdict(set)
    defaults, group_fields = {}, {}
    fields = defaults
    group = ""
    entries = []
    for raw in config.splitlines():
        line = raw.partition("#")[0].strip()
        if line.startswith("***") and line.endswith("***"):
            active = line.strip("* ").lower() == "targets"
            group, group_fields, defaults = "", {}, {}
            fields = defaults
        elif not active:
            continue
        elif heading := re.fullmatch(r"(\++)\s+(\S+)", line):
            fields = {}
            if len(heading[1]) == 1:
                group, group_fields = heading[2], fields
            elif len(heading[1]) == 2 and group in groups:
                entries.append((group, fields, group_fields, defaults))
        else:
            name, separator, value = line.partition("=")
            if separator:
                fields[name.strip()] = value.strip()
    for group, fields, group_fields, defaults in entries:
        probe = fields.get("probe", group_fields.get("probe", defaults.get("probe")))
        if "host" in fields and probe in probes:
            try:
                targets[address(fields["host"])].add(groups[group])
            except ValueError:
                continue
    return dict(targets)


def annotate(graph: Graph, network: dict, targets: dict[str, set[str]], groups=GROUPS) -> tuple[Graph, dict]:
    updated = graph.model_copy(deep=True)
    records_by_node = records(network)
    matches, _, conflicts = match_nodes(updated, records_by_node)
    sites = valid_sites(network.get("sites") or {})
    subnets = {site: [ipaddress.ip_network(cidr) for cidr in entry.get("subnets") or []]
               for site, entry in sites.items()}
    report = {"conflicts": conflicts, "site_updates": 0, "channel_updates": 0, "unlabeled_sites": [],
              "smokeping_missing": {}, "smokeping_ambiguous": {}, "site_conflicts": [], "changes": []}
    present = {target for node in graph.nodes for target in node.addresses}
    for target, channels in sorted(targets.items()):
        if target not in present:
            report["smokeping_missing"][target] = sorted(channels)
        if len(channels) > 1:
            report["smokeping_ambiguous"][target] = sorted(channels)

    for node in updated.nodes:
        device = matches.get(node.id)
        entry = network[device["section"]][device["key"]] if device else {}
        primary = node.addresses[0] if node.addresses else None
        declared = declared_site(node, entry, report["site_conflicts"])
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
                "match": (f"{device['section']}/{device['key']}/site" if declared else
                          f"sites/{site}" if len(inferred) == 1 else f"{device['section']}/{device['key']}"),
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
            evidence = {"source": "SmokePing", "group": next((g for g, c in groups.items() if c == channel), None)}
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
    run_cli("labels", __doc__)


if __name__ == "__main__":
    main()
