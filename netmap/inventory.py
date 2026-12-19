"""Enrich existing map nodes from declared host addresses and forward-confirmed DNS names.

This reads an inventory; it does not discover hosts or change network/network.yaml.
Shared gateway/NAT/service addresses never establish a device's identity.
"""
from __future__ import annotations

import ipaddress
import re

from .enrichment_files import run_cli
from .model import Graph, address

SECTIONS = ("routers", "servers-windows", "servers-windows-srv", "servers-windows-hnm",
            "servers-linux", "vpn-servers", "workstations", "vpn-clients", "cameras",
            "printers", "lan-other", "iot", "mobile-devices")
IP_FIELDS = ("ip", "alt_ip", "alt_ips", "wan_ip", "vpn_ip", "alt_vpn_ips", "lan_ip",
             "public_ip", "private_ip", "real_ip", "ipv4", "ipv6", "addresses")
NAME_FIELDS = ("hostname", "domain", "wan_domain", "fqdn", "alias", "aliases")


def values(value):
    return value if isinstance(value, list) else [value]


def ip_value(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_interface(value.strip()).ip
    except ValueError:
        return None
    literal = getattr(ip, "ipv4_mapped", None) or ip
    if "%" in value or literal.is_unspecified or literal.is_loopback or literal.is_multicast or literal.is_link_local:
        return None
    return str(ip)


def ip_literal(value):
    try:
        ipaddress.ip_interface(value.strip())
    except ValueError:
        return False
    return True


def names(value) -> list[str]:
    result = []
    for item in values(value):
        if not isinstance(item, str) or ip_literal(item):
            continue
        try:
            result.append(address(item))
        except ValueError:
            continue
    return result


RETIRED = re.compile(r"(?<!не )(?<!not )\b(?:удал[её]н[аоы]?|removed|retired|decommissioned)\b", re.I)


def interface_retired(interface: dict) -> bool:
    status = str(interface.get("status") or "").strip()
    if status:
        return status.lower() == "decommission" or bool(RETIRED.fullmatch(status))
    note = " ".join(str(interface.get("note") or "").split())
    return bool(RETIRED.search(note))


def records(network: dict) -> list[dict]:
    result = []
    for section in SECTIONS:
        for key, entry in (network.get(section) or {}).items():
            if not isinstance(entry, dict):
                continue
            if not isinstance(entry.get("interfaces") or {}, dict):
                raise ValueError(f"{section}/{key}/interfaces: expected an object")
            ips, active, retired, sources = set(), {}, {}, {}
            for interface_name, interface in (entry.get("interfaces") or {}).items():
                if not isinstance(interface, dict):
                    continue
                destination = retired if interface_retired(interface) else active
                for field in IP_FIELDS:
                    for value in values(interface.get(field)):
                        if ip := ip_value(value):
                            destination.setdefault(ip, set()).add(interface_name)
                            if destination is active:
                                sources.setdefault(ip, []).append(f"interfaces/{interface_name}/{field}")
            for field in IP_FIELDS:
                for value in values(entry.get(field)):
                    if ip := ip_value(value):
                        ips.add(ip)
                        sources.setdefault(ip, []).append(field)
            for index, vpn in enumerate(values(entry.get("vpn"))):
                if isinstance(vpn, dict):
                    for field in IP_FIELDS:
                        for value in values(vpn.get(field)):
                            if ip := ip_value(value):
                                ips.add(ip)
                                sources.setdefault(ip, []).append(f"vpn/{index}/{field}")
            ips.difference_update(retired.keys() - active.keys())
            ips.update(active)
            aliases = set(names(key))
            for field in NAME_FIELDS:
                aliases.update(names(entry.get(field)))
            result.append({"key": key, "section": section,
                           "primary": next((ip for field in ("ip", "vpn_ip")
                                            if (ip := ip_value(entry.get(field))) in ips), None),
                           "ips": sorted(ips), "names": sorted(aliases), "sources": sources,
                           "interface_conflicts": [
                               {"address": ip, "active": sorted(active[ip]), "retired": sorted(retired[ip])}
                               for ip in sorted(active.keys() & retired.keys())]})
    return result


def identity(record):
    return f"{record['section']}/{record['key']}"


def declared_site(node, entry, conflicts):
    value = entry.get("site", "")
    if not isinstance(value, str):
        conflicts.append({"node_id": node.id, "reason": "invalid_site", "review_required": True})
        return node.site
    return node.site or value.strip()


def explicit_site(label, sites):
    matches = [site for site in sites if site.casefold() == label.strip().casefold()]
    return matches[0] if len(matches) == 1 else None


def valid_sites(sites):
    result = {}
    if not isinstance(sites, dict):
        raise ValueError("sites: expected an object")
    for key, fields in sites.items():
        if not isinstance(fields, dict):
            continue
        subnets = []
        for subnet in values(fields.get("subnets")):
            if not isinstance(subnet, str):
                continue
            try:
                ipaddress.ip_network(subnet)
            except ValueError:
                raise ValueError(f"sites/{key}: invalid CIDR {subnet}") from None
            subnets.append(subnet)
        result[str(key)] = dict(fields, subnets=subnets)
    return result


def target_sites(target, sites):
    sites = valid_sites(sites)
    ip = ip_value(target)
    if ip is None:
        if ip_literal(target):
            return []
        return [site for site, fields in sites.items() if not fields.get("wan_domain_stale")
                and target in names(fields.get("wan_domain"))]
    wan = [site for site, fields in sites.items()
           if ip in (ip_value(fields.get("wan_gateway")), ip_value(fields.get("wan_ip")))]
    return wan or [site for site, fields in sites.items()
                   if any(ipaddress.ip_address(ip) in ipaddress.ip_network(cidr)
                          for cidr in fields.get("subnets") or [])]


def provider_address(target, site):
    return (target == ip_value(site.get("wan_ip"))
            and (not ipaddress.ip_address(target).is_global or "CG-NAT" in str(site.get("wan_ip_note"))))


def address_owners(candidates):
    owners = {}
    for record in candidates:
        for ip in record["ips"]:
            owners.setdefault(ip, set()).add(identity(record))
    return owners


def match(node, candidates: list[dict], owners: dict) -> dict | None:
    primary = ip_value(node.addresses[0]) if node.addresses else None
    known_ips = {ip for a in node.addresses if (ip := ip_value(a))}
    known_names = set(names(node.name)) | {a for a in node.addresses if not ip_literal(a)}
    ranked = []
    for record in candidates:
        exact_primary = bool(primary and primary == record["primary"])
        overlap = known_ips.intersection(record["ips"])
        name_match = known_names.intersection(record["names"])
        unique = {ip for ip in overlap if len(owners[ip]) == 1}
        if overlap and (unique or name_match):
            score = 100 * (exact_primary and primary in unique) + 20 * bool(name_match) + min(len(unique), 10)
            ranked.append((score, record))
    ranked.sort(key=lambda item: item[0], reverse=True)
    if not ranked or (len(ranked) > 1 and ranked[0][0] == ranked[1][0]):
        return None
    return ranked[0][1]


def match_nodes(graph, candidates):
    owners = address_owners(candidates)
    dns_nodes = {node.id for node in graph.nodes if node.addresses and not ip_literal(node.addresses[0])}
    matches = {node.id: match(node, candidates, owners) for node in graph.nodes if node.id not in dns_nodes}
    nodes_by_record = {}
    for node_id, record in matches.items():
        if record:
            nodes_by_record.setdefault(identity(record), []).append(node_id)
    conflicts = [{"record": key, "nodes": ids} for key, ids in nodes_by_record.items() if len(ids) > 1]
    for conflict in conflicts:
        for node_id in conflict["nodes"]:
            matches.pop(node_id)
    return matches, dns_nodes, conflicts


def enrich(graph: Graph, network: dict, dns: dict) -> tuple[Graph, dict]:
    updated = graph.model_copy(deep=True)
    normalized_dns, excluded = {}, {}
    for key, answers in dns.items():
        if not isinstance(answers, list):
            raise ValueError(f"DNS {key}: expected a list of addresses")
        for alias in names(key):
            valid = normalized_dns.setdefault(alias, set())
            for value in answers:
                if ip := ip_value(value):
                    valid.add(ip)
                else:
                    excluded.setdefault(alias, set()).add(str(value))
    candidates = records(network)
    ip_owners, name_owners = address_owners(candidates), {}
    for candidate in candidates:
        for alias in candidate["names"]:
            name_owners.setdefault(alias, set()).add(identity(candidate))
    for domain, entry in (network.get("web-domains") or {}).items():
        if not isinstance(entry, dict) or not (owner := entry.get("hosted_on")):
            continue
        if not isinstance(owner, str):
            raise ValueError(f"web-domains/{domain}/hosted_on: expected text")
        owners = {identity(r) for r in candidates if owner in (r["key"], identity(r))} or {owner}
        for alias in names(domain):
            name_owners.setdefault(alias, set()).update(owners)
    changes, unmatched, skipped_shared = [], [], []
    prepared, map_owners, matched_owners = [], {}, {}
    matches, dns_nodes, conflicts = match_nodes(updated, candidates)
    blocked_nodes = {node_id for conflict in conflicts for node_id in conflict["nodes"]}
    for node in updated.nodes:
        selected = matches.get(node.id)
        by_name = {owner for alias in names(node.name) for owner in name_owners.get(alias, ())}
        if selected and by_name and identity(selected) not in by_name:
            conflicts.append({"node": node.id, "match_by_ip": identity(selected), "matches_by_name": sorted(by_name)})
        for target in node.addresses:
            if ip := ip_value(target):
                map_owners.setdefault(ip, set()).add(node.id)
                if not selected and len(ip_owners.get(ip, ())) > 1:
                    conflicts.append({"node": node.id, "address": ip,
                                      "inventory_owners": sorted(ip_owners[ip]), "review_required": True})
        record = selected if node.id not in blocked_nodes else None
        owned = set(record["ips"] if record else ())
        if record:
            shared = {ip for ip in owned if len(ip_owners[ip]) > 1 and ip not in node.addresses}
            skipped_shared.extend({"node": node.id, "address": ip, "owners": sorted(ip_owners[ip])} for ip in sorted(shared))
            owned -= shared
        proposed = sorted(owned)
        # Domain-only Internet probes represent that endpoint rather than a physical host.
        domain_probe = node.id in dns_nodes
        if domain_probe:
            for alias in node.addresses:
                if alias not in excluded:
                    owned.update(normalized_dns.get(alias, ()))
            proposed.extend(sorted(owned))
        if not record:
            owned.update(ip for a in node.addresses if (ip := ip_value(a)))
        else:
            for target in node.addresses:
                ip = ip_value(target)
                other = sorted(ip_owners.get(ip, set()) - {identity(record)})
                if ip and ip not in owned and other:
                    conflicts.append({"node": node.id, "name": node.name, "address": ip,
                                      "inventory_owners": other})
        prepared.append((node, record, proposed))
        for ip in owned:
            matched_owners.setdefault(ip, set()).add(node.id)
    records_by_node = {node.id: identity(record) for node, record, _ in prepared if record}
    aliases_by_node, ambiguous_dns = {}, []
    for alias, resolved in sorted(normalized_dns.items()):
        nodes = {node_id for ip in resolved for node_id in matched_owners.get(ip, ())}
        inventory_owners = {owner for ip in resolved for owner in ip_owners.get(ip, ())}
        declared = name_owners.get(alias, set())
        shared = any(len(map_owners.get(ip, ())) > 1 for ip in resolved)
        mismatch = declared and any(records_by_node.get(node) not in declared for node in nodes)
        unknown = sorted({ip for ip in resolved if not matched_owners.get(ip)} | excluded.get(alias, set()))
        if alias in excluded:
            nodes.update(n.id for n in graph.nodes if n.id in dns_nodes and alias in n.addresses)
        if (nodes or inventory_owners or alias in excluded) and (len(nodes) != 1 or len(inventory_owners) > 1 or
                len(declared) > 1 or shared or mismatch or unknown or nodes & blocked_nodes):
            ambiguous_dns.append({"alias": alias, "addresses": sorted(resolved), "nodes": sorted(nodes),
                                  "inventory_owners": sorted(inventory_owners | declared), "unconfirmed": unknown})
        elif len(nodes) == 1:
            aliases_by_node.setdefault(next(iter(nodes)), []).append(alias)
    for node, record, proposed in prepared:
        proposed.extend(aliases_by_node.get(node.id, ()))
        before = list(node.addresses)
        node.addresses = list(dict.fromkeys([*before, *proposed]))
        if node.addresses != before:
            changes.append({"id": node.id, "name": node.name,
                            "record": f"{record['section']}/{record['key']}" if record else None,
                            "added": [a for a in node.addresses if a not in before],
                            "evidence": {
                                a: ({"source": "network", "fields": [
                                    f"{identity(record)}/{field}" for field in record["sources"][a]
                                ], "reason": "inventory device matched by address and ownership"}
                                    if record and a in record["sources"] else
                                    {"source": "dns", "records": [a] if a in normalized_dns else
                                     [alias for alias in before if a in normalized_dns.get(alias, ())],
                                     "reason": "forward DNS confirms the address"})
                                for a in node.addresses if a not in before
                            }})
        if not record:
            unmatched.append({"id": node.id, "name": node.name, "addresses": before})
    # Validate again after constructing the full topology; preserve the original revision for CAS.
    updated = Graph.model_validate(updated.model_dump())
    return updated, {"changed_nodes": changes, "unmatched": unmatched, "conflicts": conflicts,
                     "skipped_shared": skipped_shared, "ambiguous_dns": ambiguous_dns,
                     "interface_conflicts": [{"record": identity(record), **item}
                                             for record in candidates for item in record["interface_conflicts"]],
                     "before": sum(len(n.addresses) for n in graph.nodes),
                     "after": sum(len(n.addresses) for n in updated.nodes)}


def main():
    run_cli("inventory", __doc__)


if __name__ == "__main__":
    main()
