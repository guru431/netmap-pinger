"""Write a standalone Friendly Pinger 5 .map from saved or computed coordinates."""
from __future__ import annotations

import re
from typing import Annotated

from pydantic import Field

from .model import Graph, StrictModel, edge_geometry


Pixel = Annotated[int, Field(strict=True, ge=0, le=10_000_000)]
Point = tuple[Pixel, Pixel]


class DiagramLayout(StrictModel):
    """Only placement comes from the browser. Device data comes from the authorized map."""
    revision: int = Field(ge=0)
    positions: dict[str, Point]
    bends: dict[str, list[Point]]
    captions: dict[str, Point]


# Standard groups in Friendly Pinger 5.0.1 (Demo.map covers 1–34) and stock Images\On GIF sizes.
# Left/Top locate the icon corner, whereas Netmap stores the centre.
DEVICES = {
    "server": (1, 26, 48), "workstation": (2, 32, 32), "workstationsmall": (3, 16, 16),
    "computer": (4, 32, 32), "laptop": (5, 46, 29), "internetserver": (6, 47, 60),
    "mailserver": (7, 40, 60), "router": (8, 48, 21), "terminalserver": (9, 48, 21),
    "minicomputer": (10, 25, 34), "pda": (11, 19, 29), "sharedresource": (12, 32, 32),
    "folder": (13, 24, 22), "internetshortcut": (14, 24, 27), "hub": (15, 48, 20),
    "bridge": (16, 48, 20), "multiplexer": (17, 48, 29), "repeater": (18, 30, 21),
    "firewall": (19, 22, 42), "mainframe": (20, 48, 48), "modem": (21, 35, 16),
    "card": (22, 26, 16), "printer": (23, 48, 36), "plotter": (24, 47, 43),
    "scanner": (25, 34, 34), "fax": (26, 47, 32), "telephone": (27, 30, 24),
    "communicationtower": (28, 25, 80), "satellite": (29, 74, 53), "satellitedish": (30, 37, 45),
    "network": (31, 98, 46), "city": (32, 45, 46), "town": (33, 63, 34), "switch": (34, 47, 17),
    "fiberconverter": (35, 34, 19), "radiomodem": (36, 36, 48),
}
ALIASES = {
    "ap": "radiomodem", "wifi": "radiomodem", "nas": "server", "networkprinter": "printer",
    "phone": "telephone", "cloud": "network", "internet": "network", "vps": "server",
    "commtower": "communicationtower",
    "коммутатор": "switch", "сервер": "server", "принтер": "printer", "телефон": "telephone", "облако": "network",
}


def _device(kind: str) -> tuple[int, int, int]:
    # FPinger's own type names include "WorkStation (small)" and "Radio Modem".
    key = re.sub(r"[\s_()\-]+", "", kind.casefold())
    if re.search(r"accesspoint|wirelessap|точкадоступа|радиомодем", key):
        return DEVICES["radiomodem"]
    if re.search(r"router|gateway|маршрутизатор|роутер|шлюз", key):
        return DEVICES["radiomodem" if re.search(r"wifi|wireless|беспровод", key) else "router"]
    return DEVICES.get(ALIASES.get(key, key), DEVICES["computer"])


def _text(field: str, values: list[str]) -> list[str]:
    if len(values) == 1:
        return [f" {field}={values[0]}"]
    return [f" [{field}]", f"  Count={len(values)}",
            *(f"  Item{i}={value}" for i, value in enumerate(values))]


def export_friendly(graph: Graph, layout: DiagramLayout | None = None) -> bytes:
    nodes = {node.id: node for node in graph.nodes}
    devices = []
    dx = dy = 0
    for node in graph.nodes:
        group, width, height = _device(node.kind)
        x, y = layout.positions[node.id] if layout else (node.x, node.y)
        left, top = round(x - width / 2), round(y - height / 2)
        devices.append((node, group, left, top))
        dx, dy = max(dx, -left), max(dy, -top)

    # Shift the entire drawing together if anything lies above or left of the origin.
    paths = []
    for edge in graph.edges:
        if layout:
            if not edge.from_id or not edge.to_id:
                continue  # Free ends have no coordinates in the automatic diagram.
            points = [layout.positions[edge.from_id], *layout.bends.get(edge.id, []), layout.positions[edge.to_id]]
        else:
            points = edge_geometry(edge, nodes)
        paths.append((edge, points))
        for x, y in points:
            dx, dy = max(dx, -round(x)), max(dy, -round(y))

    lines = []
    for index, (node, group, left, top) in enumerate(devices):
        lines.append(f"[Device{index}]")
        if not node.addresses:
            lines.append(f" Name={node.name}")
        lines.extend((f" Left={left + dx}", f" Top={top + dy}", f" Group={group}", f" ID={index}"))
        if node.addresses:
            primary = node.addresses[0]
            lines.append(f" Address={primary}")
            if len(node.addresses) > 1:
                lines.append(" Addresses=" + ";".join(node.addresses[1:]))

            # Keep long lists off neighbouring icons. Only the primary address has a live macro.
            name = node.name.replace("%Address", primary).strip().rstrip(".").casefold()
            labels = [addr for addr in node.addresses if addr != name]
            if labels and labels[0] == primary:
                labels[0] = "%Address"
            if len(labels) > 2:
                lines.extend(_text("Hint", labels[2:]))
            lines.extend(_text("Name", [node.name, *labels[:2]]))

    if layout:
        sites = dict.fromkeys(node.site for node in graph.nodes if node.site and node.site in layout.captions)
        for index, site in enumerate(sites):
            x, y = layout.captions[site]
            lines.extend((f"[Label{index}]", f" Left={x + dx}", f" Top={y + dy}",
                          " [Text]", "  Count=1", f"  Item0={site}"))

    for index, (edge, points) in enumerate(paths):
        rgb = edge.color.upper()
        lines.extend((f"[Line{index}]", f" Color=$00{rgb[5:7]}{rgb[3:5]}{rgb[1:3]}",
                      " Nodes=" + "".join(f"[{round(x) + dx};{round(y) + dy}]" for x, y in points)))
        if edge.label:
            lines.append(f" Hint={edge.label}")
    return ("\r\n".join(lines) + "\r\n").encode("cp1251", errors="replace")
