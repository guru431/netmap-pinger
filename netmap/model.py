"""The editable topology. Addresses are list entries, never numbered fixed slots."""
from __future__ import annotations

import ipaddress
import math
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic_core import PydanticCustomError


MAX_BODY_BYTES = 16 * 1024 * 1024
AddressText = Annotated[str, Field(max_length=512)]
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]
TCPPorts = Annotated[list[Port], Field(max_length=16), AfterValidator(lambda ports: list(dict.fromkeys(ports)))]
IPERF_PORT = 5201
CONTROL = re.compile(r"[\x00-\x1f]")
MULTILINE_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f]")
Channel = Literal["lan", "sites-vpn", "openvpn", "wg-my", "wg-work", "wan", "internet"]


def address(value: str) -> str:
    if len(value) > 512 or "%" in value or CONTROL.search(value):
        raise ValueError("Нужен IP-адрес или DNS-имя без порта, URL и пробелов")
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Некорректное DNS-имя") from None
    if len(value) > 253 or not value or any(
        not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", part)
        for part in value.split(".")
    ):
        raise ValueError("Нужен IP-адрес или DNS-имя без порта, URL и пробелов")
    if re.fullmatch(r"[0-9.]+", value):
        raise ValueError("Некорректный IP-адрес")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    @field_validator("*", mode="before")
    @classmethod
    def validate_text(cls, value, info):
        multiline = info.field_name in {"notes", "address_comments"}
        pattern = MULTILINE_CONTROL if multiline else CONTROL
        if isinstance(value, dict):
            values = list(value.values()) if multiline else ()
        else:
            values = value if info.field_name == "import_notes" and isinstance(value, list) else (value,)
        if any(isinstance(v, str) and pattern.search(v) for v in values):
            raise ValueError("Недопустимый управляющий символ")
        return value


class Node(StrictModel):
    id: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    name: str = Field(min_length=1, max_length=500)
    addresses: list[Annotated[AddressText, AfterValidator(address)]] = Field(default_factory=list)
    address_comments: dict[AddressText, str] = Field(default_factory=dict)
    site: str = Field(default="", max_length=100)
    address_channels: dict[AddressText, Channel] = Field(default_factory=dict)
    # Keep existing maps at the JSON size limit editable until diagnostics are configured.
    iperf_port: Port = Field(default=IPERF_PORT, exclude_if=lambda port: port == IPERF_PORT)
    tcp_ports: TCPPorts = Field(default_factory=list, exclude_if=lambda ports: not ports)
    x: float = Field(ge=-1e7, le=1e7)
    y: float = Field(ge=-1e7, le=1e7)
    kind: str = Field(default="computer", max_length=100)
    notes: str = Field(default="", max_length=10000)
    enabled: bool = True
    allow_offline: bool = False
    netwatch: bool = True

    @property
    def netwatch_active(self) -> bool:
        return self.netwatch and self.enabled and not self.allow_offline and bool(self.addresses)

    @model_validator(mode="before")
    @classmethod
    def reject_conflicting_address_rows(cls, data):
        if not isinstance(data, dict):
            return data
        variants = {}
        for field in ("address_comments", "address_channels"):
            metadata = data.get(field)
            if not isinstance(metadata, dict):
                continue
            for raw, value in metadata.items():
                if not isinstance(raw, str) or not isinstance(value, str):
                    continue
                try:
                    canonical = address(raw)
                except ValueError:
                    continue
                cleaned = value.strip()
                previous_raw, previous_value = variants.setdefault((field, canonical), (raw, cleaned))
                if previous_value != cleaned:
                    raise PydanticCustomError("duplicate_address_metadata", "Conflicting metadata for {rows}",
                                              {"rows": f"{previous_raw}, {raw}"})
        addresses = data.get("addresses")
        comments = data.get("address_comments", {})
        channels = data.get("address_channels", {})
        if not isinstance(addresses, list) or not isinstance(comments, dict) or not isinstance(channels, dict):
            return data
        seen = {}
        for raw in addresses:
            if not isinstance(raw, str):
                continue
            try:
                canonical = address(raw)
            except ValueError:
                continue
            comment = comments.get(raw, comments.get(canonical, ""))
            pair = (comment.strip() if isinstance(comment, str) else comment,
                    channels.get(raw, channels.get(canonical)))
            previous = seen.setdefault(canonical, (raw, pair))
            if previous[1] != pair:
                raise PydanticCustomError("duplicate_address_metadata", "Conflicting metadata for {rows}",
                                          {"rows": f"{previous[0]}, {raw}"})
        return data

    @field_validator("addresses")
    @classmethod
    def clean_addresses(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))

    @field_validator("site")
    @classmethod
    def clean_site(cls, value: str) -> str:
        return value.strip()

    @field_validator("address_channels")
    @classmethod
    def clean_channels(cls, values: dict[str, Channel]) -> dict[str, Channel]:
        return {address(target): channel for target, channel in values.items()}

    @field_validator("address_comments")
    @classmethod
    def clean_comments(cls, values: dict[str, str]) -> dict[str, str]:
        result = {}
        for target, comment in values.items():
            if len(comment) > 1000:
                raise ValueError("Комментарий к адресу — не более 1000 символов")
            result[address(target)] = comment.strip()
        return result

    @model_validator(mode="after")
    def current_address_metadata(self):
        targets = set(self.addresses)
        self.address_comments = {a: c for a, c in self.address_comments.items() if a in targets}
        self.address_channels = {a: c for a, c in self.address_channels.items() if a in targets}
        return self


class Edge(StrictModel):
    id: str = Field(min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9_-]+$")
    from_id: str | None = None
    to_id: str | None = None
    points: list[tuple[float, float]] = Field(default_factory=list)
    color: str = Field(default="#7894a5", pattern=r"^#[0-9a-fA-F]{6}$")
    label: str = Field(default="", max_length=500)

    @field_validator("points")
    @classmethod
    def finite_points(cls, points):
        if any(not math.isfinite(v) or abs(v) > 1e7 for point in points for v in point):
            raise ValueError("Некорректные координаты линии")
        return points


class IperfSettings(StrictModel):
    protocol: Literal["tcp", "udp"] = "tcp"
    streams: int = Field(default=1, ge=1, le=16, strict=True)
    duration: int = Field(default=10, ge=1, le=300, strict=True)
    bandwidth_mbps: float = Field(default=10, ge=0, le=1_000_000, strict=True)
    block_size: int | None = Field(default=None, ge=1, le=1048576, strict=True)

    @model_validator(mode="after")
    def valid_udp_size(self):
        if self.protocol == "udp" and self.block_size is not None and not 16 <= self.block_size <= 65507:
            raise ValueError("Размер пакета UDP должен быть от 16 до 65507 байт")
        return self


class Settings(StrictModel):
    interval: float = Field(default=15, ge=5, le=3600)
    timeout: float = Field(default=3, ge=0.2, le=30)
    concurrency: int = Field(default=32, ge=1, le=64)
    iperf: IperfSettings = Field(default_factory=IperfSettings, exclude_if=lambda options: options == IperfSettings())
    netwatch_recipient: str = Field(default="", max_length=254)
    netwatch_minutes: int = Field(default=10, ge=1, le=525600, strict=True)

    @field_validator("netwatch_recipient")
    @classmethod
    def single_mailbox(cls, value: str) -> str:
        value = value.strip(" \t")
        if not value:
            return value
        local, _, domain = value.rpartition("@")
        valid_local = len(local) <= 64 and all(
            re.fullmatch(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+", part) for part in local.split("."))
        valid_domain = all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                           for label in domain.split("."))
        if not (valid_local and valid_domain):
            raise ValueError("Укажите один почтовый адрес без имени и списка получателей")
        return value


class Graph(StrictModel):
    revision: int = Field(default=0, ge=0)
    name: str = Field(default="Карта сети", min_length=1, max_length=200)
    nodes: list[Node] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    settings: Settings = Field(default_factory=Settings)
    source: str = Field(default="", max_length=1000)
    import_notes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_links(self):
        ids = {node.id for node in self.nodes}
        if len(ids) != len(self.nodes) or len({e.id for e in self.edges}) != len(self.edges):
            raise ValueError("Повторяющиеся идентификаторы узлов или связей")
        for edge in self.edges:
            if any(n is not None and n not in ids for n in (edge.from_id, edge.to_id)):
                raise ValueError("Связь ссылается на отсутствующий узел")
            if len(edge.points) < 2 and not (edge.from_id and edge.to_id):
                raise ValueError("У линии нужны два узла или исходные координаты")
        return self


def stored_graph(body):
    """Read legacy text without emitting control characters or probing scoped targets."""
    from pydantic import ValidationError
    import json
    try:
        return Graph.model_validate_json(body)
    except ValidationError:
        data = json.loads(body)
        if not isinstance(data, dict):
            raise
        nodes, edges, settings = data.get("nodes", []), data.get("edges", []), data.get("settings", {})
        notes = data.get("import_notes", [])
        if not (isinstance(nodes, list) and isinstance(edges, list) and isinstance(notes, list)
                and all(isinstance(s, str) for s in notes)):
            raise
        for obj in [data, *nodes, *edges, settings]:
            if not isinstance(obj, dict):
                raise
            for key, value in obj.items():
                if isinstance(value, str):
                    obj[key] = (MULTILINE_CONTROL if key == "notes" else CONTROL).sub(" ", value)
        for node in nodes:
            addresses = node.get("addresses", [])
            if not isinstance(addresses, list) or not all(isinstance(a, str) for a in addresses):
                raise
            node["addresses"] = [a for a in addresses if "%" not in a]
            for field in ("address_comments", "address_channels"):
                values = node.get(field, {})
                if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
                    raise
                node[field] = {a: MULTILINE_CONTROL.sub(" ", v) for a, v in values.items() if "%" not in a}
        if isinstance(settings.get("netwatch_minutes"), int):
            settings["netwatch_minutes"] = min(525600, settings["netwatch_minutes"])
        data["import_notes"] = [CONTROL.sub(" ", s) for s in notes]
        return Graph.model_validate(data)


def address_bindings(graph: Graph):
    return {(node.id, target) for node in graph.nodes for target in node.addresses}


def edge_geometry(edge: Edge, nodes: dict[str, Node]):
    """Classic map geometry, with attached endpoints following their current nodes."""
    points = list(edge.points) if len(edge.points) >= 2 else [None, None]
    for endpoint, index in ((edge.from_id, 0), (edge.to_id, -1)):
        if endpoint in nodes:
            node = nodes[endpoint]
            points[index] = (node.x, node.y)
    return points


def replacement_preview(current: Graph, proposed: Graph) -> dict:
    def changes(before, after, describe, geometry=False):
        added = [describe(after[id_], proposed) for id_ in after.keys() - before.keys()]
        removed = [describe(before[id_], current) for id_ in before.keys() - after.keys()]
        changed = [{"before": describe(before[id_], current),
                    "after": describe(after[id_], proposed)}
                   for id_ in sorted(before.keys() & after.keys())
                   if before[id_] != after[id_] or (geometry and
                       edge_geometry(before[id_], current_nodes) != edge_geometry(after[id_], proposed_nodes))]
        shared = before.keys() & after.keys()
        reordered = [key for key in before if key in shared] != [key for key in after if key in shared]
        return {"added": sorted(added, key=lambda row: row["id"]),
                "removed": sorted(removed, key=lambda row: row["id"]), "changed": changed,
                "reordered": reordered}

    def node_description(node, graph):
        return node.model_dump() | {"iperf_port": node.iperf_port, "tcp_ports": node.tcp_ports}

    current_nodes, proposed_nodes = ({node.id: node for node in graph.nodes} for graph in (current, proposed))

    def edge_description(edge, graph):
        nodes = current_nodes if graph is current else proposed_nodes
        return edge.model_dump() | {"from": nodes[edge.from_id].name if edge.from_id in nodes else None,
                                    "to": nodes[edge.to_id].name if edge.to_id in nodes else None,
                                    "geometry": edge_geometry(edge, nodes)}

    current_targets = {target for node in current.nodes if node.enabled for target in node.addresses}
    proposed_targets = {target for node in proposed.nodes if node.enabled for target in node.addresses}
    current_settings, proposed_settings = current.settings.model_dump(), proposed.settings.model_dump()
    current_settings["iperf"] = current.settings.iperf.model_dump()
    proposed_settings["iperf"] = proposed.settings.iperf.model_dump()
    return {
        "revision": current.revision,
        "nodes": changes({n.id: n for n in current.nodes}, {n.id: n for n in proposed.nodes}, node_description),
        "edges": changes({e.id: e for e in current.edges}, {e.id: e for e in proposed.edges},
                         edge_description, geometry=True),
        "settings": {key: {"before": value, "after": proposed_settings[key]}
                     for key, value in current_settings.items() if value != proposed_settings[key]},
        "stopped_targets": sorted(current_targets - proposed_targets),
        "single_point_edges": sorted(edge.id for edge in proposed.edges if len(edge.points) == 1),
        "metadata": {key: {"before": getattr(current, key), "after": getattr(proposed, key)}
                     for key in ("name", "source", "import_notes") if getattr(current, key) != getattr(proposed, key)},
    }
