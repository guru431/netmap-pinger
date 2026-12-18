"""Import FPinger's indented INI format, including nested [Name] arrays and polylines.

Line endpoints in .map are coordinates, not device IDs. Preserve every polyline;
attach endpoints only when a unique icon rectangle is within 8 original pixels.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import tempfile
from contextlib import closing
from pathlib import Path

from .model import Edge, Graph, Node, Settings
from .store import Store


def sections(text: str) -> dict[str, dict]:
    data, section, nested = {}, None, None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.rstrip()
        if match := re.fullmatch(r"\[([^]]+)\]", line):
            section = match[1]
            if section in data:
                raise ValueError(f"Повторяющиеся секции Friendly Pinger: {section}, строка {number}")
            data[section] = {}
            nested = None
        elif section is not None and (match := re.fullmatch(r"\s+\[([^]]+)\]", line)):
            nested = match[1]
            if nested in data[section]:
                raise ValueError(f"{section}: повтор или конфликт поля {nested}, строка {number}")
            data[section][nested] = {}
        elif line.lstrip().startswith("["):
            raise ValueError(f"Некорректная секция Friendly Pinger, строка {number}: {line}")
        elif section is not None and "=" in line:
            key, value = line.strip().split("=", 1)
            use_nested = nested is not None and line.startswith(("  ", "\t\t"))
            fields = data[section][nested] if use_nested else data[section]
            if key in fields:
                location = f"{section}/{nested}" if use_nested else section
                raise ValueError(f"{location}: повтор или конфликт поля {key}, строка {number}")
            fields[key] = value
    return data


COLORS = {"clRed": "#dc5252", "clLime": "#32b98a", "clGreen": "#32b98a",
          "clYellow": "#d7ad39", "clWhite": "#cbd5e1", "clBlue": "#4c8bdf",
          "clAqua": "#29adb5", "clFuchsia": "#c66bd3", "clBlack": "#64748b"}


def color(value: str) -> str:
    if value in COLORS:
        return COLORS[value]
    if re.fullmatch(r"\$[0-9a-fA-F]{8}", value):
        return "#" + value[7:9] + value[5:7] + value[3:5]  # Delphi $00BBGGRR
    return "#7894a5"


def convert(bundle: dict) -> Graph:
    if not isinstance(bundle, dict) or not all(isinstance(bundle.get(k), str) for k in ("map", "config")):
        raise ValueError("Expected map and config strings in the Friendly Pinger bundle")
    raw = base64.b64decode(bundle["map"], validate=True).decode("cp1251")
    source = sections(raw)
    if not any(re.fullmatch(r"(Device|Line)\d+", key) for key in source):
        raise ValueError("Нет секций устройств или линий Friendly Pinger")
    config = sections(bundle["config"])
    for data in (source, config):
        for key, fields in data.items():
            for field, value in fields.items():
                if isinstance(value, dict) and (field in {"ID", "Group", "Address", "Addresses", "MainImage",
                                                          "Left", "Top", "Color", "Nodes", "PingPeriod", "PingTimeOut"}
                                               or field == "Name" and data is config):
                    raise ValueError(f"{key}/{field}: expected text")
    types = {value.get("ID"): value for key, value in config.items()
             if re.fullmatch(r"Device\d+", key)}
    sizes = bundle.get("image_sizes", {})
    if not isinstance(sizes, dict) or any(
        not isinstance(pair, list) or len(pair) != 2 or not all(type(n) in (float, int) for n in pair)
        for pair in sizes.values()
    ):
        raise ValueError("Invalid image_sizes")
    nodes, rectangles, notes = [], {}, []
    for key, value in source.items():
        if not re.fullmatch(r"Device\d+", key):
            continue
        if not value.get("ID"):
            raise ValueError(f"{key}: отсутствует ID")
        device_type = types.get(value.get("Group"), {})
        width, height = sizes.get(device_type.get("MainImage", ""), [32, 32])
        left, top = float(value.get("Left", 0)), float(value.get("Top", 0))
        label = value.get("Name", {})
        if isinstance(label, dict):
            try:
                count = int(label.get("Count", 0))
                items = {key for key in label if re.fullmatch(r"Item\d+", key)}
                if count < 0 or count > len(label) or any(f"Item{i}" not in label for i in range(count)):
                    raise ValueError("Count exceeds the available label fields")
                if len(items) != count:
                    notes.append(f"{key}: Count отсутствует или занижен; лишние строки Name включены по индексам.")
                    lines = [label[item] for item in sorted(items, key=lambda item: int(item[4:]))]
                else:
                    lines = [label[f"Item{i}"] for i in range(count)]
            except ValueError:
                notes.append(f"{key}: некорректный Count или отсутствует Item в Name; имя заменено адресом устройства.")
                lines = []
        else:
            lines = [label]
        primary = value.get("Address", "").strip()
        extra = re.split(r"[;\s,]+", value.get("Addresses", "").strip())
        targets = [v for v in [primary, *extra] if v]
        name = lines[0].replace("%Address", primary) if lines else ""
        if lines and not name:
            notes.append(f"{key}: пустая подпись Name; имя заменено адресом или идентификатором устройства.")
        name = name or primary or key
        ident = "fp-" + value["ID"]
        kind = device_type.get("Name", "computer")
        nodes.append(Node(id=ident, name=name or key, addresses=targets,
                          x=left + width / 2, y=top + height / 2, kind=kind,
                          notes="\n".join(line.replace("%Address", primary) for line in lines[1:])))
        rectangles[ident] = (left, top, left + width, top + height)

    def endpoint(point):
        candidates = [ident for ident, (l, t, r, b) in rectangles.items()
                      if max(l - point[0], 0, point[0] - r)**2
                      + max(t - point[1], 0, point[1] - b)**2 <= 8**2]
        return candidates[0] if len(candidates) == 1 else None

    coordinate = re.compile(r"\s*\[(-?\d+(?:\.\d+)?);(-?\d+(?:\.\d+)?)\]")
    edges = []
    for key, value in source.items():
        if not re.fullmatch(r"Line\d+", key):
            continue
        raw_points = value.get("Nodes", "").rstrip()
        points, offset = [], 0
        while offset < len(raw_points):
            match = coordinate.match(raw_points, offset)
            if match is None:
                raise ValueError(f"{key}: повреждённые координаты около {raw_points[offset:offset+40]!r}")
            points.append(tuple(map(float, match.groups())))
            offset = match.end()
        if len(points) < 2:
            raise ValueError(f"{key}: не удалось прочитать линию")
        start, end = endpoint(points[0]), endpoint(points[-1])
        if not start or not end:
            notes.append(f"{key}: исходная линия сохранена; привязку концов нужно проверить в редакторе.")
        edges.append(Edge(id="fp-" + key.lower(), from_id=start, to_id=end, points=points,
                          color=color(value.get("Color", ""))))
    cfg = config.get("Config", {})
    return Graph(nodes=nodes, edges=edges,
                 settings=Settings(interval=float(cfg.get("PingPeriod", 15)),
                                   timeout=float(cfg.get("PingTimeOut", 3))),
                 source=bundle.get("source", "Friendly Pinger"), import_notes=notes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Sanitized Friendly Pinger export JSON")
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--db", type=Path)
    destination.add_argument("--output-json", type=Path, help="New map for web preview or enrichment")
    args = parser.parse_args()
    try:
        target = args.db or args.output_json
        if target.exists() or target.is_symlink():
            raise FileExistsError(target)
        graph = convert(json.loads(args.bundle.read_text(encoding="utf-8-sig")))
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as scratch:
            staged = Path(scratch) / "map"
            if args.db:
                with closing(Store(staged)) as store:
                    store.save(graph)
            else:
                staged.write_text(graph.model_dump_json(indent=2), encoding="utf-8")
                staged.chmod(0o600)
            target.hardlink_to(staged)
    except FileExistsError:
        parser.error("Импорт разрешён только в новый файл. Существующий файл не изменён")
    except (OSError, ValueError, KeyError, RecursionError, OverflowError) as exc:
        parser.error(str(exc))
    print(json.dumps({"nodes": len(graph.nodes), "edges": len(graph.edges),
                      "addresses": sum(len(n.addresses) for n in graph.nodes),
                      "import_notes": graph.import_notes}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
