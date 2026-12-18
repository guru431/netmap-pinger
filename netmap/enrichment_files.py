"""Validate destinations and replace enrichment artifacts atomically."""

import argparse
from contextlib import ExitStack
import itertools
import json
import os
import shutil
from pathlib import Path
import stat
import sys
import tempfile
from typing import get_args

from .model import Channel, Graph, MAX_BODY_BYTES


def read_mapping(path, *, json_only=False):
    text = path.read_text(encoding="utf-8-sig")
    if json_only or path.suffix.lower() == ".json":
        result = json.loads(text)
    else:
        try:
            import yaml
        except ImportError:
            raise ValueError("Install YAML support with python -m pip install -r requirements-tools.txt") from None
        try:
            result = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"{path}: {exc}") from exc
    if not isinstance(result, dict):
        raise ValueError(f"{path}: expected an object")
    return result


def run_cli(step, description):
    from . import comments, enrich, inventory, labels

    parser = argparse.ArgumentParser(description=description)
    for option in ("network", "map", "output", "report"):
        parser.add_argument("--" + option, type=Path, required=option in {"network", "map"})
    parser.add_argument("--dry-run", action="store_true", help="Print report without writing files")
    if step in ("inventory", "enrich"):
        parser.add_argument("--dns", type=Path, required=step == "inventory")
    if step in ("labels", "enrich"):
        parser.add_argument("--smokeping-targets", type=Path, required=step == "labels")
        parser.add_argument("--group-map", type=Path)
        parser.add_argument("--probes", default="FPing,FPing6")
    if step == "enrich":
        steps = ["inventory", "labels", "comments"]
        parser.add_argument("--steps", nargs="+", choices=steps, default=steps)
    args = parser.parse_args()
    if not args.dry_run and not (args.output and args.report):
        parser.error("--output and --report are required unless --dry-run is set")
    try:
        distinct_paths(parser, *(p for p in vars(args).values() if isinstance(p, Path)))
        graph = read_graph(parser, args.map)
        network = read_mapping(args.network)
        for key in (*inventory.SECTIONS, "sites", "web-domains"):
            if not isinstance(network.get(key) or {}, dict):
                raise ValueError(f"Expected a mapping in {key}")
        dns = read_mapping(args.dns, json_only=True) if getattr(args, "dns", None) else {}
        groups = read_mapping(args.group_map) if getattr(args, "group_map", None) else labels.GROUPS
        if not all(isinstance(k, str) and v in get_args(Channel) for k, v in groups.items()):
            raise ValueError("Invalid SmokePing group or channel")
        targets = {}
        if getattr(args, "smokeping_targets", None):
            targets = labels.smokeping_targets(args.smokeping_targets.read_text(encoding="utf-8-sig"),
                                              groups, {p.strip() for p in args.probes.split(",")})
            if not targets:
                raise ValueError("No matching SmokePing targets")
        if step == "enrich":
            updated, report = enrich.prepare(graph, network, args.steps, dns, targets, groups)
        elif step == "inventory":
            updated, report = inventory.enrich(graph, network, dns)
        elif step == "labels":
            updated, report = labels.annotate(graph, network, targets, groups)
        else:
            updated, report = comments.annotate(graph, network)
        formatted = updated.model_dump_json(indent=2) + "\n"
        for mode, value in (("formatted", formatted), ("compact", updated.model_dump_json())):
            if len(value.encode()) > MAX_BODY_BYTES:
                print(f"Warning: {mode} JSON exceeds the 16 MiB request limit", file=sys.stderr)
        summary = json.dumps(report, ensure_ascii=False, indent=2)
        if args.dry_run:
            print(summary)
        else:
            publish_pair((args.output, formatted), (args.report, summary + "\n"))
    except (ValueError, OSError, RecursionError, RuntimeError) as exc:
        parser.error(str(exc))


def read_graph(parser, path: Path) -> Graph:
    try:
        return Graph.model_validate_json(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        parser.error(f"{path}: {exc}")


def distinct_paths(parser, *paths: Path):
    resolved = [path.resolve() for path in paths]
    for left, right in itertools.combinations(resolved, 2):
        if left == right or (left.exists() and right.exists() and left.samefile(right)):
            parser.error("Inputs, output and report must use separate files.")
    return resolved


def publish_pair(*artifacts: tuple[Path, str]):
    previous_files = set()
    try:
        with ExitStack() as stack:
            prepared = []
            for path, text in artifacts:
                scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=path.parent)))
                temporary = scratch / "new"
                temporary.write_text(text, encoding="utf-8")
                previous = None
                mode = 0o600
                if path.exists():
                    fd, filename = tempfile.mkstemp(prefix=".netmap-previous-", dir=path.parent)
                    os.close(fd)
                    previous = Path(filename)
                    previous_files.add(previous)
                    mode = stat.S_IMODE(path.stat().st_mode)
                    shutil.copyfile(path, previous)
                temporary.chmod(mode)
                prepared.append((path, temporary, previous, mode))

            installed = []
            try:
                for path, temporary, previous, mode in prepared:
                    temporary.replace(path)
                    installed.append((path, previous, mode))
            except BaseException:
                for path, previous, mode in reversed(installed):
                    if previous is None:
                        path.unlink()
                    else:
                        try:
                            previous.replace(path)
                            previous_files.remove(previous)
                            path.chmod(mode)
                        except OSError as exc:
                            previous_files.discard(previous)
                            raise RuntimeError(f"Could not restore {path}. Previous result: {previous}") from exc
                raise
    finally:
        for previous in previous_files:
            try:
                try:
                    previous.unlink(missing_ok=True)
                except PermissionError:
                    if os.name != "nt":
                        raise
                    previous.chmod(0o600)
                    previous.unlink(missing_ok=True)
            except OSError as exc:
                print(f"Could not remove {previous}: {exc}", file=sys.stderr)
