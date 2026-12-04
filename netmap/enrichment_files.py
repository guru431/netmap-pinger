"""Validate destinations and replace enrichment artifacts atomically."""

import itertools
from pathlib import Path
import stat
import tempfile


def distinct_paths(parser, *paths: Path):
    resolved = [path.resolve() for path in paths]
    for left, right in itertools.combinations(resolved, 2):
        if left == right or (left.exists() and right.exists() and left.samefile(right)):
            parser.error("Inputs, output and report must use separate files.")
    return resolved


def atomic_text(path: Path, text: str):
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        temporary = Path(scratch) / path.name
        temporary.write_text(text, encoding="utf-8")
        temporary.chmod(stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o600)
        temporary.replace(path)
