"""Validate destinations and replace enrichment artifacts atomically."""

from contextlib import ExitStack
import itertools
import os
import shutil
from pathlib import Path
import stat
import tempfile


from .model import Graph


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
                if path.exists():
                    fd, filename = tempfile.mkstemp(prefix=".netmap-previous-", dir=path.parent)
                    os.close(fd)
                    previous = Path(filename)
                    previous_files.add(previous)
                    shutil.copy2(path, previous)
                temporary.chmod(stat.S_IMODE(previous.stat().st_mode) if previous is not None else 0o600)
                prepared.append((path, temporary, previous))

            installed = []
            try:
                for path, temporary, previous in prepared:
                    temporary.replace(path)
                    installed.append((path, previous))
            except BaseException:
                for path, previous in reversed(installed):
                    if previous is None:
                        path.unlink()
                    else:
                        try:
                            previous.replace(path)
                        except OSError as exc:
                            previous_files.remove(previous)
                            raise RuntimeError(f"Could not restore {path}. Previous result: {previous}") from exc
                raise
    finally:
        for previous in previous_files:
            previous.unlink(missing_ok=True)
