"""Fast checks across the browser, API, deployment examples and maintained guides."""
import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
from typing import get_args
from urllib.parse import unquote, urlsplit

from netmap.app import create_app, editable_map, map_scope
from netmap.model import Channel

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "netmap"
STATIC = APP / "static"
DEPLOY = APP / "deploy"


def text(path):
    return path.read_text(encoding="utf-8")


def test_current_markdown_links():
    def anchors(markdown):
        for heading in re.findall(r"^#+ (.+)$", markdown, re.M):
            yield re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")

    docs = [*ROOT.glob("README*.md"), ROOT / "AGENTS.md", ROOT / "CLAUDE.md",
            *(p for p in (ROOT / "docs").rglob("*.md") if "superpowers" not in p.parts)]
    for doc in docs:
        for link in re.findall(r"\]\(([^)]+)\)", text(doc)):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target = doc.parent / unquote(url.path) if url.path else doc
            assert target.exists(), (doc, link)
            if url.fragment and target.suffix == ".md":
                assert unquote(url.fragment) in set(anchors(text(target))), (doc, link)


def test_service_contracts_and_runtime_pins():
    pins = {}
    for line in text(APP / "requirements.txt").splitlines():
        assert re.fullmatch(r"[\w.-]+==[\w.]+", line), line
        package, version = line.split("==")
        pins[package] = version
    lock = text(DEPLOY / "linux-cp312.lock")
    for package, version in pins.items():
        assert re.search(rf"^{re.escape(package + '==' + version)} --hash=sha256:[0-9a-f]{{64}}$", lock, re.M)
    keys = set()
    for path in APP.glob("*.py"):
        source = text(path)
        keys.update(re.findall(r"\bNETMAP_[A-Z_]+\b", source))
        if path.name == "enrichment_files.py":
            continue  # optional CLI-only YAML dependency
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom) and not node.level:
                modules = [node.module]
            elif isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            else:
                continue
            for module in modules:
                name = module.split(".")[0]
                assert name in sys.stdlib_module_names or name.replace("_", "-") in pins, (path, name)
    documented = set(re.findall(r"\bNETMAP_[A-Z_]+\b", text(ROOT / "docs/guide.ru.md")))
    assert documented == keys | {"NETMAP_BROWSER_OUTPUT_DIR", "NETMAP_CHECK_PERF"}
    assert keys == set(re.findall(r"\bNETMAP_[A-Z_]+\b", text(DEPLOY / "netmap-pinger.env.example")))
    for name in ("service", "socket"):
        unit = text(DEPLOY / ("netmap-pinger." + name))
        assert {"[Unit]", "[" + name.title() + "]", "[Install]"} <= set(unit.splitlines())


def test_api_scope_and_browser_constants():
    api = text(STATIC / "access.js")
    pattern = re.search(r"const mapAPIs = /(.+)/;", api)[1]
    app = create_app(":memory:", monitoring=False)
    for route in app.routes:
        if not hasattr(route, "dependant"):
            continue
        scoped = any(d.call in {editable_map, map_scope} for d in route.dependant.dependencies)
        path = re.sub(r"\{[^}]+\}", "1", route.path[1:])
        assert bool(re.match(pattern, path)) == (scoped or path == "api/state"), path
    channels = text(STATIC / "app.js").split("const channels = {")[1].split("};")[0]
    assert set(re.findall(r"'?([\w-]+)'?:\{label:", channels)) == set(get_args(Channel))


class Labels(HTMLParser):
    def __init__(self):
        super().__init__()
        self.keys = set()
        self.translate = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        self.translate = "data-i18n" in values
        for name in values.get("data-i18n-attrs", "").split():
            self.keys.add(values[name])

    def handle_data(self, data):
        if self.translate:
            self.keys.add(data)
        self.translate = False


def test_translations_match_ui_and_api():
    labels = Labels()
    labels.feed(text(STATIC / "index.html"))
    required = labels.keys
    strings = set()
    for path in STATIC.glob("*.js"):
        if path.name == "en.js":
            continue
        for literal in re.findall(r"""\btr\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", text(path)):
            if not re.search("[а-яё]", literal, re.I):
                continue
            required.add(ast.literal_eval(literal))
    for module in ("app", "model", "history", "monitor", "diagnostics", "statistics", "access", "accounts", "store"):
        for node in ast.walk(ast.parse(text(APP / (module + ".py")))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                strings.add(node.value)
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") in {
                    "HTTPException", "JSONResponse", "QuotaExceeded", "ValueError", "Conflict", "LookupError"}:
                for arg in node.args:
                    for part in ast.walk(arg):
                        if isinstance(part, ast.Constant) and isinstance(part.value, str) and re.search("[а-яё]", part.value, re.I):
                            required.add(part.value)
    translations = {}
    for line in text(STATIC / "en.js").splitlines():
        if line.startswith('  "'):
            (key, value), = json.loads("{" + line.rstrip(",") + "}").items()
            assert key not in translations, key
            assert sorted(re.findall(r"\{\d+\}", key)) == sorted(re.findall(r"\{\d+\}", value)), key
            translations[key] = value
    assert not required - translations.keys(), sorted(required - translations.keys())
    legacy = {"Направление запрещено политикой опроса: {0}", "Ошибка ping или разрешения DNS"}
    assert not translations.keys() - strings - required - legacy, sorted(translations.keys() - strings - required - legacy)
