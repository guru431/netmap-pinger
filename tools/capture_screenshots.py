"""Capture the README gallery from the real web app with synthetic ICMP samples."""

import argparse
import os
from contextlib import closing
from datetime import datetime
from math import sin
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright

from netmap.app import create_app
from netmap.model import Edge, Graph, Node, Settings
from netmap.store import Store

OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
ORIGIN = "https://netmap.test"
NOW = int(datetime.fromisoformat("2026-03-18T14:30:00+03:00").timestamp())
START = NOW - 3 * 3600
WAN = "203.0.113.14"


def demo_map(ru):
    office = "Офис" if ru else "Office"
    dc = "Дата-центр" if ru else "Harbour DC"
    graph = Graph(name="Атлас" if ru else "Atlas", settings=Settings(interval=30))

    def add(site, key, name, kind, x, y, parent, targets):
        graph.nodes.append(Node(id=key, name=name, kind=kind, x=x, y=y, site=site,
                                addresses=list(targets), address_channels=targets))
        if parent:
            graph.edges.append(Edge(id=key, from_id=parent, to_id=key))

    add(office, "north", "North Gate", "Router", 230, 55, None,
        {WAN: "wan", "192.0.2.1": "lan", "vpn.example": "sites-vpn"})
    graph.nodes[0].address_comments = {
        WAN: "Основной канал" if ru else "Primary uplink",
        "192.0.2.1": "Шлюз офиса" if ru else "Office gateway",
        "vpn.example": "Связь с ЦОД" if ru else "Tunnel to Harbour DC",
    }
    add(office, "sw1", "Office SW", "Switch", 120, 225, "north", {"192.0.2.2": "lan"})
    add(office, "ap", "Wi-Fi", "Access point", 65, 400, "sw1", {"192.0.2.103": "lan"})
    add(office, "printer", "Print Room", "Printer", 175, 400, "sw1", {"192.0.2.105": "lan"})
    add(office, "fw", "Office FW", "Firewall", 340, 225, "north", {"192.0.2.10": "lan"})
    add(office, "files", "Files", "Server", 285, 400, "fw", {"192.0.2.111": "lan"})
    add(office, "backup", "Backup", "NAS", 395, 400, "fw", {"192.0.2.112": "lan"})
    add(dc, "harbour", "Harbour Gate", "Router", 710, 55, None,
        {"203.0.113.18": "wan", "198.51.100.1": "lan", "dc.example": "sites-vpn"})
    add(dc, "sw2", "Core SW", "Switch", 600, 225, "harbour", {"198.51.100.2": "lan"})
    add(dc, "db", "Database", "Server", 545, 400, "sw2", {"198.51.100.5": "lan"})
    add(dc, "nas", "Storage", "NAS", 655, 400, "sw2", {"198.51.100.6": "lan"})
    add(dc, "edge", "Edge FW", "Firewall", 820, 225, "harbour", {"198.51.100.8": "lan"})
    add(dc, "app", "Web", "Server", 765, 400, "edge", {"web.example": "lan"})
    add(dc, "api", "API", "Server", 875, 400, "edge", {"api.example": "lan"})
    graph.edges.append(Edge(id="tunnel", from_id="north", to_id="harbour", label="VPN", color="#569ad4"))
    return graph


def seed(path, graph):
    with closing(Store(path, clock=lambda: START)) as store:
        store.save(graph)
        for node in graph.nodes:
            for index, target in enumerate(node.addresses):
                # The gateway has three hours of measurements. Other nodes need one round.
                for t in range(START if node.id == "north" else NOW - 30, NOW, 30):
                    minute = (t - START) / 60
                    down = node.id == "printer" or target == WAN and (
                        48 <= minute < 51 or 125 <= minute < 128 or 149 <= minute < 154 or minute >= 174)
                    rtt = (17, 3, 26)[index] + 1.5 * sin(minute / 7) + sin(minute * 4)
                    if target == WAN:
                        rtt += (16 + 7 * sin(minute / 11)) * sin(minute / 13) ** 8 + 4 * sin(minute * 2)
                    store.result(target, "down" if down else "up", t, None if down else round(rtt, 2),
                                 nodes=[node], gap_after=90)


def capture(browser, client, output, language, mobile):
    viewport = {"width": 390, "height": 844} if mobile else {"width": 1440, "height": 1000}
    page = browser.new_page(viewport=viewport, has_touch=mobile, locale="ru-RU" if language == "ru" else "en-GB")
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def serve(route):
        request = route.request
        if request.method != "GET" or not request.url.startswith(ORIGIN + "/"):
            errors.append(request.url)
            return route.abort()
        response = client.get(request.url)
        if response.status_code != 200 and request.url != ORIGIN + "/watch/navigation.json":
            errors.append(f"{response.status_code} {request.url}")
        route.fulfill(status=response.status_code, body=response.content, content_type=response.headers["content-type"])

    def shot(name):
        page.mouse.move(0, 0)
        page.evaluate("document.fonts.ready")
        page.locator(f'html[lang="{language}"][data-theme="dark"]').wait_for()
        if errors or page.evaluate("document.documentElement.scrollWidth > innerWidth"):
            raise RuntimeError(f"{name} has browser errors or horizontal overflow: {errors}")
        suffix = ".ru" if language == "ru" else ""
        page.screenshot(path=output / f"{name}{suffix}.png", animations="disabled")
        print(language, name, flush=True)

    page.route("**/*", serve)
    page.add_init_script(f"""
        localStorage.setItem('netmap-language', '{language}');
        localStorage.setItem('netmap-theme', 'dark');
        localStorage.setItem('netmap-map-view', 'diagram');
    """)
    page.goto(ORIGIN)
    page.locator('#node-layer [data-id="north"]').wait_for()
    if mobile:
        page.locator("#diagram-site").select_option(label="Дата-центр" if language == "ru" else "Harbour DC")
        shot("diagram-mobile")
        page.locator("#diagram-site").select_option(label="Офис" if language == "ru" else "Office")
        page.locator("#toggle-list").tap()
        page.locator('#node-list [data-id="north"]').tap()
        shot("node-mobile")
    else:
        page.locator('#node-list [data-id="north"]').click()
        shot("diagram")
        page.locator("#close-details").click()
        page.locator("#view-classic").click()
        shot("map")
        page.locator("#settings-button").click()
        page.locator("#settings-appearance-tab").click()
        shot("appearance")
        page.keyboard.press("Escape")
        page.locator('#node-list [data-id="north"]').click()
        page.locator("#collapse-list").click()
        page.locator("#edit-node").click()
        shot("editor")
        page.keyboard.press("Escape")
        page.locator(".address-history").first.click()
        page.locator("#history-timeline rect").first.wait_for()
        shot("history")
        page.keyboard.press("Escape")
        page.get_by_role("button", name=("График " if language == "ru" else "Chart for ") + WAN).click()
        page.locator(".statistics-plot").first.wait_for()
        shot("statistics")
        page.locator("#statistics-target").select_option("")
        page.locator(".statistics-select input").nth(2).wait_for()
        for choice in page.locator(".statistics-select input").all():
            choice.check()
        page.locator("#statistics-compare").click()
        page.locator("#statistics-comparison canvas").wait_for()
        shot("comparison")
    page.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Installed Chromium channel, e.g. msedge or chrome")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for key in list(os.environ):
        if key.startswith("NETMAP_"):
            del os.environ[key]
    os.environ["NETMAP_HOSTS"] = "netmap.test"
    with TemporaryDirectory() as temp, sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=args.channel)
        for language in ("en", "ru"):
            path = Path(temp) / f"{language}.sqlite"
            graph = demo_map(language == "ru")
            seed(path, graph)
            app = create_app(path, monitoring=False)
            with TestClient(app, base_url=ORIGIN) as client:
                monitor = app.state.monitor
                monitor.clock = lambda: NOW
                count = sum(len(node.addresses) for node in graph.nodes)
                monitor.info.update(running=True, last_completed=NOW - 28, duration=2, completed=count, targets=count)
                for mobile in (False, True):
                    capture(browser, client, args.output, language, mobile)
        browser.close()


if __name__ == "__main__":
    main()
