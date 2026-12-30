"""Capture the README gallery from the real web app with synthetic ICMP samples."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "screenshots"
WAN = "203.0.113.14"


@contextmanager
def server(language):
    name = "netmap-pinger.exe" if os.name == "nt" else "netmap-pinger"
    binary = os.environ.get("NETMAP_RUST_BIN") or ROOT / "target" / "debug" / name
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("NETMAP_")}
    with subprocess.Popen([binary, "fixture", language], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True, encoding="utf-8") as child:
        try:
            line = child.stdout.readline()
            if not line:
                raise RuntimeError("Build the gallery server with cargo build --locked --features fixtures")
            yield f"http://127.0.0.1:{int(json.loads(line)['port'])}/"
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
        if child.returncode:
            raise RuntimeError(f"Gallery server exited with status {child.returncode}")


def capture(browser, origin, output, language, mobile):
    viewport = {"width": 390, "height": 844} if mobile else {"width": 1440, "height": 1000}
    page = browser.new_page(viewport=viewport, has_touch=mobile, service_workers="block",
                            locale="ru-RU" if language == "ru" else "en-GB")
    page.set_default_timeout(5000)
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))

    def serve(route):
        request = route.request
        if request.method != "GET" or not request.url.startswith(origin):
            errors.append(request.url)
            return route.abort()
        response = route.fetch(max_redirects=0)
        if response.status != 200 and request.url != origin + "watch/navigation.json":
            errors.append(f"{response.status} {request.url}")
        route.fulfill(response=response)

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
    page.goto(origin)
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
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=args.channel)
        for language in ("en", "ru"):
            with server(language) as origin:
                for mobile in (False, True):
                    capture(browser, origin, args.output, language, mobile)
        browser.close()


if __name__ == "__main__":
    main()
