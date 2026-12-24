"""Browser tests of the web interface (Playwright, Chromium) against the demo.

Run with ``OCC_E2E=1 pytest tests/e2e`` after ``pip install playwright && playwright install chromium``;
skipped otherwise. CI runs them in the ``e2e`` job. Each test starts from a fresh demo server (module scope).
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

if not os.environ.get("OCC_E2E"):
    pytest.skip("browser tests: set OCC_E2E=1", allow_module_level=True)
pw = pytest.importorskip("playwright.sync_api")

ROOT = Path(__file__).resolve().parents[2]
PAGES = ["/", "/overview", "/e/demo/inbox", "/e/demo/watch", "/e/demo", "/e/demo/attack", "/e/demo/pulse", "/e/demo/noise", "/e/demo/impact", "/e/demo/detect", "/e/demo/k/noise-pack",
         "/e/demo/k", "/e/demo/audit", "/e/demo/settings", "/mcp-access", "/about", "/e/demo5/inbox", "/e/demo5/noise"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(public: bool):
    port = _free_port()
    env = {**os.environ, "WDT_DEMO": "true", "WDT_DEMO_SEED": "true", "WDT_PUBLIC_DEMO": "full" if public else "false",
           "LLM_PROVIDER": "mock",
           "APP_LANGUAGE": "en", "ENVIRONMENT": "development", "TELEMETRY": "off", "APP_PASSWORD": "e2e",
           "APP_SECRET": "e2e-secret-0123456789abcdef0123456789", "MCP_USER_TOKENS": "true"}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if urllib.request.urlopen(url + "/", timeout=2).status == 200:
                break
        except Exception:  # noqa: BLE001 - still starting
            time.sleep(0.5)
    else:
        proc.kill()
        pytest.fail("demo server did not start")
    return proc, url


@pytest.fixture(scope="module")
def base():
    proc, url = _serve(public=True)
    yield url
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def private_base():
    """A demo with sign-in (not a public demo): personal MCP tokens are on."""
    proc, url = _serve(public=False)
    yield url
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture
def page(browser, base):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    pg = ctx.new_page()
    pg.errors = []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    pg.on("console", lambda m: m.type == "error" and pg.errors.append(m.text))
    yield pg
    ctx.close()


def _report_url(page, base) -> str:
    page.goto(base + "/e/demo")
    return base + page.locator("table.tbl tbody a").first.get_attribute("href")


@pytest.mark.parametrize("path", PAGES)
def test_every_page_renders_without_script_errors(page, base, path):
    r = page.goto(base + path)
    assert r and r.status == 200, path
    page.wait_for_load_state("networkidle")
    assert page.locator("header.appbar nav.ab2 .secs a.on").count() == 1     # exactly one section is current
    assert page.errors == [], page.errors
    assert page.errors == [], page.errors


def test_environment_switch_keeps_the_page(page, base):
    page.goto(base + "/e/demo/noise")
    page.locator("details.envsw > summary").click()
    page.locator(".envmenu a", has_text="5.0").click()
    page.wait_for_url("**/e/demo5/noise")
    assert "5.x" in page.locator(".tbadges").inner_text()


def test_report_findings_collapse_and_open_from_a_link(page, base):
    url = _report_url(page, base)
    page.goto(url)
    items = page.locator("details.fitem")
    n = items.count()
    assert n >= 3 and items.evaluate_all("ds => ds.filter(d => d.open).length") == 0
    page.locator("[data-expand-all]").click()
    assert items.evaluate_all("ds => ds.every(d => d.open)")
    fid = items.nth(2).get_attribute("id")
    page.goto(url + "#" + fid)
    assert page.locator(f"details#{fid}").evaluate("d => d.open")


def test_settings_show_one_tab_at_a_time(page, base):
    page.goto(base + "/e/demo/settings")
    tabs = ["watch", "ai", "mask", "backup", "storage"]
    for t in tabs:
        page.locator(f".subnav a[href='#{t}']").click()
        visible = [x for x in tabs if page.locator(f"#{x}").is_visible()]
        assert visible == [t]
    page.goto(base + "/e/demo/settings#fields")          # an anchor inside a tab opens that tab
    assert page.locator("#mask").is_visible() and not page.locator("#watch").is_visible()


def test_a_decision_in_the_inbox_moves_to_the_next_item(page, base):
    page.goto(base + "/e/demo/inbox")
    before = page.locator(".inbox-side .count").inner_text()
    page.locator(".decide [data-status='acknowledged']").click()
    page.wait_for_function(f"document.querySelector('.inbox-side .count')?.innerText !== '{before}'", timeout=10000)
    assert int(page.locator(".inbox-side .count").inner_text()) == int(before) - 1


def test_mcp_token_is_created_and_shown_once(page, private_base):
    page.goto(private_base + "/login")
    page.fill("input[type=password]", "e2e")
    page.locator("form button[type=submit], form button").first.click()
    page.wait_for_load_state("networkidle")
    page.goto(private_base + "/mcp-access")
    page.fill("[data-mcp-new] input[name=name]", "e2e laptop")
    page.click("[data-mcp-new] button[type=submit]")
    page.wait_for_selector("[data-snip=token]:not(:empty)")
    assert page.locator("[data-snip=token]").inner_text().startswith("occ_")


def test_phone_width_has_no_horizontal_scroll(browser, base):
    for width in (390, 360, 320):                       # the section bar scrolls inside itself, the page does not
        for path in ("/", "/e/demo/inbox", "/e/demo/settings"):
            page = browser.new_context(viewport={"width": width, "height": 800}).new_page()
            page.goto(base + path)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), f"horizontal scroll at {width}px on {path}"
            assert page.locator("header.appbar nav.ab2 .secs a", has_text="").first.is_visible()
            page.context.close()


def test_today_lists_urgent_items_first_and_health_apart(page, base):
    page.goto(base + "/")
    assert page.locator(".tlist.tl-red .trow").count() >= 1
    sev = page.locator(".tlist.tl-red .sevb").all_inner_texts()
    assert all(s.strip().lower() in ("critical", "high") for s in sev), sev
    health = " ".join(page.locator(".thealth .ht").all_inner_texts())
    rows = " ".join(page.locator(".tl-red .tt, .tl-amber .tt").all_inner_texts())
    assert "mail01" in health and "mail01" not in rows          # a health flag is not repeated as a work item


def test_theme_choice_is_applied_and_kept(page, base):
    page.goto(base + "/")
    page.locator("details.abmenu summary[aria-label]").first.click()
    page.locator("[data-theme-set=dark]").click()
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    page.goto(base + "/e/demo/inbox")
    assert page.evaluate("document.documentElement.dataset.theme") == "dark"
    bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
    r, g, b = (int(x) for x in bg[bg.index("(") + 1:bg.index(")")].split(",")[:3])
    assert r + g + b < 120, bg


def test_dark_mode_uses_dark_surfaces(browser, base):
    ctx = browser.new_context(color_scheme="dark")
    page = ctx.new_page()
    page.goto(base + "/e/demo/inbox")
    bg = page.evaluate("getComputedStyle(document.body).backgroundColor")
    r, g, b = (int(x) for x in bg[bg.index("(") + 1:bg.index(")")].split(",")[:3])
    assert r + g + b < 120, bg
    ctx.close()


def test_add_environment_wizard_reports_an_unreachable_indexer(page, private_base):
    page.goto(private_base + "/login")
    page.fill("input[type=password]", "e2e")
    page.locator("form button").first.click()
    page.wait_for_load_state("networkidle")
    page.goto(private_base + "/settings/new-environment")
    page.fill("[name=id]", "Bad ID")
    page.fill("[name=name]", "x")
    page.fill("[name=indexer_url]", "https://127.0.0.1:1")
    page.evaluate("document.querySelector('[name=id]').removeAttribute('pattern')")
    page.click("[data-wizard] button[type=submit]")
    page.wait_for_selector("[data-wiz-error]:not([hidden])")
    assert "id" in page.locator("[data-wiz-error]").inner_text()
    page.fill("[name=id]", "lab")
    page.click("[data-wizard] button[type=submit]")
    page.wait_for_selector("[data-wiz-out]:not([hidden])", timeout=30000)
    assert page.locator(".checklist li.st-fail").count() == 1
    assert page.locator("[data-wiz-config]").is_hidden()
    unexpected = [e for e in page.errors if "status of 400" not in e]       # the refused id above is expected
    assert unexpected == [], unexpected
