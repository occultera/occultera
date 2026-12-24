#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Screenshots of the demo for the README and the wiki, taken from a running demo server.

    WDT_DEMO=true WDT_PUBLIC_DEMO=full APP_PASSWORD=x LLM_PROVIDER=mock ENVIRONMENT=development \
        uvicorn app.main:app --port 8099 &
    python tools/screenshots.py --base http://127.0.0.1:8099 --langs en   # docs/ and docs/wiki/images/
    (restart the server with APP_LANGUAGE=tr)  python tools/screenshots.py --langs tr   # docs/*-tr.png
    python tools/screenshots.py --base http://127.0.0.1:8099 --review /tmp/shots   # every page, full length

Needs ``pip install playwright && playwright install chromium`` (development only, not in the image).
The public-demo strip is hidden for the pictures; nothing else is changed on the page.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]

# (file name, path, height) — what the README (1366 px wide) and the wiki (1920 px wide) show
DOCS = [
    ("today", "/?env=demo", 1000),
    ("dashboard", "/overview?env=demo", 1000),
    ("inbox", "/e/demo/inbox", 1000),
    ("report", "/e/demo/r/latest", 1000),
    ("attack", "/e/demo/attack", 1000),
    ("knowledge", "/e/demo/k", 1000),
]
WIKI = [(n, p, 1350) for n, p, _ in DOCS] + [("pulse", "/e/demo/pulse", 1350), ("about", "/about", 1350),
                                           ("connections", "/e/demo/connections", 1050), ("vulnerabilities", "/e/demo/vulnerabilities", 1000),
                                           ("detect", "/e/demo/detect", 1350)]
# occultera.dev: home page (English) and topic pages (one set per language, zoomed in)
SITE = [("dashboard", "/?env=demo", 1012), ("inbox", "/e/demo/inbox", 1012), ("report", "/e/demo/r/latest", 1012), ("attack", "/e/demo/attack", 1012)]
TOPICS = [("questions", "/e/demo/inbox", 500), ("watch", "/e/demo/watch", 500)]
# pictures for documentation: no public-demo badge, no blinking caret
DOC_CSS = "[data-demo-note], [data-demo-strip] { display: none !important; } * { caret-color: transparent; }"
REVIEW = [("today", "/"), ("overview", "/overview"), ("inbox", "/e/demo/inbox"), ("watch", "/e/demo/watch"), ("reports", "/e/demo"),
          ("report", "/e/demo/r/latest"), ("attack", "/e/demo/attack"), ("pulse", "/e/demo/pulse"),
          ("noise", "/e/demo/noise"), ("detect", "/e/demo/detect"), ("connections", "/e/demo/connections"), ("vulnerabilities", "/e/demo/vulnerabilities"),
          ("impact", "/e/demo/impact"), ("knowledge", "/e/demo/k"), ("audit", "/e/demo/audit"),
          ("settings", "/e/demo/settings"), ("mcp", "/mcp-access"), ("about", "/about"),
          ("inbox5", "/e/demo5/inbox"), ("noise5", "/e/demo5/noise")]


def _latest_report(page, base: str, env: str = "demo") -> str:
    page.goto(f"{base}/e/{env}")
    href = page.locator("table.tbl tbody a").first.get_attribute("href")
    return href or f"/e/{env}"


def shoot(base: str, out: Path, shots, lang: str, full: bool, scheme: str = "light", width: int = 1440,
          doc: bool = False, scale: float = 1) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    done = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": width, "height": 900}, device_scale_factor=scale,
                            color_scheme=scheme, locale=lang, bypass_csp=doc)
        page = ctx.new_page()
        page.goto(base + "/")
        page.request.post(base + "/lang", form={"lang": lang})
        page.add_init_script("try { localStorage.setItem('occ_demo_note', 'hidden') } catch (e) {}")
        for item in shots:
            name, path = item[0], item[1]
            height = item[2] if len(item) > 2 else 900
            if path.endswith("/r/latest"):
                path = _latest_report(page, base, path.split("/")[2])
            page.set_viewport_size({"width": width, "height": height})
            page.goto(base + path)
            page.wait_for_load_state("networkidle")
            if path.endswith("/connections"):      # a public demo does not test by itself; show a tested page
                page.locator("[data-connections]").click()
                page.locator("#connections .pill.green").nth(2).wait_for()
                page.locator("[data-connections]:enabled").wait_for()
            if doc:
                page.add_style_tag(content=DOC_CSS)
            f = out / f"{name}.png"
            page.screenshot(path=str(f), full_page=full)
            done.append(f)
        b.close()
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default="http://127.0.0.1:8099")
    ap.add_argument("--review", help="write full-length shots of every page into this directory instead")
    ap.add_argument("--site", help="write the pictures of occultera.dev for the first of --langs into this directory (PNG; "
                                   "convert to WebP as public/assets/img/<name>[-<lang>].webp)")
    ap.add_argument("--scheme", default="light", choices=["light", "dark"])
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--langs", default="en,tr",
                    help="languages to shoot; run once per language against a server started in that language "
                         "(APP_LANGUAGE), so the demo report text matches the interface. The wiki pictures are English.")
    a = ap.parse_args()
    if a.review:
        for f in shoot(a.base, Path(a.review), REVIEW, "en", True, a.scheme, a.width):
            print(f)
        return 0
    if a.site:
        lang = a.langs.split(",")[0]
        for f in (shoot(a.base, Path(a.site), SITE, lang, False, width=1440, doc=True) if lang == "en" else []) + \
                shoot(a.base, Path(a.site) / lang, TOPICS, lang, False, width=800, doc=True, scale=2):
            print(f)
        return 0
    tmp = ROOT / "docs" / ".shots"
    langs = [x.strip() for x in a.langs.split(",") if x.strip()]
    for lang, suffix in (("en", ""), ("tr", "-tr")):
        if lang not in langs:
            continue
        for f in shoot(a.base, tmp / lang, DOCS, lang, False, width=1366, doc=True):
            dest = ROOT / "docs" / f"screenshot-{f.stem}{suffix}.png"
            f.replace(dest)
            print(dest)
    if "en" in langs:
        for f in shoot(a.base, ROOT / "docs" / "wiki" / "images", WIKI, "en", False, width=1920, doc=True):
            print(f)
    for d in (tmp / "en", tmp / "tr", tmp):
        if d.exists():
            d.rmdir()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
