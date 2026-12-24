# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Vulnerabilities page: the open findings DefectDojo holds for one environment's product type, from every scanner.

Read only (GET). Counts come from DefectDojo itself, one small query each; the table is one page of findings. The
long filter names are used on purpose: DefectDojo ignores a filter it does not know and would then list everything.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import DefectDojoCfg
from .dojo import SEVERITIES, Dojo, DojoError

PAGE = 50
TTL = 60.0                 # seconds a page is reused; DefectDojo changes once or twice a day
TIMEOUT = 20.0             # the export's own timeout (minutes) is for large imports
OPEN = {"active": "true", "duplicate": "false", "false_p": "false", "out_of_scope": "false"}
TYPE = "test__engagement__product__prod_type"
PRODUCT = "test__engagement__product"

_cache: dict[tuple, tuple[float, dict]] = {}


def ready(cfg: DefectDojoCfg) -> bool:
    """Reading needs the address, the key and the product type; it does not need the export to be on."""
    return bool(cfg.url and cfg.token and cfg.product_type)


def link_base(cfg: DefectDojoCfg) -> str:
    """Address for links in the browser; a cluster-internal service name would only give a dead link."""
    if cfg.ui_url:
        return cfg.ui_url.rstrip("/")
    host = urlsplit(cfg.url).hostname or ""
    return "" if "." not in host or host.endswith((".svc", ".cluster.local", ".invalid")) else cfg.url.rstrip("/")


def _row(f: dict, base: str) -> dict:
    test = (f.get("related_fields") or {}).get("test") or {}
    product = (test.get("engagement") or {}).get("product") or {}
    cves = [str(v.get("vulnerability_id") if isinstance(v, dict) else v) for v in f.get("vulnerability_ids") or []]
    return {"title": str(f.get("title") or ""), "severity": str(f.get("severity") or "Info").lower(), "cve": cves[0] if cves else "",
            "component": " ".join(str(x) for x in (f.get("component_name"), f.get("component_version")) if x),
            "product": product.get("name") or "", "age": f.get("age"), "sla": f.get("sla_days_remaining"),
            # our own export is a generic import; its test title (dojo.names) says where the findings come from
            "source": "Wazuh" if str(test.get("title") or "").startswith("occultera-") else f.get("test_type_name") or (test.get("test_type") or {}).get("name") or "",
            "url": f"{base}/finding/{f['id']}" if base and isinstance(f.get("id"), int) else ""}


async def _read(d: Dojo, cfg: DefectDojoCfg, severity: str, product: int, page: int) -> dict:
    types = await d._json("GET", "/api/v2/product_types/", params={"name": cfg.product_type})
    pt = next((x["id"] for x in types.get("results") or [] if x.get("name") == cfg.product_type), None)
    if pt is None:
        raise DojoError(f"product type {cfg.product_type!r} does not exist in DefectDojo, or this token may not see it")
    scope: dict[str, Any] = {TYPE: pt} | ({PRODUCT: product} if product else {})

    async def findings(**params: Any) -> dict:
        return await d._json("GET", "/api/v2/findings/", params=scope | params)

    async def count(**params: Any) -> int:
        return int((await findings(limit=1, **params)).get("count") or 0)
    want = {"severity": severity} if severity else {}
    r = await asyncio.gather(
        *[count(**OPEN, severity=s) for s in SEVERITIES], count(risk_accepted="true"),
        d._json("GET", "/api/v2/products/", params={"prod_type": pt, "limit": 500}),
        findings(**OPEN, **want, related_fields="true", o="numerical_severity", limit=PAGE, offset=page * PAGE))
    listing, base = r[-1], link_base(cfg)
    rows = [_row(f, base) for f in listing.get("results") or []]
    total = int(listing.get("count") or 0)
    return {"counts": dict(zip(SEVERITIES, r[:4], strict=True)), "accepted": r[4], "rows": rows, "total": total,
            "products": sorted(({"id": p["id"], "name": p.get("name") or ""} for p in r[5].get("results") or []),
                               key=lambda p: p["name"].lower()),
            "page": page, "first": page * PAGE + 1 if rows else 0, "last": page * PAGE + len(rows),
            "more": page * PAGE + len(rows) < total}


async def load(env_id: str, cfg: DefectDojoCfg, severity: str = "", product: int = 0, page: int = 0,
               transport: httpx.AsyncBaseTransport | None = None) -> dict:
    """One page of open findings with the totals. Raises DojoError when DefectDojo does not answer as expected."""
    severity = severity if severity in SEVERITIES else ""
    key = (env_id, cfg.url, cfg.product_type, severity, product, page)
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < TTL:
        return hit[1]
    d = Dojo(cfg.model_copy(update={"timeout": min(cfg.timeout, TIMEOUT)}), transport)
    try:
        out = await _read(d, cfg, severity, product, page)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise DojoError(f"DefectDojo answered in an unexpected form: {type(e).__name__}: {e}") from e
    finally:
        await d.close()
    if len(_cache) > 200:
        _cache.clear()
    _cache[key] = (time.monotonic(), out)
    return out
