# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Windows vulnerabilities that Wazuh still lists for a build the server no longer runs.

Wazuh files the vulnerabilities of Windows itself under a package name that ends with the build ("Microsoft Windows
Server 2022 Standard 10.0.20348.2849"). After an update the old records can stay in the index. The agent reports the
build it runs now, so a record of a lower build is out of date: it is not counted, not sent to DefectDojo, and named in
the report. Without the Wazuh API, or for an agent it does not know, nothing is left out.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from .wazuh.schema import S, dig

log = logging.getLogger("wdt")
PREFIX = "Microsoft Windows"
_BUILD = re.compile(r"(?:^|\s)(\d+(?:\.\d+){3})$")


def _build(text: Any) -> tuple[int, ...] | None:
    m = _BUILD.search(str(text or "").strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


async def find(ix: Any, api: Any, index: str) -> list[dict]:
    """[{agent, id, package, recorded, current, n}] of out-of-date records; [] when it cannot be told."""
    if not api:
        return []
    try:
        r = await ix.search(index, {"size": 0, "query": {"prefix": {S.PKG_NAME: PREFIX}}, "aggs": {
            "a": {"terms": {"field": S.AGENT_ID, "size": 5000}, "aggs": {"p": {"terms": {"field": S.PKG_NAME, "size": 20}}}}}})
        buckets = ((r.get("aggregations") or {}).get("a") or {}).get("buckets") or []
        if not buckets:
            return []
        agents = {str(a.get("id")): a for a in await api.agents(limit=5000)}
    except Exception as e:  # noqa: BLE001 — a check on top: without it every record counts, as before
        log.warning("out-of-date Windows records could not be checked: %s", e)
        return []
    out = []
    for b in buckets:
        a = agents.get(str(b["key"])) or {}
        now = _build((a.get("os") or {}).get("version"))
        for p in (b.get("p") or {}).get("buckets") or []:
            then = _build(p["key"])
            if now and then and then < now:
                out.append({"agent": str(a.get("name") or b["key"]), "id": str(b["key"]), "package": p["key"],
                            "recorded": ".".join(map(str, then)), "current": ".".join(map(str, now)), "n": int(p["doc_count"])})
    return sorted(out, key=lambda x: -x["n"])


def without(rows: list[dict]) -> list[dict]:
    """``must_not`` clauses that leave the records of ``rows`` out of a query."""
    ids: dict[str, list[str]] = {}
    for r in rows:
        ids.setdefault(r["package"], []).append(r["id"])
    return [{"bool": {"filter": [{"term": {S.PKG_NAME: p}}, {"terms": {S.AGENT_ID: i}}]}} for p, i in ids.items()]


def query(filters: list[dict], rows: list[dict]) -> dict:
    return {"bool": {"filter": filters} | ({"must_not": without(rows)} if rows else {})}


def split(docs: list[dict], rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """(current documents, out-of-date ones)."""
    keys = {(r["id"], r["package"]) for r in rows}
    current: list[dict] = []
    old: list[dict] = []
    for d in docs:
        (old if (str(dig(d, S.AGENT_ID)), dig(d, S.PKG_NAME)) in keys else current).append(d)
    return current, old
