# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Noise pack: a hand-maintained list of standard Wazuh rules that are routinely noisy (``wazuh4.yaml``).

Shown in the knowledge base with how often each rule fired here in the last days and whether a known-noise entry
already covers it. An administrator adds the ones that apply as **proposals** (``baseline``, ``proposed``); they
change nothing until approved in the knowledge base, like an AI proposal. Nothing about the installation is sent
anywhere; the pack ships with the application.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from ..collector import iso
from ..wazuh.schema import S, bind

PACKS = {4: Path(__file__).parent / "wazuh4.yaml"}


@lru_cache(maxsize=4)
def load(major: int = 4) -> dict:
    p = PACKS.get(major)
    if not p:
        return {"version": 0, "entries": []}
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def text(entry_field: Any, lang: str) -> str:
    if isinstance(entry_field, dict):
        return str(entry_field.get(lang) or entry_field.get("en") or "")
    return str(entry_field or "")


async def overview(rt: Any, lang: str, days: int = 7) -> dict:
    """The pack for this environment: each entry with its recent count and whether it is already known."""
    env = rt.env
    bind(env)
    major = 5 if getattr(S, "version", 4) == 5 else 4
    pack = load(major)
    entries = pack.get("entries") or []
    ids = sorted({r for e in entries for r in e.get("rules") or []})
    counts: dict[str, int] = {}
    error = None
    if ids:
        now = datetime.now(UTC)
        try:
            r = await rt.ix.search(env.alerts_index, {
                "size": 0, "query": {"bool": {"filter": [{"terms": {S.RULE_ID: ids}},
                                                         {"range": {S.TS: {"gte": iso(now - timedelta(days=days))}}}]}},
                "aggs": {"r": {"terms": {"field": S.RULE_ID, "size": len(ids)}}}})
            counts = {str(b["key"]): b["doc_count"] for b in r["aggregations"]["r"]["buckets"]}
        except Exception as err:  # noqa: BLE001 - the list is still useful without the counts
            error = type(err).__name__
    kn = await rt.repo.list_knowledge(kinds=["baseline"], size=1000)
    known: dict[str, str] = {}
    for k in kn:
        if k.get("status") in ("active", "proposed"):
            for rid in k.get("rule_ids") or []:
                known.setdefault(str(rid), k["status"])
    rows = []
    for e in entries:
        rules = [str(x) for x in e.get("rules") or []]
        st = [known[r] for r in rules if r in known]
        rows.append({"id": e["id"], "rules": rules, "level": e.get("level", ""), "title": text(e.get("title"), lang),
                     "why": text(e.get("why"), lang), "keep_in_view": text(e.get("keep_in_view"), lang),
                     "count": sum(counts.get(r, 0) for r in rules),
                     "known": "active" if "active" in st else ("proposed" if st else None)})
    rows.sort(key=lambda x: (x["known"] is not None, -x["count"], x["title"]))
    return {"major": major, "version": pack.get("version"), "days": days, "rows": rows, "error": error}


async def propose(rt: Any, entry_ids: list[str], actor: str, lang: str) -> list[dict]:
    """Add the chosen entries as proposed known-noise entries (skips what is already known)."""
    bind(rt.env)
    major = 5 if getattr(S, "version", 4) == 5 else 4
    by_id = {e["id"]: e for e in load(major).get("entries") or []}
    known = {str(r) for k in await rt.repo.list_knowledge(kinds=["baseline"], size=1000)
             if k.get("status") in ("active", "proposed") for r in k.get("rule_ids") or []}
    out = []
    for eid in entry_ids[:50]:
        e = by_id.get(eid)
        if not e:
            raise KeyError(eid)
        rules = [str(x) for x in e.get("rules") or []]
        if set(rules) <= known:
            continue
        body = (f"{text(e.get('why'), lang)}\n\n**{'Dikkat edilecekler' if lang == 'tr' else 'Keep in view'}:** "
                f"{text(e.get('keep_in_view'), lang)}\n\n_noise pack {e['id']}_")
        k = await rt.repo.add_knowledge("baseline", text(e.get("title"), lang), body, status="proposed",
                                        created_by=f"noise-pack · {actor}", rule_ids=rules,
                                        extra={"noise_pack": e["id"]})
        known |= set(rules)
        out.append(k)
    return out
