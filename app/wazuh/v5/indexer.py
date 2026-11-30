# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The indexer as Occultera's 4.x-shaped code expects it, on a Wazuh 5.x environment.

Wazuh 5.x stores the level as a severity name (``wazuh.rule.level`` = informational … critical). The code that
aggregates, filters and reads levels is written for a number, so the 5.x schema names the level
``occultera_level``: a query-time number (the top of the severity's band, ``SchemaV5.levels``) that this
wrapper provides. The bands are the environment's (``severity_bands``), read from the schema bound to the task.

* aggregations on the level get a derived field (OpenSearch computes it per document);
* filters on the level (``range``/``term``/``terms``/``exists`` and ``rule.level:…`` in query text) become
  ``terms`` on the keyword: derived fields do not filter reliably across ``wazuh-findings-v5-*`` on
  OpenSearch 3.6, and the keyword is indexed anyway;
* sorting by the level becomes a script sort on the keyword (derived fields cannot sort);
* every returned document gets ``occultera_level`` next to ``wazuh.rule.level``; level buckets get int keys.

Only environments bound to the 5.x schema get this wrapper (``v5/adapt.py``); 4.x environments keep the plain
indexer. Everything that is not ``search``/``count`` passes through unchanged.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any

from ...query_guard import QueryError
from ..schema import current
from .schema import LEVEL, LEVEL_KEYWORD, V5, SchemaV5

_NONE = "__occultera_no_severity__"


def _sv() -> SchemaV5:
    """The bound 5.x schema (its severity bands are the environment's)."""
    s = current()
    return s if isinstance(s, SchemaV5) else V5


def derived(sv: SchemaV5) -> dict:
    emit = " else ".join(f"if (v == '{k}') emit({n}L);" for k, n in sv.levels().items())
    return {"type": "long", "script": {"source": (
        "def w = params._source.wazuh; if (w == null || w.rule == null) return; def v = w.rule.level; " + emit)}}


def sort_script(sv: SchemaV5) -> str:
    return (f"if (doc['{LEVEL_KEYWORD}'].size() == 0) return 0; def v = doc['{LEVEL_KEYWORD}'].value; "
            + " ".join(f"if (v == '{k}') return {n};" for k, n in sv.levels().items()) + " return 0;")


# ------------------------------------------------------------------ filters
def _bounds(spec: dict) -> tuple[int | None, int | None]:
    lo = spec.get("gte", spec.get("from"))
    hi = spec.get("lte", spec.get("to"))
    if spec.get("gt") is not None:
        lo = int(spec["gt"]) + 1
    if spec.get("lt") is not None:
        hi = int(spec["lt"]) - 1
    return (None if lo is None else int(lo)), (None if hi is None else int(hi))


def _names(levels) -> list[str]:
    """The severities whose level is one of ``levels`` (exact match, like a 4.x term query on the level)."""
    want = {int(x) for x in levels}
    return [name for name, n in _sv().levels().items() if n in want]


def _terms(names: list[str]) -> dict:
    return {"terms": {LEVEL_KEYWORD: names or [_NONE]}}


def _filter(node: dict) -> dict | None:
    """The keyword form of one level filter clause, or None when ``node`` is not one."""
    if len(node) != 1:
        return None
    kind, arg = next(iter(node.items()))
    if not isinstance(arg, dict):
        return None
    if kind == "exists" and arg.get("field") == LEVEL:
        return {"exists": {"field": LEVEL_KEYWORD}}
    if LEVEL not in arg:
        return None
    v = arg[LEVEL]
    if kind == "range" and isinstance(v, dict):
        return _terms(_sv().severities_between(*_bounds(v)))
    if kind == "term":
        return _terms(_names([v.get("value") if isinstance(v, dict) else v]))
    if kind == "terms" and isinstance(v, list):
        return _terms(_names(v))
    return None


_QS = re.compile(rf"(?<![\w.]){LEVEL}\s*:\s*(?:"
                 r"(?P<op>>=|<=|>|<)\s*(?P<n>\d+)"
                 r"|(?P<lb>[\[{])\s*(?P<a>\d+|\*)\s+TO\s+(?P<b>\d+|\*)\s*(?P<rb>[\]}])"
                 r"|(?P<eq>\d+))")


def _qs_level(m: re.Match) -> str:
    if m.group("eq"):
        names = _names([m.group("eq")])
    elif m.group("op"):
        n, op = int(m.group("n")), m.group("op")
        names = _sv().severities_between(**{">=": {"gte": n}, ">": {"gte": n + 1},
                                      "<=": {"lte": n}, "<": {"lte": n - 1}}[op])
    else:
        a = None if m.group("a") == "*" else int(m.group("a")) + (m.group("lb") == "{")
        b = None if m.group("b") == "*" else int(m.group("b")) - (m.group("rb") == "}")
        names = _sv().severities_between(a, b)
    return f"{LEVEL_KEYWORD}:({' OR '.join(names or [_NONE])})"


def query_text(q: str) -> str:
    """``occultera_level`` comparisons in Lucene query text, as severity names."""
    out = _QS.sub(_qs_level, q)
    if re.search(rf"(?<![\w.]){LEVEL}\b", out):
        raise QueryError("on Wazuh 5.x, rule.level in query text takes rule.level:N, rule.level:>=N or "
                         "rule.level:[A TO B]; or use the min_level parameter")
    return out


# ------------------------------------------------------------------ request
def _sort_entry(e: Any) -> Any:
    order = None
    if e == LEVEL:
        order = "asc"
    elif isinstance(e, dict) and len(e) == 1 and LEVEL in e:
        v = e[LEVEL]
        order = v if isinstance(v, str) else (v.get("order") or "asc")
    if order is None:
        return e
    return {"_script": {"type": "number", "order": order, "script": {"source": sort_script(_sv())}}}


def _source_spec(v: Any) -> Any:
    if isinstance(v, list) and LEVEL in v:
        return v + [LEVEL_KEYWORD]
    if isinstance(v, dict) and isinstance(v.get("includes"), list) and LEVEL in v["includes"]:
        return {**v, "includes": v["includes"] + [LEVEL_KEYWORD]}
    if v == LEVEL:
        return [LEVEL, LEVEL_KEYWORD]
    return v


def _rewrite(node: Any) -> Any:
    if isinstance(node, list):
        return [_rewrite(x) for x in node]
    if not isinstance(node, dict):
        return node
    f = _filter(node)
    if f is not None:
        return f
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k == "query_string" and isinstance(v, dict) and isinstance(v.get("query"), str):
            out[k] = {**v, "query": query_text(v["query"])}
        elif k == "sort":
            out[k] = [_sort_entry(e) for e in v] if isinstance(v, list) else _sort_entry(v)
        elif k == "_source":
            out[k] = _source_spec(v)
        else:
            out[k] = _rewrite(v)
    return out


def request(body: dict) -> dict:
    out = _rewrite(copy.deepcopy(body))
    if LEVEL in json.dumps(out.get("aggs") or out.get("aggregations") or {}):
        out.setdefault("derived", {})[LEVEL] = derived(_sv())
    return out


# ------------------------------------------------------------------ response
def _fill(src: dict) -> None:
    cur: Any = src
    for p in LEVEL_KEYWORD.split("."):
        cur = cur.get(p) if isinstance(cur, dict) else None
    n = _sv().level_of(cur) if isinstance(cur, str) else None
    if n is not None:
        src[LEVEL] = n


def _hits(node: Any) -> None:
    if isinstance(node, dict):
        if isinstance(node.get("_source"), dict) and "_id" in node:
            _fill(node["_source"])
        for v in node.values():
            _hits(v)
    elif isinstance(node, list):
        for v in node:
            _hits(v)


def _aggs(req: dict, resp: dict) -> None:
    for name, spec in (req or {}).items():
        r = resp.get(name)
        if not isinstance(spec, dict) or not isinstance(r, dict):
            continue
        sub = spec.get("aggs") or spec.get("aggregations") or {}
        on_level = (spec.get("terms") or {}).get("field") == LEVEL
        buckets = r.get("buckets")
        if buckets is None:
            _aggs(sub, r)                       # single-bucket aggregations (filter, nested …)
            continue
        for b in (buckets.values() if isinstance(buckets, dict) else buckets):
            if on_level and isinstance(b.get("key"), float):
                b["key"] = int(b["key"])
            _aggs(sub, b)


def response(body: dict, r: dict) -> dict:
    _hits(r.get("hits"))
    _hits(r.get("aggregations"))                 # top_hits
    _aggs(body.get("aggs") or body.get("aggregations") or {}, r.get("aggregations") or {})
    return r


# ------------------------------------------------------------------ the wrapper
class V5Indexer:
    def __init__(self, raw: Any):
        self.raw = raw

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw, name)

    async def search(self, index: str, body: dict) -> dict:
        return response(body, await self.raw.search(index, request(body)))

    async def count(self, index: str, query: dict) -> int:
        return await self.raw.count(index, _rewrite(copy.deepcopy(query)))
