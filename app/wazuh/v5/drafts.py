# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Rule draft proposals on Wazuh 5.x (the AI's ``propose_knowledge(kind="rule_draft")``).

A 5.x draft is a Sigma-style YAML rule (``sigma.analyse``) plus test events. The model cannot see whole
normalised events (its tools return compact events with 4.x names), so a test names one with a query over
``wazuh-events-v5-*`` and the proposal stores the real event it found: the deployment's logtest replays exactly
that document, and the user sees it in the draft.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .sigma import analyse

EVENTS = "wazuh-events-v5-*"
MAX_TESTS = 6
MAX_QUERY = 500
LOOKBACK_DAYS = 30


async def find_event(ix: Any, query: str, days: int = LOOKBACK_DAYS,
                     extra_fields: list[str] | None = None) -> dict | None:
    """The newest event of the last ``days`` days matching a Lucene ``query`` over Wazuh 5.x field names.

    The query comes from the model, so it passes the same guard as every tool query (``query_guard``): fields
    on the allow-list only, no ``_exists_`` probing of other fields, bounded regular expressions and wildcards."""
    from ...query_guard import query_string
    q = str(query or "").strip()
    if not q or len(q) > MAX_QUERY:
        raise ValueError(f"a test query is required (at most {MAX_QUERY} characters)")
    q = query_string(q, extra_fields) or q
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = await ix.search(EVENTS, {
        "size": 1, "sort": [{"@timestamp": "desc"}],
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": since}}},
            {"query_string": {"query": q, "default_operator": "AND", "allow_leading_wildcard": False,
                              "analyze_wildcard": False, "max_determinized_states": 2000}}]}}})
    hits = r["hits"]["hits"]
    return hits[0]["_source"] if hits else None


async def proposal(ix: Any, a: dict, extra_fields: list[str] | None = None) -> tuple[dict, dict | None]:
    """``(extra, error)``: the fields to store with the draft, or an error answer for the model."""
    text = str(a.get("rule") or "")
    an = analyse(text)
    if not an["ok"]:
        return {}, {"error": "rule draft refused: " + "; ".join(an["errors"]),
                    "fix": "Correct the YAML rule and call propose_knowledge again (Wazuh 5.x field names, level "
                           "informational|low|medium|high|critical, dotted tags)."}
    tests: list[dict] = []
    for t in (a.get("tests") or [])[:MAX_TESTS]:
        if not isinstance(t, dict):
            continue
        expect = "no_match" if t.get("expect") == "no_match" else "match"
        try:
            ev = await find_event(ix, t.get("query") or "", extra_fields=extra_fields)
        except ValueError as e:
            return {}, {"error": f"test refused: {e}"}
        if ev is None:
            return {}, {"error": f"no event of the last {LOOKBACK_DAYS} days matches the test query "
                                 f"{t.get('query')!r}; pick a query that selects a real event "
                                 "(Wazuh 5.x field names, e.g. process.command_line:\"/usr/bin/cat /etc/shadow\")"}
        tests.append({"query": str(t.get("query"))[:MAX_QUERY], "expect": expect, "event": ev})
    extra: dict = {"rule": text[:20000]}
    if tests:
        extra["tests"] = tests
    return extra, None
