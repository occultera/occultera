# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Configuration assessment (SCA) of a Wazuh 5.x environment, from the state index (one document per check and
agent). Field names from the 5.0.0 template ``states/sca.json``."""
from __future__ import annotations

from typing import Any

from ..indexer import IndexerError

INDEX = "wazuh-states-sca*"
RESULT, AGENT = "check.result", "wazuh.agent.id"


async def sca_summary(ix: Any) -> dict | None:
    """``{total, agents, passed, failed, other}``, or None without data. The section is optional: an account that
    may not read the index gets no summary, not an error in the report."""
    try:
        r = await ix.search(INDEX, {"size": 0, "track_total_hits": True, "aggs": {
            "r": {"terms": {"field": RESULT, "size": 20}}, "a": {"cardinality": {"field": AGENT}}}})
    except IndexerError:
        return None
    total = int(r["hits"]["total"]["value"])
    ag = r.get("aggregations") or {}
    if not total or not ag:
        return None
    n: dict[str, int] = {}
    for b in ag["r"]["buckets"]:
        k = str(b["key"]).lower()
        n[k] = n.get(k, 0) + int(b["doc_count"])
    ok, bad = n.get("passed", 0), n.get("failed", 0)
    return {"total": total, "agents": int(ag["a"]["value"]), "passed": ok, "failed": bad, "other": total - ok - bad}
