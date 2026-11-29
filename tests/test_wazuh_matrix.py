# SPDX-License-Identifier: AGPL-3.0-only
"""v4/v5 matrix: the collector, the AI tools and the MITRE matrix give the same shape on both Wazuh versions.

4.x runs on the demo documents (FakeIndexer), 5.x on the masked lab findings of 5.0.0-rc2
(tests/fixtures/wazuh5) through the real 5.x adapter. The 5.x stand-in indexer is the demo query engine over
the 5.x documents; it plays OpenSearch's part of the derived level by storing ``occultera_level`` with each
document (what the derived field computes at query time).
"""
import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.demo import FakeIndexer
from app.demo_engine import _agg, _match, _sort, _src
from app.wazuh import schema as W
from app.wazuh.v5.indexer import V5Indexer
from app.wazuh.v5.schema import LEVEL, V5

FIX = Path(__file__).parent / "fixtures" / "wazuh5"
FINDINGS = json.loads((FIX / "findings.json").read_text())["docs"]
VULNS = json.loads((FIX / "vulnerabilities.json").read_text())["docs"]
V5_FROM, V5_TO = datetime(2026, 11, 24, 11, tzinfo=UTC), datetime(2026, 11, 25, 14, tzinfo=UTC)


class FakeV5Raw(FakeIndexer):
    """OpenSearch stand-in for the 5.x indices (what V5Indexer talks to); indexer health comes from FakeIndexer."""

    def __init__(self):
        super().__init__(alerts=[], vulns=[])
        self.findings = []
        for d in copy.deepcopy(FINDINGS):
            d[LEVEL] = V5.level_of(d["wazuh"]["rule"]["level"])      # the derived field
            d["@timestamp"] = d["@timestamp"][:23] + "Z"             # the demo engine reads milliseconds
            self.findings.append(d)
        self.vulns = copy.deepcopy(VULNS)
        self.bodies = []

    def _pool(self, index):
        if index.startswith("wazuh-findings-v5"):
            return self.findings
        return self.vulns if "vulnerab" in index else []

    async def search(self, index, body):
        self.bodies.append(body)
        docs = [d for d in self._pool(index) if _match(d, body.get("query") or {})]
        sort = [s for s in (body.get("sort") or []) if "_script" not in s]
        res = {"hits": {"total": {"value": len(docs), "relation": "eq"},
                        "hits": [{"_index": index, "_id": str(i), "_source": _src(d, body.get("_source"))}
                                 for i, d in enumerate(_sort(docs, sort)[: body.get("size", 10)])]}}
        if body.get("aggs"):
            res["aggregations"] = {n: _agg(docs, s) for n, s in body["aggs"].items()}
        return res

    async def count(self, index, query):
        return sum(1 for d in self._pool(index) if _match(d, query))

    async def close(self):
        pass


def _setup(version):
    from app.config.core import Environment
    env = Environment(id=f"m{version}", name="matrix", indexer={"url": "https://i:9200"}, wazuh_version=version)
    if version == "4":
        now = datetime.now(UTC)
        return env, FakeIndexer(), now - timedelta(hours=24), now
    return env, V5Indexer(FakeV5Raw()), V5_FROM, V5_TO


@pytest.fixture(params=["4", "5"], ids=["wazuh4", "wazuh5"])
def world(request):
    env, ix, frm, to = _setup(request.param)
    W.bind(env)
    yield env, ix, frm, to
    W.bind(type("E", (), {"wazuh_version": "4"})())


LOGICAL = set(W.LOGICAL)


def _only_4x_names(keys):
    extra = set(getattr(W.current(), "event_extra", ()))       # 5.x fields with no 4.x name, shown as they are
    bad = [k for k in keys if k not in extra and (k.startswith(("wazuh.", "@", "occultera"))
           or "." in k and k not in LOGICAL and not any(k.startswith(n + ".") for n in LOGICAL))]
    assert not bad, bad


async def test_collector(world):
    from app.collector.core import Collector
    env, ix, frm, to = world
    col = await Collector(env, ix, None, "en").collect(frm, to)
    assert not col.get("errors"), col.get("errors")
    vol = col["volume"]
    assert vol["total"] > 0 and all(str(int(k)) == str(k) for k in vol["levels"])
    assert vol["high_level_total"] == sum(n for k, n in vol["levels"].items() if int(k) >= env.high_level)
    assert col["top_rules"] and all(isinstance(r["level"], int) and r["id"] for r in col["top_rules"])
    assert col["high_level"], "both datasets have findings at or above the high level"
    for r in col["high_level"]:
        assert r["level"] >= env.high_level and r["agents"]
        _only_4x_names(json.loads(json.dumps(_flat(r["sample"]))))


def _flat(d, pre=""):
    out = {}
    for k, v in (d or {}).items():
        if isinstance(v, dict):
            out.update(_flat(v, pre + k + "."))
        else:
            out[pre + k] = v
    return out


def _args(frm, to, **kw):
    return {"from": frm.isoformat(), "to": to.isoformat(), **kw}


async def test_tools(world):
    from app.agent.tools import ToolBox
    env, ix, frm, to = world
    tb = ToolBox(env, ix, None, None, mode="tools")

    s = await tb.search_alerts(_args(frm, to, size=10, min_level=7))
    assert s["total"] > 0 and s["events"]
    for e in s["events"]:
        _only_4x_names(e)
        assert isinstance(e["rule.level"], int) and e["rule.level"] >= 7 and e["agent.name"] and e["timestamp"]

    a = await tb.aggregate_alerts(_args(frm, to, field="rule.level", sub_field="agent.name"))
    assert a["field"] == "rule.level" and a["buckets"]
    assert all(isinstance(b["key"], int) and "agent.name" in b for b in a["buckets"])
    assert sum(b["count"] for b in a["buckets"]) == a["total"]

    r = await tb.aggregate_alerts(_args(frm, to, field="rule.id"))
    assert r["field"] == "rule.id" and r["buckets"][0]["count"] >= r["buckets"][-1]["count"]

    mid = frm + (to - frm) / 2
    c = await tb.correlate_around({"timestamp": mid.isoformat(), "minutes": 360, "min_level": 3})
    assert all(isinstance(x["level"], int) and x["level"] >= 3 for x in c["by_rule"])
    for e in c["first_events"]:
        _only_4x_names(e)

    v = await tb.vulnerabilities({})
    assert v["total"] > 0 and v["severity"] and v["top_cves"]


async def test_mitre_matrix(world):
    from app.mitre import matrix
    env, ix, frm, to = world
    m = await matrix(env, ix, days=2, now=to)
    assert m["mapped"] > 0 and m["techniques"]
    assert all(t["id"].startswith("T") and t["name"] for t in m["techniques"])


async def test_level_threshold_agrees_with_the_documents(world):
    """What a level filter selects is exactly what the documents' level says, on both versions."""
    env, ix, frm, to = world
    rng = {"range": {W.S.TS: {"gte": frm.isoformat(), "lte": to.isoformat()}}}
    total = await ix.count(env.alerts_index, rng)
    for n in (3, 7, 10, 13):
        hi = await ix.count(env.alerts_index, {"bool": {"filter": [rng, W.S.level_gte(n)]}})
        lo = await ix.count(env.alerts_index, {"bool": {"filter": [rng, W.S.level_range(lte=n - 1)]}})
        assert hi + lo == total, (n, hi, lo, total)


async def test_5x_investigation_by_command_line():
    """The AI can find the events behind a 5.x detection by their command line (no 4.x name exists for it)."""
    from app.agent.tools import ToolBox
    env, ix, frm, to = _setup("5")
    W.bind(env)
    tb = ToolBox(env, ix, None, None, mode="tools")
    import re
    want = next(c for d in FINDINGS if re.fullmatch(r"[\w/ .:-]+", c := (d.get("process") or {}).get("command_line") or ""))
    r = await tb.search_alerts(_args(frm, to, size=5, query=f'process.command_line:"{want}"'))
    assert r["total"] >= 1 and all(e["process.command_line"] == want for e in r["events"])
    bad = await tb.call("search_alerts", _args(frm, to, query="shadow"))
    assert "not full-text indexed" in bad
    W.bind(type("E", (), {"wazuh_version": "4"})())
