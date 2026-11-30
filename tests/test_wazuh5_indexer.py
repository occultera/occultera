# SPDX-License-Identifier: AGPL-3.0-only
"""The 5.x indexer adapter: level filters, aggregations, sorting and the 4.x-shaped results the tools return."""
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.query_guard import QueryError
from app.wazuh import schema as W
from app.wazuh.v5 import adapt as A
from app.wazuh.v5 import indexer as X
from app.wazuh.v5.schema import LEVEL, LEVEL_KEYWORD, V5

DOCS = json.loads((Path(__file__).parent / "fixtures" / "wazuh5" / "findings.json").read_text())["docs"]
KW = LEVEL_KEYWORD


def kw(*names):
    return {"terms": {KW: list(names)}}


# ------------------------------------------------------------------ filters
@pytest.mark.parametrize("clause,expected", [
    ({"range": {LEVEL: {"gte": 7}}}, kw("medium", "high", "critical")),
    ({"range": {LEVEL: {"gt": 9}}}, kw("high", "critical")),
    ({"range": {LEVEL: {"gte": 4, "lte": 6}}}, kw("low")),
    ({"range": {LEVEL: {"lt": 4}}}, kw("informational")),
    ({"term": {LEVEL: 12}}, kw("high")),
    ({"term": {LEVEL: {"value": 3}}}, kw("informational")),
    ({"terms": {LEVEL: [3, 6, 15]}}, kw("informational", "low", "critical")),
    ({"term": {LEVEL: 11}}, kw(X._NONE)),                        # high counts as 12: no finding has 11
    ({"range": {LEVEL: {"gte": 99}}}, kw(X._NONE)),             # matches nothing, like 4.x would
    ({"exists": {"field": LEVEL}}, {"exists": {"field": KW}}),
])
def test_level_filters_become_keyword_terms(clause, expected):
    body = {"query": {"bool": {"filter": [clause, {"term": {"wazuh.agent.name": "a"}}],
                               "must_not": [clause]}}}
    out = X.request(body)
    assert out["query"]["bool"]["filter"] == [expected, {"term": {"wazuh.agent.name": "a"}}]
    assert out["query"]["bool"]["must_not"] == [expected]
    assert "derived" not in out                                  # filters never need the script


@pytest.mark.parametrize("text,expected", [
    (f"{LEVEL}:>=10", f"{KW}:(high OR critical)"),
    (f"{LEVEL}:>9", f"{KW}:(high OR critical)"),
    (f"{LEVEL}:<4", f"{KW}:(informational)"),
    (f"{LEVEL}:12", f"{KW}:(high)"),
    (f"{LEVEL}:[7 TO 9]", f"{KW}:(medium)"),
    (f"{LEVEL}:{{6 TO *]", f"{KW}:(medium OR high OR critical)"),
    (f"wazuh.agent.name:web1 AND {LEVEL}:>=13", f"wazuh.agent.name:web1 AND {KW}:(critical)"),
    ("source.ip:192.0.2.1", "source.ip:192.0.2.1"),
])
def test_level_in_query_text(text, expected):
    assert X.request({"query": {"query_string": {"query": text}}})["query"]["query_string"]["query"] == expected


def test_unsupported_level_text_fails_closed():
    with pytest.raises(QueryError):
        X.request({"query": {"query_string": {"query": f"{LEVEL}:(3 OR 12)"}}})


# ------------------------------------------------------------------ aggregations, sort, _source
def test_level_aggregations_get_the_derived_field():
    body = {"size": 0, "aggs": {"r": {"terms": {"field": "wazuh.rule.id"},
                                      "aggs": {"l": {"max": {"field": LEVEL}}}}}}
    out = X.request(body)
    assert out["derived"][LEVEL] == X.derived(V5)
    assert out["aggs"] == body["aggs"]                           # the aggregation itself is unchanged
    assert "derived" not in X.request({"size": 0, "aggs": {"a": {"terms": {"field": "wazuh.agent.name"}}}})


def test_sort_and_source():
    out = X.request({"sort": [{LEVEL: "desc"}, {"@timestamp": "asc"}], "_source": ["@timestamp", LEVEL]})
    assert out["sort"][0]["_script"]["order"] == "desc" and KW in out["sort"][0]["_script"]["script"]["source"]
    assert out["sort"][1] == {"@timestamp": "asc"}
    assert out["_source"] == ["@timestamp", LEVEL, KW]
    assert X.request({"sort": [{LEVEL: {"order": "asc"}}]})["sort"][0]["_script"]["order"] == "asc"


def test_request_does_not_touch_the_callers_body():
    body = {"query": {"range": {LEVEL: {"gte": 7}}}, "aggs": {"l": {"max": {"field": LEVEL}}}}
    before = copy.deepcopy(body)
    X.request(body)
    assert body == before


# ------------------------------------------------------------------ responses
def _hits(docs):
    return {"total": {"value": len(docs)}, "hits": [{"_index": "x", "_id": str(i), "_source": copy.deepcopy(d)}
                                                   for i, d in enumerate(docs)]}


def test_documents_get_the_numeric_level():
    r = X.response({}, {"hits": _hits(DOCS)})
    for h in r["hits"]["hits"]:
        assert h["_source"][LEVEL] == W.SEVERITY_LEVELS[h["_source"]["wazuh"]["rule"]["level"]]


def test_level_bucket_keys_are_ints_and_other_buckets_untouched():
    body = {"aggs": {"lv": {"terms": {"field": LEVEL}},
                     "by": {"terms": {"field": "wazuh.agent.name"},
                            "aggs": {"lv": {"terms": {"field": LEVEL}},
                                     "top": {"top_hits": {"size": 1}}}}}}
    resp = {"aggregations": {
        "lv": {"buckets": [{"key": 12.0, "doc_count": 4}, {"key": 6.0, "doc_count": 11}]},
        "by": {"buckets": [{"key": "host-01", "doc_count": 15,
                            "lv": {"buckets": [{"key": 9.0, "doc_count": 3}]},
                            "top": {"hits": _hits(DOCS[:1])}}]}}}
    r = X.response(body, resp)["aggregations"]
    assert [b["key"] for b in r["lv"]["buckets"]] == [12, 6] and isinstance(r["lv"]["buckets"][0]["key"], int)
    assert r["by"]["buckets"][0]["key"] == "host-01"
    assert r["by"]["buckets"][0]["lv"]["buckets"][0]["key"] == 9
    assert LEVEL in r["by"]["buckets"][0]["top"]["hits"]["hits"][0]["_source"]


# ------------------------------------------------------------------ wiring
class Raw:
    """Records what reaches the indexer and answers with the 5.x fixture."""

    def __init__(self):
        self.bodies = []

    async def search(self, index, body):
        self.bodies.append((index, body))
        return {"hits": _hits(DOCS[: body.get("size", 10)]), "aggregations": {}}

    async def count(self, index, query):
        self.bodies.append((index, query))
        return 1

    async def close(self):
        return "closed"


def test_adapt_wraps_only_5x_environments():
    W.RESOLVED.clear()
    raw = Raw()
    four = SimpleNamespace(env=SimpleNamespace(id="a", wazuh_version="4"), ix=raw, api=None)
    A.adapt(four)
    assert four.ix is raw                                        # 4.x keeps the plain indexer object
    five = SimpleNamespace(env=SimpleNamespace(id="b", wazuh_version="5"), ix=raw, api=None)
    A.adapt(five)
    assert isinstance(five.ix, X.V5Indexer) and five.ix.raw is raw
    A.adapt(five)
    assert five.ix.raw is raw                                    # never wrapped twice
    five.env.wazuh_version = "4"
    A.adapt(five)
    assert five.ix is raw


async def test_count_and_passthrough():
    raw = Raw()
    ix = X.V5Indexer(raw)
    assert await ix.count("wazuh-findings-v5-*", {"range": {LEVEL: {"gte": 13}}}) == 1
    assert raw.bodies[-1][1] == kw("critical")
    assert await ix.close() == "closed"


async def test_tools_return_4x_names_on_a_5x_environment():
    from app.agent.tools import ToolBox
    from app.config.core import Environment

    env = Environment(id="v5", name="v5", indexer={"url": "https://i:9200"}, wazuh_version="5")
    W.bind(env)
    raw = Raw()
    tb = ToolBox(env, X.V5Indexer(raw), None, None, mode="tools")
    out = await tb.search_alerts({"size": 5, "min_level": 7, "query": "rule.level:>=10"})
    index, sent = raw.bodies[-1]
    assert index == "wazuh-findings-v5-*"
    flt = sent["query"]["bool"]["filter"]
    assert kw("medium", "high", "critical") in flt
    assert {"query_string": {**flt[1]["query_string"], "query": f"{KW}:(high OR critical)"}} in flt
    ev = out["events"]
    assert len(ev) == 5
    for e in ev:
        assert not any(k.startswith(("wazuh.", "@", "occultera")) for k in e), e   # only 4.x names
        assert isinstance(e["rule.level"], int) and e["rule.id"] and e["agent.name"] == "host-01"
        assert "timestamp" in e
    assert any("data.srcip" in e for e in out["events"]) or all("source" not in d for d in DOCS[:5])
    W.bind(SimpleNamespace(wazuh_version="4"))


# ------------------------------------------------------------------ documents handed to the AI, MITRE names
def test_samples_reach_the_ai_with_4x_names():
    src = X.response({}, {"hits": _hits(DOCS)})["hits"]["hits"][0]["_source"]
    doc = W.to_logical_doc(src, V5)
    assert doc["rule"]["level"] == W.SEVERITY_LEVELS[src["wazuh"]["rule"]["level"]]
    assert doc["rule"]["id"] == src["wazuh"]["rule"]["id"] and doc["agent"]["name"] == "host-01"
    assert doc["full_log"] == src["event"]["original"] and doc["timestamp"] == src["@timestamp"]
    assert "wazuh" not in doc and "@timestamp" not in doc
    v4 = {"rule": {"level": 7}, "full_log": "x"}
    assert W.to_logical_doc(v4, W.V4) is v4                       # 4.x: the very same object


def test_mitre_technique_names_on_both_schemas():
    from app.mitre import _technique_name

    doc = next(d for d in DOCS if d["wazuh"]["rule"].get("mitre", {}).get("technique"))
    tid = doc["wazuh"]["rule"]["mitre"]["technique"]["id"][0]
    with W.using(V5):
        assert _technique_name({"hits": {"hits": [{"_source": doc}]}}, tid) == \
            doc["wazuh"]["rule"]["mitre"]["technique"]["name"][0]
    v4 = {"rule": {"mitre": {"id": ["T1110", "T1078"], "technique": ["Brute Force", "Valid Accounts"]}}}
    with W.using(W.V4):
        assert _technique_name({"hits": {"hits": [{"_source": v4}]}}, "T1078") == "Valid Accounts"
