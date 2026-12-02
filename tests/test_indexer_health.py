"""Indexer health beyond the colour: heap, circuit breaker, shards per heap, unassigned shards (a field case, Nov 2026)."""
from app.wazuh import indexer_health as IH

GB = 1024 ** 3


def _stats(p, heap_gb=1, tripped=0):
    return {"nodes": {"x": {"name": "wazuh-indexer-0", "jvm": {"mem": {"heap_used_percent": p, "heap_max_in_bytes": heap_gb * GB}},
                            "breakers": {"parent": {"limit_size_in_bytes": int(0.95 * heap_gb * GB), "tripped": tripped}}}}}


def test_field_case_heap_breaker_and_shards():
    rows = IH.nodes(_stats(97, 1, tripped=12), [{"node": "wazuh-indexer-0", "shards": "554"}])
    assert rows[0]["heap_max_gb"] == 1.0 and rows[0]["shards"] == 554
    codes = {f["code"]: f for f in IH.findings({"status": "red"}, rows, None)}
    assert codes["indexer_heap"]["severity"] == "critical"
    assert codes["indexer_breaker"]["n"] == 12
    assert codes["indexer_shards"]["m"] == 20 and codes["indexer_shards"]["s"] == 554


def test_healthy_node_has_no_findings():
    rows = IH.nodes(_stats(55, 4), [{"node": "wazuh-indexer-0", "shards": "60"}])
    assert IH.findings({"status": "green"}, rows, None) == []


def test_recovery_after_restart_is_info_not_critical():
    shards = IH.shard_summary(
        [{"index": f"wazuh-alerts-4.x-2026.06.{d}", "prirep": "p", "state": "UNASSIGNED", "unassigned.reason": "CLUSTER_RECOVERED"}
         for d in range(10, 20)]
        + [{"index": "wazuh-alerts-4.x-2026.06.23", "prirep": "p", "state": "INITIALIZING", "unassigned.reason": "CLUSTER_RECOVERED"}])
    f = IH.findings({"status": "red", "active_shards_percent_as_number": 89.9, "initializing_shards": 1}, [], shards)
    assert [x["code"] for x in f] == ["indexer_recovering"] and f[0]["severity"] == "info" and f[0]["p"] == 89.9


def test_stuck_primaries_and_failed_allocation_and_single_node_replicas():
    rows = [{"index": "a", "prirep": "p", "state": "UNASSIGNED", "unassigned.reason": "ALLOCATION_FAILED"},
            {"index": "b", "prirep": "r", "state": "UNASSIGNED", "unassigned.reason": "INDEX_CREATED"}]
    codes = [x["code"] for x in IH.findings({"status": "red", "number_of_data_nodes": 1}, [], IH.shard_summary(rows))]
    assert codes == ["indexer_primaries", "indexer_alloc_failed", "indexer_replicas"]


def test_every_finding_has_a_message_in_every_language():
    from app.i18n import t
    for lang in ("en", "tr", "es", "fr", "de"):
        for code, kw in [("indexer_heap", {"node": "n", "p": 97, "g": 1.0}), ("indexer_breaker", {"node": "n", "n": 3, "g": 1.0}),
                         ("indexer_shards", {"node": "n", "s": 554, "g": 1.0, "m": 20}),
                         ("indexer_recovering", {"i": 3, "u": 57, "p": 89.9}), ("indexer_primaries", {"n": 1, "r": "x 1", "x": "a"}),
                         ("indexer_alloc_failed", {"n": 1}), ("indexer_replicas", {"n": 2}), ("indexer_breaker_now", {})]:
            msg = t(lang, f"flag.{code}", **kw)
            assert msg and "{" not in msg, (lang, code)


def _search_stats(queries, ms_total, rejected=0):
    s = _stats(50, 4)
    s["nodes"]["x"]["indices"] = {"search": {"query_total": queries, "query_time_in_millis": ms_total}}
    s["nodes"]["x"]["thread_pool"] = {"search": {"rejected": rejected}}
    return s


def test_slow_and_rejected_searches():
    rows = IH.nodes(_search_stats(5000, 5000 * 1800, rejected=7))
    assert rows[0]["avg_query_ms"] == 1800.0 and rows[0]["search_rejected"] == 7
    codes = {f["code"]: f for f in IH.findings({"status": "green"}, rows, None)}
    assert codes["indexer_slow"]["ms"] == 1800.0 and codes["indexer_slow"]["t"] == 1000
    assert codes["indexer_rejected"]["n"] == 7
    # too few queries to judge the average; fast searches
    assert IH.findings({}, IH.nodes(_search_stats(10, 10 * 5000)), None) == []
    assert IH.findings({}, IH.nodes(_search_stats(5000, 5000 * 20)), None) == []


def test_thresholds_come_from_the_environment():
    from app.config.models import IndexerHealthCfg
    rows = IH.nodes(_stats(80, 1), [{"node": "wazuh-indexer-0", "shards": "15"}])
    assert IH.findings({}, rows, None) == []
    cfg = IndexerHealthCfg(heap_warn_percent=75, heap_crit_percent=80, shards_per_heap_gb=10)
    codes = {f["code"]: f for f in IH.findings({}, rows, None, cfg=cfg)}
    assert codes["indexer_heap"]["severity"] == "critical" and codes["indexer_shards"]["m"] == 10
    slow = IH.nodes(_search_stats(5000, 5000 * 1800))
    assert IH.findings({}, slow, None, cfg=IndexerHealthCfg(slow_query_ms=0)) == []   # 0 = off


def test_every_finding_has_advice_in_every_language():
    import re

    from app.i18n import CATALOG
    codes = set(re.findall(r'"code": "(indexer_\w+)"', open(IH.__file__, encoding="utf-8").read()))
    assert {"indexer_slow", "indexer_rejected"} <= codes
    for lang, msgs in CATALOG.items():
        missing = [c for c in codes if f"flag.{c}" not in msgs]
        assert not missing, (lang, missing)
