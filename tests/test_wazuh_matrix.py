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
from app.demo5 import FakeV5Indexer
from app.wazuh import schema as W
from app.wazuh.v5.indexer import V5Indexer
from app.wazuh.v5.schema import LEVEL, V5

FIX = Path(__file__).parent / "fixtures" / "wazuh5"
FINDINGS = json.loads((FIX / "findings.json").read_text())["docs"]
VULNS = json.loads((FIX / "vulnerabilities.json").read_text())["docs"]


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s[:19]).replace(tzinfo=UTC)


# The lab findings are moved in time so the newest one is 10 minutes old whenever the tests run: code that asks
# for "now-7d" or measures silence (liveness, weekly, audit) sees them as recent, every day.
_NOW = datetime.now(UTC).replace(second=0, microsecond=0)
_TIMES = [_ts(d["@timestamp"]) for d in FINDINGS]
SHIFT = _NOW - timedelta(minutes=10) - max(_TIMES)
V5_FROM, V5_TO = min(_TIMES) + SHIFT - timedelta(hours=1), _NOW


class FakeV5Raw(FakeV5Indexer):
    """OpenSearch stand-in for the 5.x indices, over the masked lab findings moved to the present."""

    def __init__(self):
        findings = []
        for d in copy.deepcopy(FINDINGS):
            d[LEVEL] = V5.level_of(d["wazuh"]["rule"]["level"])      # the derived field
            shifted = _ts(d["@timestamp"]) + SHIFT
            d["@timestamp"] = shifted.strftime("%Y-%m-%dT%H:%M:%S.") + d["@timestamp"][20:23] + "Z"  # milliseconds
            findings.append(d)
        super().__init__(findings=findings, events=[], vulns=copy.deepcopy(VULNS))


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


# ------------------------------------------------------------------ watch, liveness, weekly, audit
def _runtime(version):
    """The demo runtime; on 5.x its environment reads the 5.x stand-in through the real adapter."""
    import os

    from app.config import load_settings
    from app.runtime import Runtime
    root = os.path.dirname(os.path.dirname(__file__))
    rt = Runtime(load_settings(os.path.join(root, "config/demo.yaml")), demo=True)
    er = rt.envs["demo"]
    if version == "5":
        er.env.wazuh_version = "5"
        er.env.alerts_index, er.env.vuln_index = V5.alerts_index, V5.vuln_index
        er.ix, er.api = V5Indexer(FakeV5Raw()), None
    return rt, er


async def test_watch_scan(world):
    from app.settingsdoc import WatchSettings
    from app.watch.scan import Scanner
    env, ix, frm, to = world
    events, _ = await Scanner(env, ix, None, WatchSettings(enabled=True), "en").scan(frm, to, None)
    crit = [e for e in events if e.get("rule_ids") and e["level"] >= 12]
    assert crit, "both datasets have alerts at the default critical level (12)"
    for e in crit:
        assert isinstance(e["level"], int) and e["title"] and e["agents"] and e["count"] >= 1
        assert not any(str(x).startswith("<") for x in e["rule_ids"])
    # the log line the announcement shows: every 5.x finding has one (nested in event.original, which the watch
    # used to read as a flat key); the 4.x demo's level-12 alerts carry an empty full_log
    if env.wazuh_version == "5":
        assert all(e["sample"] for e in crit)


async def test_liveness(world):
    from app.collector.core import Collector
    env, ix, _, _ = world
    now = datetime.now(UTC)
    ok = await Collector(env, ix, None, "en").liveness(now, silence_minutes=24 * 60)
    assert "silence" not in ok and "alerts_query" not in ok, ok
    late = await Collector(env, ix, None, "en").liveness(now + timedelta(days=2), silence_minutes=60)
    assert "silence" in late                                         # measured from the newest alert


@pytest.mark.parametrize("version", ["4", "5"], ids=["wazuh4", "wazuh5"])
async def test_weekly_and_audit(version, monkeypatch):
    import httpx

    from app.i18n import t
    from app.notify import NotifyCfg
    rt, er = _runtime(version)
    cfg = NotifyCfg(on_weekly=True, webhook={"url": "https://hook.example.test/weekly"})
    monkeypatch.setattr(type(rt.settings), "notify_for", lambda self, env: cfg)   # a channel: the summary is built
    sent = []
    tr = httpx.MockTransport(lambda req: sent.append(json.loads(req.content)) or httpx.Response(200))
    wk = await rt.weekly_summary("demo", transport=tr, force=True)
    lines = wk["lines"]
    assert sent and not any(x.startswith(t("en", "wk.no_counts", e="")[:20]) for x in lines), lines
    assert "0 " not in lines[0][:3]                                # the week's alerts were counted
    a = await rt.audit("demo")
    text = json.dumps(a, default=str)
    assert "wazuh.rule" not in text and "occultera_level" not in text   # 4.x names only, on both versions
    W.bind(type("E", (), {"wazuh_version": "4"})())


@pytest.mark.parametrize("version", ["4", "5"], ids=["wazuh4", "wazuh5"])
async def test_watch_service(version):
    """The full watch round (settings, cursor, de-duplication, events store) on both versions."""
    rt, er = _runtime(version)
    st = await rt.env_settings(er)
    st.watch.enabled = True                                        # cached settings: watch_scan reads the same object
    now = datetime.now(UTC)
    await er.repo.put_state("watch", {"cursor": (now - timedelta(minutes=60)).isoformat()})   # the last hour
    res = await rt.watch_scan("demo", now=now)
    assert res.get("enabled") and "error" not in res, res
    stored = await er.repo.list_events(50)
    assert all(isinstance(e.get("level"), int) and e.get("title") for e in stored)
    if version == "5":                     # the lab data has level-12 findings in the last hour (time-shifted)
        assert stored and any(e.get("sample") for e in stored)



async def test_watch_baseline_mutes_a_noisy_standard_5x_rule():
    """A standard 5.x rule cannot be changed from Occultera; known noise (knowledge base baseline, keyed on the
    rule UUID) keeps it out of the announcements. Lab case: the 'sudo … persistence path' rule on anacron."""
    async def round_(baseline):
        rt, er = _runtime("5")
        st = await rt.env_settings(er)
        st.watch.enabled = True
        now = datetime.now(UTC)
        await er.repo.put_state("watch", {"cursor": (now - timedelta(minutes=60)).isoformat()})
        if baseline:
            await er.repo.add_knowledge("baseline", "anacron via cron.d", "routine", status="active",
                                        rule_ids=baseline)
        assert "error" not in await rt.watch_scan("demo", now=now)
        return [e for e in await er.repo.list_events(50) if e.get("rule_ids")]

    loud = [e for e in await round_(None) if e.get("severity") != "critical"]
    assert loud and all(e["status"] != "muted" for e in loud)
    rid = loud[0]["rule_ids"][0]
    assert rid.count("-") == 4                                                   # a 5.x rule UUID
    again = [e for e in await round_([rid]) if e["rule_ids"] == [rid]]
    assert again and all(e["status"] == "muted" and e["why_silent"] == "baseline" for e in again)


@pytest.mark.parametrize("version", ["4", "5"], ids=["wazuh4", "wazuh5"])
async def test_liveness_survives_an_indexer_outage(version, monkeypatch):
    """0.18.1 telemetry fix (IndexerError from liveness_state → store.get → index_exists), on both versions:
    with the indexer down the probe reports the outage instead of raising."""
    from app.wazuh.indexer import IndexerError
    from app.wazuh.v5.adapt import raw_indexer
    rt, er = _runtime(version)

    async def down(*a, **kw):
        raise IndexerError("cannot reach indexer (https://demo:9200): connection refused")
    raw = raw_indexer(er.ix)
    for name in ("search", "count", "cluster_health", "allocation", "node_stats", "index_exists"):
        monkeypatch.setattr(raw, name, down)
    monkeypatch.setattr(er.store, "get", down)
    monkeypatch.setattr(er.store, "put", down)
    rt.live_state.pop("demo", None)
    assert await rt.liveness_state("demo") is None
    res = await rt.liveness_check("demo")
    assert res and res.get("problems"), res
    W.bind(type("E", (), {"wazuh_version": "4"})())
