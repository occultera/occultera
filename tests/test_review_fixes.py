# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for the code review of the 0.19.0 branch (one test per finding)."""
import inspect
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))


def _runtime():
    os.environ.setdefault("WDT_DEMO", "true")
    from app.config import load_settings
    from app.runtime import Runtime
    return Runtime(load_settings(os.path.join(ROOT, "config/demo.yaml")), demo=True)


# 1 ----------------------------------------------------------------- a revoked MCP token stays revoked
async def test_recording_a_use_never_brings_a_revoked_token_back():
    """The race: recording a use reads the token list, an admin revokes the token, then the use is written."""
    import asyncio

    from app import mcp_tokens
    mcp_tokens.reset_cache()
    rt = _runtime()
    tok, _ = await mcp_tokens.create(rt, name="race", owner="ui · admin", role="admin", scope="read", days=30,
                                     envs=["demo"])
    rec = await mcp_tokens.lookup(rt, tok)
    assert rec
    store = mcp_tokens._store(rt)
    orig_get, gate, reached, held = store.get, asyncio.Event(), asyncio.Event(), []

    async def slow_get(kind, doc_id):
        d = await orig_get(kind, doc_id)
        if doc_id == mcp_tokens.DOC and not held:            # the use's read of the list waits for the revoke
            held.append(1)
            reached.set()
            await gate.wait()
        return d
    store.get = slow_get
    mcp_tokens._used.clear()
    mcp_tokens.reset_cache()
    use = asyncio.create_task(mcp_tokens._touch(rt, rec))
    try:                                                     # the store reads in a thread: wait, don't count yields
        await asyncio.wait_for(reached.wait(), timeout=10)
    except TimeoutError:
        pass
    assert held, "the use did not read the token list"
    await mcp_tokens.revoke(rt, rec["id"], "ui · admin", admin=True)
    gate.set()
    await use
    store.get = orig_get
    mcp_tokens.reset_cache()
    assert await mcp_tokens.lookup(rt, tok) is None, "a revoked token came back"
    assert await mcp_tokens.list_for(rt, "ui · admin", admin=True) == []
    # the last use lives in its own document and is shown on the page
    tok2, rec2 = await mcp_tokens.create(rt, name="used", owner="ui · admin", role="admin", scope="read", days=30,
                                         envs=["demo"])
    mcp_tokens._used.clear()
    assert await mcp_tokens.lookup(rt, tok2)
    rows = await mcp_tokens.list_for(rt, "ui · admin", admin=True)
    assert rows[0]["last_used_at"] and rows[0]["id"] == rec2["id"]
    mcp_tokens.reset_cache()


# 2 ----------------------------------------------------------------- failed updates never remove the live rule
async def test_two_failed_updates_keep_the_live_rule_on_5x():
    from app import demo_seed
    rt = _runtime()
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    await demo_seed.seed_demo(rt)
    er = rt.envs["demo5"]
    k = next(x for x in await er.repo.list_knowledge(kinds=["rule_draft"], size=50) if "shadow" in x["title"])
    await er.repo.update_knowledge(k["id"], status="active")
    v1 = await rt.rule_deploy("demo5", k["id"], "ui")
    assert v1["state"] == "deployed"
    cm = er.ix.raw.content
    live = cm.spaces["custom"]["rules"][v1["rule_id"]]["detection"]
    # v2 and v3 also match the routine `docker ps -q` event, so the must-not-match logtest fails both times
    broad = k["rule"].replace("[/etc/shadow, /etc/gshadow]", "[/usr/bin/]")
    assert broad != k["rule"]
    for _ in range(2):
        await er.repo.update_knowledge(k["id"], rule=broad, status="active")
        rec = await rt.rule_deploy("demo5", k["id"], "ui")
        assert rec["state"] == "failed" and rec["rollback_state"] == "done", rec
        assert v1["rule_id"] in cm.spaces["custom"]["rules"], "the live rule was removed by the rollback"
        assert cm.spaces["custom"]["rules"][v1["rule_id"]]["detection"] == live       # v1 is what runs
        assert cm.detectors, "the detector of the live rule was deleted"


# 3 ----------------------------------------------------------------- test queries pass the query guard
@pytest.mark.parametrize("query", ['some.private.field:x', '_exists_:secret.token', '/.*a.*/ OR /.*b.*/ OR /.*c.*/',
                                   'process.command_line:*shadow'])
async def test_draft_test_queries_are_guarded(query):
    from app.demo5 import FakeV5Indexer
    from app.wazuh import schema as W
    from app.wazuh.v5.drafts import proposal
    W.bind(type("E", (), {"wazuh_version": "5"})())
    try:
        rule = ("title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {event.action: sudo-command}\n"
                "  condition: sel\nlevel: high\n")
        ix = FakeV5Indexer()
        _, err = await proposal(ix, {"rule": rule, "tests": [{"query": query, "expect": "match"}]})
        assert err and "test refused" in err["error"], err
        assert not ix.bodies                                      # nothing reached the indexer
        ok, err = await proposal(ix, {"rule": rule, "tests": [
            {"query": 'process.command_line:"/usr/bin/cat /etc/shadow"', "expect": "match"}]})
        assert err is None and ok["tests"][0]["event"]["process"]["command_line"] == "/usr/bin/cat /etc/shadow"
    finally:
        W.bind(type("E", (), {"wazuh_version": "4"})())


# 4 ----------------------------------------------------------------- every entry point resolves wazuh_version
@pytest.mark.parametrize("mod", ["app.mcp_stdio", "app.check", "app.kb", "app.eval"])
def test_entry_points_resolve_the_wazuh_version(mod):
    import importlib
    src = inspect.getsource(importlib.import_module(mod))
    assert "Runtime(" in src and "resolve_wazuh_versions()" in src


# 5 ----------------------------------------------------------------- MCP inbox / audit follow the field policy
async def test_mcp_inbox_follows_the_field_policy():
    from app import demo_seed, mcp
    from app import privacy_fields as F
    from app.settingsdoc import MaskProfile
    rt = _runtime()
    await rt.load_all_settings()
    await demo_seed.seed_demo(rt)
    raw = await rt.inbox("demo")
    names = {a for g in raw for a in (g.get("finding") or {}).get("agents") or []}
    assert names, "the seeded round has findings with agents"
    F.set_policy("demo", MaskProfile(fields_on=True))       # recommended policy: agent.name is anonymized
    try:
        text = await mcp._call(rt, "inbox", {"env": "demo"})
        assert not any(n in text for n in names), names
        assert "<host:" in text
    finally:
        F.POLICIES.pop("demo", None)
        F.KNOWN.pop("demo", None)


# 6 ----------------------------------------------------------------- 5.x wins over leftover 4.x indices
async def test_detect_prefers_5x_findings_over_old_4x_indices():
    from app.wazuh.detect import detect

    class Ix:
        async def count(self, pattern, q):
            return 10                                        # both wazuh-alerts-4.x-* and wazuh-findings-v5-*
    d = await detect(None, Ix(), "wazuh-alerts-4.x-*")
    assert d.major == 5 and d.source == "indices"

    class Ix4:
        async def count(self, pattern, q):
            if "v5" in pattern:
                raise RuntimeError("no such index")
            return 10
    assert (await detect(None, Ix4(), "wazuh-alerts-4.x-*")).major == 4


# 7 ----------------------------------------------------------------- every severity keeps its own level
def test_severity_bands_cannot_merge_high_and_critical():
    import app.wazuh.schema  # noqa: F401 - import order of the schema package
    from app.wazuh.v5.schema import bands_from
    with pytest.raises(ValueError, match="critical must start"):
        bands_from({"informational": [0, 3], "low": [4, 6], "medium": [7, 9], "high": [10, 15], "critical": [16, 16]})
    b = bands_from({"informational": [0, 3], "low": [4, 6], "medium": [7, 9], "high": [10, 14], "critical": [15, 16]})
    assert len({min(hi, 15) for _, hi, _ in b}) == 5


# 8 ----------------------------------------------------------------- nested groups are not bare words
@pytest.mark.parametrize("q,bare", [('agent.name:((web01 OR web02) AND NOT db01)', False),
                                    ('agent.name:(a OR (b AND c)) AND rule.id:5710', False),
                                    ('agent.name:(web01 OR "x)y")', False),
                                    ('agent.name:(web01 OR web02) db01', True)])
def test_bare_terms_with_nested_groups(q, bare):
    from app.query_guard import bare_terms
    assert bare_terms(q) is bare


# 9 ----------------------------------------------------------------- falsepositives as one string
def test_falsepositives_string_is_one_entry():
    import app.wazuh.schema  # noqa: F401
    from app.wazuh.v5.sigma import analyse
    r = analyse("title: t\nlogsource: {category: x}\ndetection: {sel: {event.action: a}, condition: sel}\n"
                "level: high\nfalsepositives: legitimate admin use\n")
    assert r["resource"]["falsepositives"] == ["legitimate admin use"]
