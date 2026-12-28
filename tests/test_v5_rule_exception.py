# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.x: an exception on a live custom rule — suggest, what-if, proposal, deploy in place, verify, remove."""
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))


async def _live_rule():
    os.environ.setdefault("WDT_DEMO", "true")
    from app import demo_seed
    from app.config import load_settings
    from app.runtime import Runtime
    rt = Runtime(load_settings(os.path.join(ROOT, "config/demo.yaml")), demo=True)
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    await demo_seed.seed_demo(rt)
    er = rt.envs["demo5"]
    k = next(x for x in await er.repo.list_knowledge(kinds=["rule_draft"], size=50) if "shadow" in x["title"])
    await er.repo.update_knowledge(k["id"], status="active")
    rec = await rt.rule_deploy("demo5", k["id"], "ui")
    assert rec["state"] == "deployed"
    return rt, er, rec


def test_add_filter_only_adds():
    from app.wazuh.v5 import exceptions as X
    res = {"detection": {"sel": {"event.action": "x"}, "condition": "sel"}, "level": "high", "metadata": {"title": "t"}}
    out = X.add_filter(res, "argocd_sync", {"user.name": "argocd"})
    assert out["detection"]["condition"] == "(sel) and not filter_argocd_sync"
    assert out["detection"]["sel"] == res["detection"]["sel"] and out["level"] == "high"
    assert res["detection"]["condition"] == "sel"                       # the input is not changed
    for bad in (("Bad Name", {"user.name": "a"}), ("ok", {}), ("ok", {"rule.id": "1"}), ("ok", {"user.name": ""})):
        with pytest.raises(X.ExceptionError):
            X.add_filter(res, *bad)
    with pytest.raises(X.ExceptionError):
        X.add_filter(out, "argocd_sync", {"user.name": "b"})


def test_whatif_and_tests_from_findings():
    from app.wazuh.v5 import exceptions as X
    rows = [{"user": {"name": "argocd"}, "wazuh": {"rule": {"id": "r", "level": "high"}}}] * 3 + \
           [{"user": {"name": "alice"}, "wazuh": {"rule": {"id": "r", "level": "high"}}}]
    w = X.whatif(4, rows, {"user.name": "argocd"})
    assert (w["dropped"], w["kept"], w["dropped_high"]) == (3, 1, 3) and w["warnings"]
    t = X.auto_tests(rows, {"user.name": "argocd"})
    assert [x["expect"] for x in t] == ["no_match", "match"] and "rule" not in t[0]["event"]["wazuh"]
    s = X.suggest(rows)
    assert s[0]["field"] == "user.name" and not s[0]["fixed"] and s[0]["values"][0] == {"value": "argocd", "n": 3}


def test_filter_regex_is_checked_before_anything_runs():
    from app.wazuh.v5 import exceptions as X
    res = {"detection": {"sel": {"event.action": "x"}, "condition": "sel"}}
    assert X.add_filter(res, "ok", {"url.path|re": "/api/v[0-9]+/.*"})
    for bad in ("(", "(?=a)b", ["ok", r"(a)\1"]):
        with pytest.raises(X.ExceptionError, match="regular expression"):
            X.add_filter(res, "bad", {"url.path|re": bad})
    with pytest.raises(X.ExceptionError):
        X.matches({"url.path|re": "("}, {"url": {"path": "/x"}})


async def test_exception_end_to_end_on_the_5x_demo():
    rt, er, rec = await _live_rule()
    s = await rt.exception_suggest("demo5", rec["sa_id"])
    assert s["target"]["custom"] and s["target"]["sa_ids"]["custom"] == rec["sa_id"] and s["fields"]
    w = await rt.exception_whatif("demo5", rec["sa_id"], {"host.hostname": "db01"})
    assert w["dropped"] == w["total"] >= 1
    d = await rt.exception_propose("demo5", rec["sa_id"], "db01_audit", {"host.hostname": "db01"}, "ui")
    assert d["kind"] == "rule_exception" and d["tests"][0]["expect"] == "no_match"
    with pytest.raises(PermissionError):                       # silences findings: the filter name is typed
        await rt.rule_deploy_prepare("demo5", d["id"])
    await er.repo.update_knowledge(d["id"], status="active")
    x = await rt.rule_deploy("demo5", d["id"], "ui", confirm="filter_db01_audit")
    assert x["state"] == "deployed", x
    assert any(st["step"] == "live copy" for st in x["steps"])
    cm = er.ix.raw.content
    live = cm.spaces["custom"]["rules"][rec["rule_id"]]
    assert "filter_db01_audit" in live["detection"] and live["detection"]["condition"].endswith("not filter_db01_audit")
    assert cm.detectors                                       # the rule's own detector was not rewritten away
    dr = await rt.drift_overview("demo5")
    row = next(r for r in dr["rules"] if r["content_id"] == rec["rule_id"])
    assert row["in_sync"] and row["filters"] == ["filter_db01_audit"]
    v = await rt.verify_rules("demo5", d["id"])
    assert v and v[0]["kind"] == "rule_exception" and v[0]["filtered_new"] == 0
    await er.repo.update_knowledge(d["id"], status="active")
    gone = await rt.rule_deploy("demo5", d["id"], "ui", remove=True)
    assert gone["state"] == "removed", gone
    assert "filter_db01_audit" not in cm.spaces["custom"]["rules"][rec["rule_id"]]["detection"]


async def test_standard_or_unknown_rule_is_refused():
    from app.wazuh.v5.exceptions import ExceptionError
    rt, er, rec = await _live_rule()
    with pytest.raises(ExceptionError):
        await rt.exception_suggest("demo5", "no-such-rule")


def test_package_drift_finds_a_filter_only_in_the_file(tmp_path):
    from app.ruledrift import compare_package, load_package
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "secret.yml").write_text(
        "title: K8s secret change\nid: s1\ndetection:\n  sel: {a: 1}\n  filter_argocd: {user.name: argocd}\n"
        "  condition: sel and not filter_argocd\nlevel: high\n")
    pkg = load_package(str(tmp_path))
    live = [{"content_id": "c1", "sigma_id": "s1", "title": "K8s secret change",
             "resource": {"detection": {"sel": {"a": 1}, "condition": "sel"}}},
            {"content_id": "c2", "sigma_id": None, "title": "other", "resource": {"detection": {}}}]
    r = compare_package(pkg, live)
    assert r["differs"][0]["only_in_file"] == ["filter_argocd"] and r["not_in_files"][0]["content_id"] == "c2"
