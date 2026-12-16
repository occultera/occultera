# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.0 GA lessons: |re as Lucene regexp, numeric fields, and content packages (app/wazuh/v5/package.py)."""
import json
from pathlib import Path

from app.wazuh.v5 import package, sigma

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "wazuh5-packages" / "kubernetes-audit"


def test_regexp_on_a_numeric_field_is_an_error():
    err, _ = sigma.regex_problems({"s": {"http.response.status_code|re": "^2[0-9]{2}$"}, "condition": "s"})
    assert err and "numeric" in err[0]


def test_anchors_and_partial_patterns_are_warned_about():
    _, warn = sigma.regex_problems({"s": {"url.path|re": "/(exec|attach)(\\?|$)", "a|re": "^x-", "b|re": "abc",
                                          "ok1|re": ".+", "ok2|re": "rancher-charts-.*"}, "condition": "s"})
    text = " ".join(warn)
    assert "url.path" in text and "a|re" in text and "b|re" in text
    assert "ok1" not in text and "ok2" not in text


def test_a_draft_with_regexp_on_status_code_is_refused():
    rule = """
title: t
logsource: {product: x}
detection:
  s: {http.response.status_code|re: '^2[0-9]{2}$'}
  condition: s
level: high
"""
    an = sigma.analyse(rule)
    assert not an["ok"] and any("numeric" in e for e in an["errors"])


def test_the_example_package_checks_clean():
    pkg = package.load(EXAMPLE)
    assert pkg["errors"] == []
    assert len(pkg["rules"]) == 9 and len(pkg["decoders"]) == 2
    r = pkg["rules"]["rules/16-rule-110013.yml"]
    assert r["metadata"]["title"] and r["logsource"]["product"] == "custom-kubernetes"   # product kept
    assert "sigma_id" in r and r["level"] == "medium"


def test_a_package_rule_with_4x_fields_is_refused(tmp_path):
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "r.yml").write_text("title: t\nlevel: high\ndetection: {s: {data.srcip: 1.2.3.4}, condition: s}\n")
    (tmp_path / "package.yaml").write_text("integrations: [{key: a, title: a, category: other, rules: [rules/r.yml]}]\n")
    pkg = package.load(tmp_path)
    assert any("4.x" in e for e in pkg["errors"])
    assert package.main(["check", str(tmp_path)]) == 1


def test_a_promote_carries_only_this_packages_changes():
    changes = {"rules": [{"operation": "add", "id": "mine"}, {"operation": "add", "id": "someone-else"}],
               "decoders": [], "policy": [{"operation": "update", "id": "p"}]}
    mine, foreign = package.own_changes(changes, {"mine"})
    assert mine["rules"] == [{"operation": "add", "id": "mine"}] and mine["policy"]
    assert foreign == ["rules:someone-else"]


class FakeCM:
    """Just enough of the 5.0.0 GA Content Manager: ids back on POST, a promote diff, a logtest answer."""
    def __init__(self, detectors=None):
        self.calls, self.n, self.sa = [], 0, detectors or []

    def raw(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.endswith("/detectors/_search"):
            return 200, {"hits": {"hits": self.sa}}
        return 201, {"_id": "det-1"}

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "POST" and path in ("/integrations", "/decoders", "/rules"):
            self.n += 1
            return 201, {"message": f"id-{self.n}", "status": 201}
        if path.startswith("/promote?"):
            return 200, {"changes": {"rules": [{"operation": "add", "id": "id-3"}, {"operation": "add", "id": "x"}]}}
        if path == "/logtest":
            return 200, {"message": {"normalization": {"output": {"wazuh": {"integration": {"decoders": ["d"]}}}},
                                     "detection": {"matches": [{"rule": {"title": "K8s"}, "matched_conditions": ["a"]}]}}}
        return 200, {"message": "ok", "status": 200}


def test_push_creates_then_updates_and_promote_skips_foreign(tmp_path):
    pkg = package.load(EXAMPLE)
    cm, state = FakeCM(), {}
    assert package.push(pkg, cm, state)
    created = [c for c in cm.calls if c[0] == "POST"]
    assert len(created) == 1 + 1 + 9 + 1          # integration, decoder, rules, root decoder
    assert any(c[1] == "/policy/draft" for c in cm.calls)
    cm.calls.clear()
    assert package.push(pkg, cm, state)
    assert not [c for c in cm.calls if c[0] == "POST"]   # second push only updates
    assert package.promote(cm, state, "draft")
    sent = [c for c in cm.calls if c[:2] == ("POST", "/promote")][0][2]
    assert [x["id"] for x in sent["changes"]["rules"]] == ["id-3"]


def test_logtest_reads_the_full_pipeline_answer(tmp_path):
    ev = tmp_path / "e.jsonl"
    ev.write_text(json.dumps({"verb": "get"}) + "\n")
    pkg = {"logtest": {"integration": "k8s"}, "integrations": [{"key": "k8s"}]}
    res = package.logtest(pkg, FakeCM(), {"int:k8s": "i"}, ev)
    assert res == [{"line": 1, "ok": True, "decoders": ["d"], "matched": ["K8s"], "conditions": ["a"]}]
    assert (tmp_path / "e.jsonl.result-1.json").exists()


def test_promote_to_live_creates_the_detector_wazuh_does_not():
    pkg = package.load(EXAMPLE)
    cm, state = FakeCM(), {}
    package.push(pkg, cm, state)
    cm.calls.clear()
    assert package.promote(cm, state, "test", pkg)
    det = [c for c in cm.calls if c[:2] == ("POST", "/_plugins/_security_analytics/detectors")]
    assert len(det) == 1
    body = det[0][2]
    assert body["name"] == body["detector_type"] == "custom-kubernetes"
    rules = [r["id"] for r in body["inputs"][0]["detector_input"]["custom_rules"]]
    assert len(rules) == 9 and set(rules) <= set(state.values())
    assert "wazuh-events-v5-cloud-services" in body["inputs"][0]["detector_input"]["indices"]


def test_detectors_update_or_leave_an_existing_one():
    pkg = package.load(EXAMPLE)
    state = {f"rule:{f}": f"r{i}" for i, f in enumerate(pkg["integrations"][0]["rules"])}
    same = {"_id": "d1", "_source": {"name": "custom-kubernetes", "enabled": True, "inputs": [{"detector_input": {
        "custom_rules": [{"id": v} for v in state.values()]}}]}}
    cm = FakeCM([same])
    assert package.detectors(pkg, cm, state)
    assert not [c for c in cm.calls if c[0] in ("POST", "PUT") and "_search" not in c[1]]   # up to date: no write
    state["rule:rules/11-rule-110016.yml"] = "changed"
    cm = FakeCM([same])
    assert package.detectors(pkg, cm, state)
    assert [c for c in cm.calls if c[:2] == ("PUT", "/_plugins/_security_analytics/detectors/d1")]
