"""Wazuh 5 schema drift: fields Occultera reads that a newer Wazuh release no longer maps."""
import fnmatch
import json
import os

import app.wazuh.schema  # noqa: F401 - import order of the schema package
from app.wazuh import drift
from app.wazuh.v5.schema import V5

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "wazuh5")


def _rc2(kind):
    return set(json.load(open(os.path.join(FIX, f"{kind}-fields-rc2.json"))))


def test_the_reference_release_has_no_drift():
    assert drift.compare("findings", _rc2("findings")) == []
    assert drift.compare("vulnerabilities", _rc2("vulnerabilities")) == []


def test_reference_file_matches_the_schema():
    """A field added to the 5.x schema must be added to the reference too (tools/wazuh5_drift.py --write-reference)."""
    objs = set(json.load(open(os.path.join(FIX, "objects-rc2.json"))))
    data = drift.build_reference(V5, {"findings": _rc2("findings"), "vulnerabilities": _rc2("vulnerabilities")}, "x", objs)
    ref = drift.reference()
    assert ref["findings"] == data["findings"] and ref["vulnerabilities"] == data["vulnerabilities"]
    assert drift.reference_objects() == set(data["_objects"])
    assert drift.REQUIRED["findings"] <= set(ref["findings"])


def test_a_renamed_required_field_is_critical_with_the_new_name():
    now = (_rc2("findings") - {"wazuh.rule.title"}) | {"wazuh.rule.name"}
    found = drift.compare("findings", now)
    assert found == [{"severity": "critical", "kind": "findings", "field": "wazuh.rule.title", "hint": "wazuh.rule.name"}]
    assert "wazuh.rule.title → wazuh.rule.name?" in drift.summary(found)


def test_a_dropped_investigation_field_is_a_warning():
    found = drift.compare("findings", _rc2("findings") - {"process.command_line"})
    assert [(x["severity"], x["field"]) for x in found] == [("warn", "process.command_line")]


class _Ix:
    def __init__(self, fields):
        self.fields, self.calls = fields, []

    async def field_mapping(self, index, wanted):
        """Like OpenSearch: only leaf fields are answered, objects never."""
        self.calls.append(wanted)
        objs = drift.reference_objects()
        leaves = {f for f in self.fields if f not in objs} | {o + ".x" for o in objs if o in self.fields}
        hit = {f for f in leaves if any(fnmatch.fnmatchcase(f, w) for w in wanted)}
        return {"idx": {"mappings": {f: {} for f in hit}}} if hit else {}


async def test_live_check_asks_only_for_the_reference_fields():
    env = type("E", (), {"alerts_index": "wazuh-findings-v5-*", "vuln_index": "wazuh-states-vulnerabilities*"})()
    ix = _Ix(_rc2("findings") | _rc2("vulnerabilities"))
    assert await drift.check(ix, env) == []
    assert len(ix.calls) == 2                                                    # no candidate search without drift
    assert all(f.endswith(".*") == (f[:-2] in drift.reference_objects()) for f in ix.calls[0])
    ix = _Ix(((_rc2("findings") | _rc2("vulnerabilities")) - {"wazuh.agent.name"}) | {"wazuh.agent.hostname"})
    found = await drift.check(ix, env)
    assert {x["kind"] for x in found} == {"findings", "vulnerabilities"}
    assert all(x["field"] == "wazuh.agent.name" and x["severity"] == "critical" for x in found)


async def test_no_index_is_not_drift():
    env = type("E", (), {"alerts_index": "a", "vuln_index": "b"})()
    assert await drift.check(_Ix(set()), env) == []


async def test_connection_test_reports_the_schema_step_on_5x():
    os.environ.setdefault("WDT_DEMO", "true")
    from app.config import load_settings
    from app.runtime import Runtime
    rt = Runtime(load_settings(os.path.join(os.path.dirname(FIX), "..", "..", "config", "demo.yaml")), demo=True)
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    steps = {s["key"]: s for s in await rt.check("demo5", with_llm=False)}
    assert steps["schema"]["ok"] and "5.0.0-rc2" in steps["schema"]["detail"]
    assert "schema" not in {s["key"] for s in await rt.check("demo", with_llm=False)}
