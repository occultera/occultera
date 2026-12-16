# SPDX-License-Identifier: AGPL-3.0-only
"""1.0.3: schema drift and new high rules in the same round (Wazuh 5.0 rounds failed with AttributeError)."""
import os

from app.collector import Collector
from app.config import load_settings

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_flags_with_schema_drift_and_new_rules():
    env = load_settings(os.path.join(ROOT, "config/demo.yaml")).environments[0]
    c = Collector(env, None, None, "en")
    d = {"health": {"schema_drift": [{"field": "file.owner", "severity": "warn", "kind": "findings"}]},
         "new_rules": [{"id": "r1", "level": env.high_level, "count": 3, "desc": "new"}]}
    codes = {f["code"] for f in c._flags(d)}
    assert {"schema_drift", "new_high_rules"} <= codes


def test_optional_fields_not_yet_filled_are_not_drift():
    env = load_settings(os.path.join(ROOT, "config/demo.yaml")).environments[0]
    c = Collector(env, None, None, "en")
    fresh = [{"severity": "warn", "kind": "findings", "field": "file.owner", "hint": None},
             {"severity": "warn", "kind": "findings", "field": "source.port", "hint": None}]
    assert "schema_drift" not in {f["code"] for f in c._flags({"health": {"schema_drift": fresh}})}
    renamed = fresh + [{"severity": "warn", "kind": "findings", "field": "wazuh.rule.title", "hint": "wazuh.rule.name"}]
    f = next(x for x in c._flags({"health": {"schema_drift": renamed}}) if x["code"] == "schema_drift")
    assert f["severity"] == "warn" and "wazuh.rule.name" in f["message"]
