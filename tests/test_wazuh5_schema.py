# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.x schema (preview): field paths, the categorical level predicate and the config switch."""
import asyncio

import pytest

from app.wazuh import schema as W
from app.wazuh.v5.schema import V5, severities_between


def test_v5_is_registered_with_its_indices_and_capabilities():
    assert W.SCHEMAS[5] is V5 and W.SCHEMAS[4] is W.V4
    assert type(W.V4) is W.Schema                  # the 4.x schema is not the 5.x subclass
    assert V5.alerts_index == "wazuh-findings-v5-*"
    assert V5.vuln_index == "wazuh-states-vulnerabilities*"     # 5.x state index has no "-<suffix>"
    assert V5.can("alerts") and V5.can("vulnerabilities")
    assert not V5.can("logtest") and not V5.can("rule_deploy") and not V5.can("rule_simulate")


def test_v5_translates_the_4x_vocabulary():
    for logical, physical in [("rule.level", "occultera_level"), ("rule.id", "wazuh.rule.id"),
                              ("agent.name", "wazuh.agent.name"), ("data.srcip", "source.ip"),
                              ("timestamp", "@timestamp"), ("full_log", "event.original"),
                              ("syscheck.path", "file.path")]:
        assert W.to_physical(logical, V5) == physical
        assert W.to_physical(logical, W.V4) == logical
    assert W.to_logical("source.ip", V5) == "data.srcip"
    assert W.to_physical("rule.mitre.technique", V5) == "wazuh.rule.mitre.technique.name"
    assert W.to_physical("rule.mitre.foo", V5) == "wazuh.rule.mitre.foo"                # prefix match


@pytest.mark.parametrize("gte,lte,expected", [
    (7, None, ["medium", "high", "critical"]),
    (8, None, ["medium", "high", "critical"]),      # level 8 is inside the medium band
    (13, None, ["critical"]),
    (0, None, ["informational", "low", "medium", "high", "critical"]),
    (None, 6, ["informational", "low"]),
    (7, 9, ["medium"]),
    (4, 5, []),                                     # low counts as 6
    (None, 2, []),
    (3, 3, ["informational"]),
])
def test_v5_level_predicate_is_categorical(gte, lte, expected):
    assert severities_between(gte, lte) == expected
    assert V5.level_range(gte, lte) == {"terms": {"wazuh.rule.level": expected}}
    if lte is None:
        assert V5.level_gte(gte) == {"terms": {"wazuh.rule.level": expected}}


def _env(**kw):
    from app.config.core import Environment
    return Environment(id="lab", name="lab", indexer={"url": "https://wazuh.indexer:9200"}, **kw)


@pytest.mark.parametrize("value", [5, "5", "5.x", " 5.X "])
def test_config_accepts_wazuh_version_5_and_defaults_its_indices(value):
    e = _env(wazuh_version=value)
    assert e.wazuh_version == "5"
    assert (e.alerts_index, e.vuln_index) == (V5.alerts_index, V5.vuln_index)
    assert W.schema_for(e) is V5


def test_config_keeps_explicit_indices_and_4x_defaults():
    e = _env(wazuh_version="5", alerts_index="wazuh-findings-v5-security*")
    assert e.alerts_index == "wazuh-findings-v5-security*" and e.vuln_index == V5.vuln_index
    for v in ("auto", "4", "4.x"):
        e = _env(wazuh_version=v)
        assert (e.alerts_index, e.vuln_index) == (W.V4.alerts_index, W.V4.vuln_index)
        assert W.schema_for(e) is W.V4


def test_config_rejects_unknown_versions():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        _env(wazuh_version="6")


async def test_detect_prefers_v5_findings_when_there_is_no_api():
    from app.wazuh.detect import detect

    class Ix:
        async def count(self, pattern, query):
            return 83 if pattern == "wazuh-findings-v5-*" else 0

    d = await detect(None, Ix(), "wazuh-findings-v5-*")
    assert (d.major, d.source) == (5, "indices")


async def test_4x_and_5x_environments_run_side_by_side():
    from types import SimpleNamespace

    async def one(v):
        W.bind(SimpleNamespace(wazuh_version=v))
        await asyncio.sleep(0)
        return W.S.RULE_LEVEL, W.S.level_gte(7), W.S.can("logtest")

    v4, v5 = await asyncio.gather(one("4"), one("5"))
    assert v4 == ("rule.level", {"range": {"rule.level": {"gte": 7}}}, True)
    assert v5 == ("occultera_level", {"terms": {"wazuh.rule.level": ["medium", "high", "critical"]}}, False)
    assert W.current() is W.V4
