# SPDX-License-Identifier: AGPL-3.0-only
"""Configurable 5.x severity bands (severity_bands): validation, thresholds, the adapter, per environment."""
import asyncio
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.wazuh import schema as W
from app.wazuh.v5 import indexer as X
from app.wazuh.v5.schema import LEVEL, V5, bands_from

SHIFTED = {"informational": [0, 4], "low": [5, 7], "medium": [8, 10], "high": [11, 13], "critical": [14, 16]}


def _env(**kw):
    from app.config.core import Environment
    return Environment(id=kw.pop("id", "s"), name="s", indexer={"url": "https://i:9200"}, wazuh_version="5", **kw)


def test_defaults_match_the_documented_mapping():
    assert V5.levels() == W.SEVERITY_LEVELS
    assert bands_from(None) == W.LEVEL_BANDS
    assert W.schema_for(_env()) is V5


@pytest.mark.parametrize("bad", [
    {"low": [0, 16]},                                                                    # names missing
    {**SHIFTED, "low": [6, 7]},                                                          # gap
    {**SHIFTED, "low": [4, 7]},                                                          # overlap
    {**SHIFTED, "critical": [14, 15]},                                                   # does not reach 16
    {**SHIFTED, "high": [13, 11]},                                                       # reversed
    {**SHIFTED, "low": ["five", 7]},                                                     # not levels
])
def test_bad_bands_are_refused(bad):
    with pytest.raises(ValidationError, match="severity_bands"):
        _env(severity_bands=bad)


def test_custom_bands_change_thresholds_and_levels():
    s = W.schema_for(_env(severity_bands=SHIFTED))
    assert s is not V5 and s is W.schema_for(_env(id="other", severity_bands=SHIFTED))   # cached per bands
    assert s.levels() == {"informational": 4, "low": 7, "medium": 10, "high": 13, "critical": 15}
    assert s.level_gte(7) == {"terms": {"wazuh.rule.level": ["low", "medium", "high", "critical"]}}
    assert s.severity_of(8) == "medium" and V5.severity_of(8) == "medium" and s.severity_of(5) == "low"
    assert s.level_range(lte=6) == {"terms": {"wazuh.rule.level": ["informational"]}}      # low counts as 7 here
    assert s.can("alerts") and not s.can("logtest") and s.alerts_index == V5.alerts_index


def test_adapter_uses_the_bound_bands():
    s = W.schema_for(_env(severity_bands=SHIFTED))
    body = {"query": {"range": {LEVEL: {"gte": 11}}}, "sort": [{LEVEL: "desc"}],
            "aggs": {"l": {"max": {"field": LEVEL}}}}
    with W.using(s):
        out = X.request(body)
        hit = X.response({}, {"hits": {"hits": [{"_id": "1", "_source": {"wazuh": {"rule": {"level": "low"}}}}]}})
    assert out["query"] == {"terms": {"wazuh.rule.level": ["high", "critical"]}}
    assert "emit(7L)" in out["derived"][LEVEL]["script"]["source"]                # low = 7 with these bands
    assert "return 13;" in out["sort"][0]["_script"]["script"]["source"]
    assert hit["hits"]["hits"][0]["_source"][LEVEL] == 7
    with W.using(V5):
        assert X.request(body)["query"] == {"terms": {"wazuh.rule.level": ["high", "critical"]}}
        assert "emit(6L)" in X.request(body)["derived"][LEVEL]["script"]["source"]


async def test_two_5x_environments_with_different_bands():
    a, b = _env(id="a"), _env(id="b", severity_bands=SHIFTED)

    async def gte7(env):
        W.bind(env)
        await asyncio.sleep(0)
        return W.S.level_gte(7)["terms"]["wazuh.rule.level"]

    assert await asyncio.gather(gte7(a), gte7(b)) == [["medium", "high", "critical"],
                                                      ["low", "medium", "high", "critical"]]
    W.bind(SimpleNamespace(wazuh_version="4"))
