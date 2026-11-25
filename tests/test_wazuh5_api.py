# SPDX-License-Identifier: AGPL-3.0-only
"""The 5.x server API adapter: health calls in 4.x shape, removed features fail clearly. Shapes from 5.0.0-rc2."""
from types import SimpleNamespace

import pytest

from app.wazuh import schema as W
from app.wazuh.api import WazuhAPIError
from app.wazuh.v5.adapt import adapt
from app.wazuh.v5.api import AGENT_FIELDS, V5WazuhAPI, v4_daemon


def items(*x):
    return {"data": {"affected_items": list(x), "total_affected_items": len(x)}, "error": 0}


class Raw:
    """Answers like the 5.0.0-rc2 lab server."""

    def __init__(self, running="yes"):
        self.calls = []
        self.running = running

    async def get(self, path, **params):
        self.calls.append((path, params))
        if path == "/cluster/local/info":
            return items({"node": "manager", "cluster": "wazuh", "type": "master"})
        if path == "/cluster/manager/status":
            return items({"wazuh-manager-analysisd": {"ready": True, "running": True},
                          "wazuh-manager-remoted": {"ready": True, "running": True},
                          "wazuh-manager-db": {"ready": True, "running": True},
                          "wazuh-manager-modulesd": {"ready": True, "running": False},
                          "wazuh-manager-apid": {"ready": True, "running": True},
                          "wazuh-manager-authd": {"ready": False, "running": False},
                          "ready": True})
        if path == "/cluster/manager/logs":
            return items({"timestamp": "2026-11-25T13:42:20Z", "tag": "wazuh-manager-modulesd", "level": "error",
                          "description": "boom"})
        if path == "/cluster/status":
            return {"data": {"running": self.running}, "error": 0}
        if path == "/cluster/healthcheck":
            return items({"info": {"name": "manager", "type": "master", "version": "5.0.0", "ip": "wazuh.manager"}})
        if path == "/agents":
            return items({"id": "001", "name": "host-01", "status": "active", "version": "v5.0.0"})
        raise WazuhAPIError(f"Wazuh API 404 GET {path}")

    async def info(self):
        return {"api_version": "5.0.0"}


def test_daemon_names_map_to_4x():
    assert v4_daemon("wazuh-manager-analysisd") == "wazuh-analysisd"
    assert v4_daemon("wazuh-manager-db") == "wazuh-db"
    assert v4_daemon("other") == "other"


async def test_health_calls_answer_in_4x_shape():
    raw = Raw()
    api = V5WazuhAPI(raw)
    st = await api.manager_status()
    assert st["wazuh-analysisd"] == "running" and st["wazuh-modulesd"] == "stopped"
    assert "ready" not in st
    required = ["wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-modulesd", "wazuh-apid"]
    assert sorted(k for k in required if st.get(k, "running") != "running") == ["wazuh-modulesd"]
    errs = await api.manager_errors(limit=40)
    assert errs[0]["tag"] == "wazuh-manager-modulesd"
    assert ("/cluster/manager/logs", {"level": "error", "limit": 40, "sort": "-timestamp"}) in raw.calls
    assert sum(1 for c in raw.calls if c[0] == "/cluster/local/info") == 1          # node name is cached
    assert await api.cluster_health() == {"enabled": "yes", "running": "yes", "nodes": {
        "manager": {"type": "master", "version": "5.0.0", "n_active_agents": None}}}
    assert await api.cluster_running()
    a = await api.agents(status="disconnected,never_connected,pending")
    assert a[0]["name"] == "host-01"
    assert raw.calls[-1][1]["select"] == AGENT_FIELDS and "node_name" not in AGENT_FIELDS
    assert (await api.info())["api_version"] == "5.0.0"                            # passthrough


async def test_stopped_cluster():
    assert await V5WazuhAPI(Raw(running="no")).cluster_health() == {"enabled": "yes", "running": "no"}


@pytest.mark.parametrize("call", [
    lambda a: a.rules(["1"]), lambda a: a.logtest("x"), lambda a: a.logtest_replay("x", 2),
    lambda a: a.rule_file_get("x.xml"), lambda a: a.rule_file_put("x.xml", "<x/>"), lambda a: a.rule_file_delete("x"),
])
async def test_removed_features_fail_clearly(call):
    with pytest.raises(WazuhAPIError, match="not available on Wazuh 5.x"):
        await call(V5WazuhAPI(Raw()))


def test_adapt_wraps_both_clients_only_on_5x():
    W.RESOLVED.clear()
    ix, api = object(), Raw()
    four = SimpleNamespace(env=SimpleNamespace(id="a", wazuh_version="4"), ix=ix, api=api)
    adapt(four)
    assert four.ix is ix and four.api is api
    five = SimpleNamespace(env=SimpleNamespace(id="b", wazuh_version="5"), ix=ix, api=api)
    adapt(five)
    adapt(five)
    assert isinstance(five.api, V5WazuhAPI) and five.api.raw is api
    noapi = SimpleNamespace(env=SimpleNamespace(id="c", wazuh_version="5"), ix=ix, api=None)
    adapt(noapi)
    assert noapi.api is None
