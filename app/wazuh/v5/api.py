# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The Wazuh server API as Occultera's 4.x-shaped code expects it, on a Wazuh 5.x environment.

Checked against 5.0.0-rc2 (docs/wazuh5-schema.md):

* daemon status and manager logs moved under the cluster node (``/cluster/{node}/status|logs``); daemons are
  named ``wazuh-manager-<x>`` and answer ``{"running": bool}``. They come back as the 4.x
  ``{"wazuh-<x>": "running"|"stopped"}`` so ``required_daemons`` keeps its meaning;
* ``/agents`` no longer accepts ``node_name`` in ``select``;
* ``/cluster/status`` answers ``running`` only (the cluster is always on);
* rules, decoders, logtest and rule files are gone: those calls raise ``WazuhAPIError`` with a clear message
  (the 5.x schema has no ``logtest``/``rule_deploy`` capability, so the UI does not offer them).
"""
from __future__ import annotations

from typing import Any

from ..api import WazuhAPIError

AGENT_FIELDS = "id,name,ip,status,version,lastKeepAlive,os.name,os.version,group"


def v4_daemon(name: str) -> str:
    """``wazuh-manager-analysisd`` → ``wazuh-analysisd``, ``wazuh-manager-db`` → ``wazuh-db``."""
    return "wazuh-" + name[len("wazuh-manager-"):] if name.startswith("wazuh-manager-") else name


def _gone(what: str) -> WazuhAPIError:
    return WazuhAPIError(f"{what} is not available on Wazuh 5.x (the server API no longer offers it)")


class V5WazuhAPI:
    def __init__(self, raw: Any):
        self.raw = raw
        self._node: str | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw, name)

    async def _local_node(self) -> str:
        if not self._node:
            items = (await self.raw.get("/cluster/local/info"))["data"]["affected_items"]
            self._node = str(items[0]["node"])
        return self._node

    # ------------------------------------------------------------ health
    async def manager_status(self) -> dict:
        node = await self._local_node()
        st = (await self.raw.get(f"/cluster/{node}/status"))["data"]["affected_items"][0]
        return {v4_daemon(k): ("running" if v.get("running") else "stopped")
                for k, v in st.items() if isinstance(v, dict)}

    async def manager_errors(self, limit: int = 30) -> list[dict]:
        node = await self._local_node()
        r = await self.raw.get(f"/cluster/{node}/logs", level="error", limit=limit, sort="-timestamp")
        return r["data"]["affected_items"]

    async def cluster_health(self) -> dict | None:
        try:
            st = (await self.raw.get("/cluster/status"))["data"]
        except WazuhAPIError:
            return None
        if st.get("running") != "yes":
            return {"enabled": "yes", "running": st.get("running")}
        hc = (await self.raw.get("/cluster/healthcheck"))["data"]["affected_items"]
        nodes = {}
        for n in hc:
            info = n.get("info", {})
            nodes[info.get("name")] = {"type": info.get("type"), "version": info.get("version"),
                                       "n_active_agents": info.get("n_active_agents")}
        return {"enabled": "yes", "running": "yes", "nodes": nodes}

    async def cluster_running(self) -> bool:
        try:
            return (await self.raw.get("/cluster/status"))["data"].get("running") == "yes"
        except WazuhAPIError:
            return False

    async def agents(self, status: str | None = None, search: str | None = None, limit: int = 100) -> list[dict]:
        r = await self.raw.get("/agents", status=status, search=search, limit=limit, select=AGENT_FIELDS)
        return r["data"]["affected_items"]

    # ------------------------------------------------------------ gone on 5.x
    async def rules(self, rule_ids: list[str]) -> list[dict]:
        raise _gone("rule lookup (/rules)")

    async def logtest(self, *a: Any, **kw: Any) -> dict:
        raise _gone("logtest")

    async def logtest_replay(self, *a: Any, **kw: Any) -> list[dict]:
        raise _gone("logtest")

    async def rule_file_get(self, name: str) -> str | None:
        raise _gone("rule files")

    async def rule_file_put(self, name: str, content: str) -> dict:
        raise _gone("rule files")

    async def rule_file_delete(self, name: str) -> None:
        raise _gone("rule files")
