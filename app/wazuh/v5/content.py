# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x custom rules through the indexer Content Manager (``/_plugins/_content_manager``).

Content moves draft → test → custom (live). Behaviour of 5.0.0-rc2 this client works around
(docs/wazuh5-schema.md, "Custom rules and logtest"):

* a promote answers "completed successfully" even when the Security Analytics sync failed, so every step is
  checked against the indices afterwards (``has_rule``, ``sa_rule_id``);
* no detector is created for custom-space integrations: ``sync_detector`` creates or updates it with the
  Security Analytics API (it takes content document ids) and deletes it when no rule is left — before the
  promote that would empty it, which the plugin refuses;
* each space has its own Security Analytics rule ``_id``; a finding's ``wazuh.rule.id`` is the custom one;
* a promote that *changes* an integration already in test/custom fails (``Log Type … cannot be updated``), so
  every rule gets an integration (and a detector) of its own, added and removed together with it;
* a promote applies a removal in two rounds (the rules, then the integration): ``promote`` repeats it.
"""
from __future__ import annotations

import re
from typing import Any

from .sigma import INTEGRATION

CM = "/_plugins/_content_manager"
SA = "/_plugins/_security_analytics"
RULES_INDEX = "wazuh-threatintel-rules-a"
INTEGRATIONS_INDEX = "wazuh-threatintel-integrations-a"
EVENT_INDICES = ["wazuh-events-v5-access-management", "wazuh-events-v5-applications", "wazuh-events-v5-cloud-services",
                 "wazuh-events-v5-network-activity", "wazuh-events-v5-other", "wazuh-events-v5-security",
                 "wazuh-events-v5-system-activity"]
DETECTOR_INTERVAL = 2      # minutes, as the standard detectors
PROMOTE_ROUNDS = 4
SA_RULES_MAX = 1000         # custom rules listed per lookup (3 copies per Occultera rule)


def integration_title(kid: str) -> str:
    """The integration (and Security Analytics log type and detector) of one rule draft."""
    return f"{INTEGRATION}-" + re.sub(r"[^a-z0-9-]+", "-", kid.lower()).strip("-")[:60]


class ContentError(RuntimeError):
    pass


class ContentManager:
    """Thin client over an ``Indexer`` (``request``/``search``) logged in as the deployment user."""

    def __init__(self, ix: Any, integration: str = INTEGRATION):
        self.ix = ix
        self.integration_title = integration
        self.own: set[str] = set()     # content ids this client wrote or deploys (its integration, its rule)

    def claim(self, *ids: str | None) -> None:
        """Mark content ids as this deployment's own: only they are ever promoted."""
        self.own.update(str(i) for i in ids if i)

    async def _cm(self, method: str, path: str, body: Any = None, params: dict | None = None) -> Any:
        r = await self.ix.request(method, CM + path, body, params=params)
        if isinstance(r, dict) and isinstance(r.get("status"), int) and r["status"] >= 400:
            raise ContentError(f"content manager {method} {path}: {r.get('message')}")
        return r

    # ------------------------------------------------------------ lookups (checked, never trusted from a reply)
    async def _ids(self, index: str, query: dict) -> list[tuple[str, str]]:
        r = await self.ix.search(index, {"size": 50, "query": query, "_source": ["document.id", "space.name"]})
        return [((h["_source"].get("document") or {}).get("id", ""), (h["_source"].get("space") or {}).get("name", ""))
                for h in r["hits"]["hits"]]

    async def integration_id(self) -> str | None:
        hits = await self._ids(INTEGRATIONS_INDEX, {"bool": {"filter": [
            {"term": {"space.name": "draft"}}, {"term": {"document.metadata.title": self.integration_title}}]}})
        return hits[0][0] if hits else None

    async def has_integration(self, space: str) -> bool:
        hits = await self._ids(INTEGRATIONS_INDEX, {"bool": {"filter": [
            {"term": {"space.name": space}}, {"term": {"document.metadata.title": self.integration_title}}]}})
        return bool(hits)

    async def has_rule(self, rule_id: str, space: str) -> bool:
        hits = await self._ids(RULES_INDEX, {"bool": {"filter": [
            {"term": {"document.id": rule_id}}, {"term": {"space.name": space}}]}})
        return bool(hits)

    async def rules_in(self, space: str) -> list[str]:
        """Content ids of this integration's rules in ``space`` (from the integration document)."""
        r = await self.ix.search(INTEGRATIONS_INDEX, {"size": 1, "query": {"bool": {"filter": [
            {"term": {"space.name": space}}, {"term": {"document.metadata.title": self.integration_title}}]}},
            "_source": ["document.rules"]})
        hits = r["hits"]["hits"]
        return list((hits[0]["_source"].get("document") or {}).get("rules") or []) if hits else []

    async def sa_rule_id(self, rule_id: str, space: str) -> str | None:
        """The Security Analytics ``_id`` of a content rule in a space (what findings carry as wazuh.rule.id).

        Each space has its own copy; the space is the top-level ``space`` of the Security Analytics document and
        must match exactly (a copy of another space must never be taken for the live one). Query filters do not
        work on this API, so the custom rules are listed (up to ``SA_RULES_MAX``, three copies per rule) and
        matched here."""
        r = await self.ix.request("POST", SA + "/rules/_search", {"size": SA_RULES_MAX, "query": {"match_all": {}}},
                                  params={"pre_packaged": "false"})
        for h in (r or {}).get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            doc: dict = s["document"] if isinstance(s.get("document"), dict) else {}
            if doc.get("id") == rule_id and s.get("space") == space:
                return str(h["_id"])
        return None

    # ------------------------------------------------------------ writes (all in the draft space)
    async def ensure_integration(self) -> str:
        iid = await self.integration_id()
        if iid:
            self.claim(iid)
            return iid
        r = await self._cm("POST", "/integrations", {"resource": {
            "metadata": {"title": self.integration_title, "author": "Occultera", "references": [], "documentation": "",
                         "description": "Custom detection rules approved in Occultera"},
            "category": "system-activity", "enabled": True}})
        self.claim(str(r["message"]))
        return str(r["message"])

    async def create_rule(self, integration: str, resource: dict) -> str:
        r = await self._cm("POST", "/rules", {"integration": integration, "resource": resource})
        self.claim(str(r["message"]))
        return str(r["message"])

    async def update_rule(self, rule_id: str, integration: str, resource: dict) -> None:
        await self._cm("PUT", f"/rules/{rule_id}", {"integration": integration, "resource": resource})

    async def delete_rule(self, rule_id: str) -> None:
        await self._cm("DELETE", f"/rules/{rule_id}")

    async def delete_integration(self) -> None:
        iid = await self.integration_id()
        if iid:
            await self._cm("DELETE", f"/integrations/{iid}")

    # ------------------------------------------------------------ promote and test
    async def _own_ids(self) -> set[str]:
        """This integration's ids in every space, the rules listed in it, and what was claimed."""
        ids = set(self.own)
        r = await self.ix.search(INTEGRATIONS_INDEX, {"size": 10, "query": {"bool": {"filter": [
            {"term": {"document.metadata.title": self.integration_title}}]}}, "_source": ["document.id", "document.rules"]})
        for h in r["hits"]["hits"]:
            doc = h["_source"].get("document") or {}
            ids.add(str(doc.get("id") or ""))
            ids.update(str(x) for x in doc.get("rules") or [])
        ids.discard("")
        return ids

    @staticmethod
    def _split(changes: dict, own: set[str]) -> tuple[dict, list[str]]:
        mine = {k: [c for c in (v or []) if str(c.get("id")) in own] for k, v in changes.items()}
        foreign = [f"{k[:-1] if k.endswith('s') else k} {c.get('id')} ({c.get('operation', '?')})"
                   for k, v in changes.items() for c in (v or []) if str(c.get("id")) not in own]
        return mine, foreign

    async def foreign_pending(self, spaces: tuple[str, ...] = ("draft", "test")) -> list[str]:
        """Pending changes in ``spaces`` that are not this deployment's (someone else's draft in the Dashboard,
        another Occultera environment on the same indexer). A promote must never carry them live."""
        own = await self._own_ids()
        out = []
        for sp in spaces:
            prev = await self._cm("GET", "/promote", params={"space": sp})
            out += [f"{sp}: {x}" for x in self._split((prev or {}).get("changes") or {}, own)[1]]
        return out

    async def promote(self, space: str) -> int:
        """Promote this deployment's own changes in ``space`` to the next one until none is left; returns the
        rounds needed. Changes of other content are left where they are (never sent with the promote)."""
        for n in range(PROMOTE_ROUNDS):
            prev = await self._cm("GET", "/promote", params={"space": space})
            mine, _ = self._split((prev or {}).get("changes") or {}, await self._own_ids())
            if not any(mine.values()):
                return n
            await self._cm("POST", "/promote", {"space": space, "changes": mine})
        raise ContentError(f"promote of the {space} space still has changes after {PROMOTE_ROUNDS} rounds")

    async def logtest(self, integration: str, event: dict, space: str = "test") -> dict:
        r = await self._cm("POST", "/logtest/detection", {"space": space, "integration": integration, "input": event})
        m = (r or {}).get("message") or {}
        if not isinstance(m, dict):
            raise ContentError(f"logtest: {m}")
        return {"matched": [x.get("rule", {}).get("id") for x in m.get("matches") or []],
                "conditions": [c for x in m.get("matches") or [] for c in x.get("matched_conditions") or []]}

    # ------------------------------------------------------------ detector (not created by RC2 for custom content)
    async def detector(self) -> tuple[str, dict] | None:
        r = await self.ix.request("POST", SA + "/detectors/_search", {"size": 200, "query": {"match_all": {}}})
        for h in (r or {}).get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            if s.get("name") == self.integration_title:
                return str(h["_id"]), s
        return None

    def _detector_body(self, rule_ids: list[str]) -> dict:
        return {"name": self.integration_title, "detector_type": self.integration_title, "enabled": True,
                "schedule": {"period": {"interval": DETECTOR_INTERVAL, "unit": "MINUTES"}},
                "inputs": [{"detector_input": {
                    "description": "Occultera custom rules (created by Occultera: Wazuh 5.0 does not create detectors "
                                   "for custom-space integrations)",
                    "indices": EVENT_INDICES, "custom_rules": [{"id": i} for i in rule_ids],
                    "pre_packaged_rules": []}}],
                "threat_intel_enabled": False, "triggers": []}

    async def sync_detector(self, rule_ids: list[str]) -> str | None:
        """Make the detector run exactly ``rule_ids`` (custom-space content ids); delete it when empty."""
        cur = await self.detector()
        if not rule_ids:
            if cur:
                await self.ix.request("DELETE", f"{SA}/detectors/{cur[0]}")
            return None
        body = self._detector_body(rule_ids)
        if cur:
            have = [c.get("id") for c in cur[1]["inputs"][0]["detector_input"].get("custom_rules") or []]
            if sorted(have) == sorted(rule_ids) and cur[1].get("enabled"):
                return cur[0]
            await self.ix.request("PUT", f"{SA}/detectors/{cur[0]}", body)
            return cur[0]
        r = await self.ix.request("POST", f"{SA}/detectors", body)
        return str(r["_id"])

    async def detectors_running(self, rule_id: str) -> list[str]:
        """Names of the enabled detectors (any integration) that run custom rule ``rule_id``."""
        r = await self.ix.request("POST", SA + "/detectors/_search", {"size": 200, "query": {"match_all": {}}})
        out = []
        for h in (r or {}).get("hits", {}).get("hits", []):
            s = h.get("_source") or {}
            ids = [c.get("id") for i in s.get("inputs") or [] for c in (i.get("detector_input") or {}).get("custom_rules") or []]
            if s.get("enabled") and rule_id in ids:
                out.append(str(s.get("name") or h.get("_id")))
        return out

    async def rule_doc(self, rule_id: str, space: str) -> dict | None:
        r = await self.ix.search(RULES_INDEX, {"size": 1, "query": {"bool": {"filter": [
            {"term": {"document.id": rule_id}}, {"term": {"space.name": space}}]}}})
        hits = r["hits"]["hits"]
        return (hits[0]["_source"].get("document") or {}) if hits else None

    async def detector_rules(self) -> list[str]:
        cur = await self.detector()
        if not cur or not cur[1].get("enabled"):
            return []
        return [c.get("id") for c in cur[1]["inputs"][0]["detector_input"].get("custom_rules") or []]
