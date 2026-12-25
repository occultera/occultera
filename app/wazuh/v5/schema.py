# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Where things live in Wazuh 5.x: Wazuh Common Schema (ECS based), checked against 5.0.0-rc2.

See docs/wazuh5-schema.md. Where 5.x has no equivalent the closest field is used: AGENT_IP only exists in the
state indices, DECODER_PARENT is the decoder chain, the 4.x ``data.*`` bag becomes top-level ECS fields, and
vulnerability alerts live in the state index only.

The level is categorical on 5.x (``wazuh.rule.level`` = informational … critical). Occultera keeps numeric
levels: ``RULE_LEVEL`` is ``occultera_level``, a query-time number the 5.x indexer wrapper provides
(``v5/indexer.py``): a finding counts as the top of its severity's band, and level filters select by that number.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from ..schema import LEVEL_BANDS, Schema

LEVEL = "occultera_level"            # numeric level (derived at query time; no dots: those break derived queries)
LEVEL_KEYWORD = "wazuh.rule.level"   # what 5.x stores


Bands = tuple[tuple[int, int, str], ...]
SEVERITIES = tuple(name for _, _, name in LEVEL_BANDS)     # informational … critical
MAX_LEVEL = 15                                             # the level a finding of the top band counts as


def severities_between(gte: int | None = None, lte: int | None = None, bands: Bands = LEVEL_BANDS) -> list[str]:
    """The 5.x severities whose level (the top of the band, at most ``MAX_LEVEL``) is in [gte, lte]:
    ``gte=7`` → medium, high, critical; ``lte=2`` → none. A filter therefore selects exactly the findings whose
    numeric level — what aggregations, sorting and the tools show — satisfies it."""
    return [name for _, hi, name in bands
            if (gte is None or min(hi, MAX_LEVEL) >= int(gte)) and (lte is None or min(hi, MAX_LEVEL) <= int(lte))]


def bands_from(cfg: dict | None) -> Bands:
    """``{"informational": [0, 3], …}`` → bands; they must cover 0–16 in severity order without gaps or overlaps."""
    if not cfg:
        return LEVEL_BANDS
    if set(cfg) != set(SEVERITIES):
        raise ValueError(f"severity_bands needs exactly: {', '.join(SEVERITIES)}")
    out, nxt = [], 0
    for name in SEVERITIES:
        r = cfg[name]
        if not (isinstance(r, (list, tuple)) and len(r) == 2 and all(isinstance(x, int) for x in r)):
            raise ValueError(f"severity_bands.{name} must be [from, to] levels")
        lo, hi = int(r[0]), int(r[1])
        if lo != nxt or hi < lo:
            raise ValueError(f"severity_bands.{name} must start at level {nxt} and not end before it starts "
                             "(the bands cover 0-16 in order, without gaps)")
        out.append((lo, hi, name))
        nxt = hi + 1
    if nxt != 17:
        raise ValueError("severity_bands must end at level 16")
    if out[-1][0] > MAX_LEVEL:
        raise ValueError(f"severity_bands.critical must start at level {MAX_LEVEL} or lower: a finding counts as the "
                         f"top of its band, at most {MAX_LEVEL}, so high and critical would count as the same level")
    return tuple(out)


# Wazuh 5.x fields the AI may also filter and aggregate on (on top of the 4.x vocabulary it uses everywhere):
# what an investigation needs that has no 4.x name (process, event, effective user, file, network …).
QUERY_FIELDS = frozenset({
    "process.name", "process.command_line", "process.executable", "process.pid", "process.working_directory",
    "process.parent.name", "event.action", "event.category", "event.type", "event.outcome", "event.dataset",
    "event.code", "event.module", "user.name", "user.id", "user.domain", "user.effective.name", "user.target.name",
    "source.ip", "source.port", "source.address", "destination.ip", "destination.port", "destination.address",
    "file.path", "file.name", "file.directory", "file.owner", "file.hash.sha256", "host.hostname", "url.original",
    "url.domain", "http.request.method", "http.response.status_code", "network.protocol", "dns.question.name",
    "service.name", "package.name", "wazuh.integration.name", "wazuh.integration.category",
    "wazuh.protocol.location", "wazuh.rule.tags", "wazuh.rule.mitre.technique.id", "wazuh.rule.mitre.tactic.name",
    "wazuh.rule.status",
    # Kubernetes audit / HTTP events (ECS): what a custom 5.x rule on the API server log filters on
    "orchestrator.type", "orchestrator.namespace", "orchestrator.cluster.name", "orchestrator.api_version",
    "orchestrator.resource.type", "orchestrator.resource.name", "orchestrator.resource.parent.type",
    "url.path", "url.query", "user_agent.original", "user.roles", "user.group.name", "source.user.name"})
# whole sub-trees the AI may name on 5.x (any field below them)
QUERY_PREFIXES = ("orchestrator.",)
# shown in the compact events the tools return, under their 5.x names (no 4.x equivalent to translate to)
EVENT_EXTRA = ("process.command_line", "user.effective.name", "user.target.name", "event.category")


# 4.x rule groups → tags of the 5.x ruleset (seen on 5.0.0 GA). Group names in the settings keep working on 5.x.
# Every failed login carries attack.t1110; a successful one has no tag of its own (see login_ok).
GROUP_TAGS = {
    "syscheck": "wazuh-fim", "rootcheck": "wazuh-rootcheck", "sca": "wazuh-sca",
    "vulnerability-detector": "wazuh-vd", "authentication_failed": "attack.t1110",
    "authentication_failures": "attack.t1110",
}
VULN_TAG = GROUP_TAGS["vulnerability-detector"]


@dataclass(frozen=True)
class SchemaV5(Schema):
    bands: Bands = LEVEL_BANDS
    query_fields: frozenset[str] = QUERY_FIELDS
    query_prefixes: tuple[str, ...] = QUERY_PREFIXES
    event_extra: tuple[str, ...] = EVENT_EXTRA

    def severities_between(self, gte: int | None = None, lte: int | None = None) -> list[str]:
        return severities_between(gte, lte, self.bands)

    def severity_of(self, level: int) -> str:
        return next((name for lo, hi, name in self.bands if lo <= int(level) <= hi), self.bands[-1][2])

    def level_of(self, severity: str) -> int | None:
        """The level a finding of ``severity`` counts as: the top of its band (at most ``MAX_LEVEL``)."""
        return next((min(hi, MAX_LEVEL) for _, hi, name in self.bands if name == severity), None)

    def levels(self) -> dict[str, int]:
        return {name: min(hi, MAX_LEVEL) for _, hi, name in self.bands}

    def level_gte(self, n: int) -> dict[str, Any]:
        return {"terms": {LEVEL_KEYWORD: self.severities_between(gte=n)}}

    def level_range(self, gte: int | None = None, lte: int | None = None) -> dict[str, Any]:
        return {"terms": {LEVEL_KEYWORD: self.severities_between(gte, lte)}}

    # ------------------------------------------------------------ what the watch looks for
    def _login(self, outcome: str) -> dict[str, Any]:
        return {"bool": {"filter": [{"term": {"event.category": "authentication"}}, {"term": {self.STATUS: outcome}}]}}

    def login_failed(self) -> dict[str, Any]:
        return self._login("failure")

    def login_ok(self) -> dict[str, Any]:
        return self._login("success")

    def login_user(self) -> str:
        return self.USERNAME              # user.target.name is not filled for a login

    def tags_for(self, groups: Iterable[str]) -> list[str]:
        out: list[str] = []
        for g in groups:
            out += [x for x in (g, GROUP_TAGS.get(g)) if x and x not in out]
        return out

    def urgent(self, n: int) -> dict[str, Any]:
        """Without the vulnerability findings of severity high: they are level 10 on 4.x, below the default
        threshold, but count as 12 here. Critical ones stay in."""
        high = self.level_of("high")
        return {"bool": {"filter": [self.level_gte(n)], "must_not": [
            {"bool": {"filter": [{"term": {self.RULE_GROUPS: VULN_TAG}}, self.level_range(lte=high)]}}]}}

    def routine_scan(self, groups: set[str], level: int) -> bool:
        return VULN_TAG in groups and level <= (self.level_of("high") or 0)

    def spike_floor(self, n: int) -> dict[str, Any]:
        """Failed logins from the network count whatever their level: 5.0 has no frequency rules, so a password
        attack stays at severity low, where 4.x raised a level 10 alert."""
        return {"bool": {"should": [self.level_gte(n), {"bool": {"filter": [
            self.login_failed(), {"exists": {"field": self.SRCIP}}]}}], "minimum_should_match": 1}}

    def for_env(self, env: Any) -> Schema:
        b = bands_from(getattr(env, "severity_bands", None))
        return self if b == self.bands else _with_bands(b)


V5 = SchemaV5(
    version=5, alerts_index="wazuh-findings-v5-*", vuln_index="wazuh-states-vulnerabilities*",
    TS="@timestamp",
    RULE_ID="wazuh.rule.id", RULE_LEVEL=LEVEL, RULE_DESC="wazuh.rule.title",
    RULE_GROUPS="wazuh.rule.tags", MITRE="wazuh.rule.mitre", MITRE_ID="wazuh.rule.mitre.technique.id",
    MITRE_TACTIC="wazuh.rule.mitre.tactic.name", MITRE_NAME="wazuh.rule.mitre.technique.name",
    AGENT_ID="wazuh.agent.id", AGENT_NAME="wazuh.agent.name", AGENT_IP="wazuh.agent.host.ip",
    MANAGER="wazuh.cluster.node", LOCATION="wazuh.protocol.location",
    DECODER="wazuh.integration.name", DECODER_PARENT="wazuh.integration.decoders",
    PROGRAM="process.name", HOSTNAME="host.hostname", FULL_LOG="event.original", DATA="event",
    SRCIP="source.ip", DSTIP="destination.ip", SRCPORT="source.port", DSTPORT="destination.port",
    SRCUSER="user.name", DSTUSER="user.target.name", USER="user", USERNAME="user.name",
    URL="url.original", VERB="http.request.method", PROTOCOL="network.protocol", STATUS="event.outcome",
    ACTION="event.action", EVENT_ID="event.code", SYSTEM_NAME="host.name",
    EXTRA_DATA="message", DATA_DATA="message",
    K8S_OBJECT="orchestrator.resource", K8S_RESOURCE="orchestrator.resource.type",
    K8S_STATUS="http.response.status_code",
    FIM_PATH="file.path", FIM_EVENT="event.action",
    ALERT_CVE="vulnerability.id", ALERT_VULN_ID="vulnerability.id", ALERT_VULN_SEV="vulnerability.severity",
    ALERT_VULN_PKG="package.name",
    # no logtest, no rule deployment, no XML rule replay: those API routes are gone on 5.x
    capabilities=frozenset({"alerts", "vulnerabilities", "agents"}),
)


@lru_cache(maxsize=32)
def _with_bands(bands: Bands) -> SchemaV5:
    return replace(V5, bands=bands)
