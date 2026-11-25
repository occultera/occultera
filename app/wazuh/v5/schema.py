# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Where things live in Wazuh 5.x: Wazuh Common Schema (ECS based), checked against 5.0.0-rc2.

See docs/wazuh5-schema.md. Where 5.x has no equivalent the closest field is used: AGENT_IP only exists in the
state indices, DECODER_PARENT is the decoder chain, the 4.x ``data.*`` bag becomes top-level ECS fields, and
vulnerability alerts live in the state index only.

The level is categorical on 5.x (``wazuh.rule.level`` = informational … critical). Occultera keeps numeric
levels: ``RULE_LEVEL`` is ``occultera_level``, a query-time number the 5.x indexer wrapper provides
(``v5/indexer.py``), and a threshold selects the severities whose band in ``LEVEL_BANDS`` overlaps it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..schema import LEVEL_BANDS, Schema

LEVEL = "occultera_level"            # numeric level (derived at query time; no dots: those break derived queries)
LEVEL_KEYWORD = "wazuh.rule.level"   # what 5.x stores


def severities_between(gte: int | None = None, lte: int | None = None) -> list[str]:
    """The 5.x severities whose level band overlaps [gte, lte]: ``gte=7`` → medium, high, critical."""
    return [name for lo, hi, name in LEVEL_BANDS
            if (gte is None or hi >= int(gte)) and (lte is None or lo <= int(lte))]


@dataclass(frozen=True)
class SchemaV5(Schema):
    def level_gte(self, n: int) -> dict[str, Any]:
        return {"terms": {LEVEL_KEYWORD: severities_between(gte=n)}}

    def level_range(self, gte: int | None = None, lte: int | None = None) -> dict[str, Any]:
        return {"terms": {LEVEL_KEYWORD: severities_between(gte, lte)}}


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
