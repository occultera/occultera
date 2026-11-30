# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Field vocabularies used by the field policy for the AI (``app/privacy_fields.py``).

Kept in ``app/wazuh`` with the schemas: field paths are named here only (tests/test_layering.py).
"""
from __future__ import annotations

# 4.x names: what Occultera sends to the model on every Wazuh version (5.x data is translated to these)
SENT = ("timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id",
        "rule.mitre.tactic", "rule.mitre.technique", "agent.id", "agent.name", "agent.ip", "manager.name",
        "location", "decoder.name", "decoder.parent", "predecoder.program_name", "predecoder.hostname", "full_log",
        "data.srcip", "data.dstip", "data.srcport", "data.dstport", "data.srcuser", "data.dstuser", "data.user",
        "data.user.username", "data.url", "data.verb", "data.protocol", "data.status", "data.action", "data.id",
        "data.system_name", "data.extra_data", "data.data", "data.objectRef", "data.objectRef.resource",
        "data.responseStatus.code", "syscheck.path", "syscheck.event", "data.vulnerability.cve",
        "data.vulnerability.id", "data.vulnerability.severity", "data.vulnerability.package.name",
        "vulnerability.id", "vulnerability.severity", "vulnerability.detected_at", "package.name", "package.version")

# Wazuh Common Schema field names (the vocabulary of the Wazuh 5.x AI Assistant's field policy)
WCS = ("browser.name", "check.id", "check.name", "check.rationale", "check.remediation", "check.result", "context",
       "correlated_doc_ids", "counter", "destination.ip", "destination.port", "destination.user.name",
       "document.cveMetadata.assignerShortName", "document.cveMetadata.cveId", "document.cveMetadata.state",
       "document.dataType", "document.dataVersion", "document.feed.name", "document.id", "document.metadata.description",
       "document.name", "document.provider", "document.software.alias", "document.software.name",
       "document.software.type", "document.tags", "document.type", "enabled", "event.action", "event.category",
       "event.kind", "event.module", "event.outcome", "execution_id", "file.owner", "finding1", "finding2", "group.id",
       "group.name", "group.users", "hash.sha256", "host.architecture", "host.cpu.cores", "host.cpu.name",
       "host.hostname", "host.memory.total", "host.os.name", "host.os.platform", "host.os.version", "interface.name",
       "interface.state", "interface.type", "is_public", "job_type", "last_checked_at", "local_offset",
       "login.status", "logType", "metric.name", "metric.type", "monitor_id", "monitor_name", "name",
       "network.dhcp", "network.gateway", "network.ip", "network.netmask", "network.transport", "network.type",
       "package.architecture", "package.enabled", "package.hotfix.name", "package.type", "package.vendor",
       "pending_sync_phases", "policy.id", "policy.name", "process.command_line", "process.name", "process.state",
       "queries.id", "queries.name", "queries.query", "queries.query_field_names", "queries.tags",
       "registry.data.type", "registry.hive", "registry.key", "registry.value", "related_doc_ids", "remote_offset",
       "resource", "root", "rule.category", "rule.document.id", "rule.metadata.author", "rule.metadata.date",
       "rule.metadata.modified", "rule.metadata.references", "rule.metadata.title", "rule.queries.value",
       "rule.space", "rule.status", "service.enabled", "service.name", "service.start_type", "service.state",
       "service.sub_state", "service.type", "source.ip", "source.port", "source.user.name", "status", "updated_at",
       "user.groups", "user.name", "user.shell", "user.type", "user.effective.name", "user.target.name",
       "vulnerability.description", "vulnerability.scanner.condition", "vulnerability.score.base",
       "wazuh.agent.config.group.hash.md5", "wazuh.agent.config.group.synced", "wazuh.agent.config.hash.md5",
       "wazuh.agent.disconnected_at", "wazuh.agent.groups", "wazuh.agent.host.architecture", "wazuh.agent.host.os.*",
       "wazuh.agent.host.ip", "wazuh.agent.last_seen", "wazuh.agent.name", "wazuh.agent.registered_at",
       "wazuh.agent.register.ip", "wazuh.agent.status", "wazuh.agent.status_code", "wazuh.agent.version",
       "wazuh.cluster.*", "wazuh.cluster.name", "wazuh.cluster.node", "wazuh.rule.compliance.*",
       "wazuh.rule.description", "wazuh.schema.version", "wazuh.space.name", "message", "event.original",
       "url.original", "file.path")

# structures of Occultera's own that carry identities as keys or items (not as a field of an event)
STRUCT_KEYS = {"agents": "agent.name", "agent": "agent.name", "top_agent": "agent.name", "by_agent": "agent.name",
           "critical_by_agent": "agent.name", "srcips": "data.srcip", "ips": "data.srcip", "ip": "data.srcip",
           "users": "data.srcuser"}
