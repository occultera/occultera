# Wazuh 5.x schema notes

Taken from a discovery run against Wazuh **5.0.0-rc2** (wazuh-docker single-node, indexer = OpenSearch 3.6.0) on
25 Nov 2026: index templates, mappings and 20 recent documents per index family. These notes feed the `V5`
schema in `app/wazuh/v5/schema.py` (a separate adapter; the 4.x path is unchanged). They were written on an RC and re-checked on 5.0.0 GA (next section).

## Checked on 5.0.0 GA (16 Dec 2026)

A discovery run against 5.0.0 GA (Kubernetes, indexer = OpenSearch 3.6.0, 11 agents) confirmed the notes below:

- Index families unchanged: `wazuh-findings-v5-<category>`, `wazuh-events-v5-<category>` (data streams, now
  with an `unclassified` category as well), `wazuh-events-raw-v5`.
- State and content indices end in **`-a`** on GA: `wazuh-states-vulnerabilities-a`,
  `wazuh-states-inventory-*-a`, `wazuh-threatintel-*-a`. Occultera's patterns (`wazuh-states-vulnerabilities*`)
  match them.
- Severities in findings: `informational`, `low`, `medium`, `high` (`critical` when a rule has it).
- `tools/wazuh5_drift.py` against the GA mapping: every required field present; 11 optional ones (`file.*`,
  `process.command_line`, `process.working_directory`, `source.address|port`, `user.effective.name`,
  `user.target.name`) are not in the mapping until the first finding that carries them, because 5.0 creates
  leaf fields from dynamic templates on first use. Not drift.
- `POST /_plugins/_content_manager/logtest/detection` still exists (Approve and deploy uses it); the full pipeline
  test is `POST /_plugins/_content_manager/logtest` (`event` = the raw line, `space`, `integration`, `queue`,
  `location`), used by content packages.

## Indices

| 4.x | 5.x | Notes |
|---|---|---|
| `wazuh-alerts-4.x-*` | `wazuh-findings-v5-<category>*` | Only documents that matched a rule. Data streams (`.ds-…-000001`). |
| (archives) | `wazuh-events-v5-<category>*` | Every decoded event. No `wazuh.rule.*`. Not an alert source. |
| — | `wazuh-events-raw-v5*` | Raw events, `dynamic: strict`. Ignore. |
| `wazuh-states-vulnerabilities-*` | `wazuh-states-vulnerabilities` | **No suffix.** The 4.x pattern with a trailing `-*` does not match it; use `wazuh-states-vulnerabilities*`. |
| — | `wazuh-states-{fim-*,inventory-*,sca,agent-*}` | State indices. They have **no `@timestamp`**, so a sort on it fails. |

Categories (one data stream per category per family): `access-management`, `applications`, `cloud-services`,
`network-activity`, `other`, `security`, `system-activity`, `unclassified`. The alert pattern is therefore
`wazuh-findings-v5-*`.

Mappings are `dynamic: strict_allow_templates`: the template only declares object skeletons, and leaf fields come
from about 2,300 `dynamic_templates`. A category index that never received a document has **no**
`wazuh.rule.*` / `wazuh.agent.*` leaves in its mapping. Queries across `wazuh-findings-v5-*` still work
(unmapped fields simply don't match), but `_mapping`-based field discovery must merge every category instead of
reading the first index.

## Field map (4.x logical name → 5.x)

| 4.x (`Schema` attr) | 5.x | Type / remark |
|---|---|---|
| `timestamp` (TS) | `@timestamp` | `date_nanos` |
| `rule.id` | `wazuh.rule.id` | keyword, **UUID** (e.g. `8784f095-…`), not a number |
| `rule.level` | `wazuh.rule.level` | keyword, **categorical**: `informational`, `low`, `medium`, `high` seen; `critical` expected. Not a number, so `range` does not work: use `terms` on the categories at or above the threshold. |
| `rule.description` | `wazuh.rule.title` | `wazuh.rule.description` exists in the template but was empty in every sample. Titles carry the instance value (`Sudo command executed - root`). |
| `rule.groups` | `wazuh.rule.tags` | Tags mix the severity, the source (`auditd`, `wazuh-fim`, `linux`), and `attack.*` entries. There is no separate group list. |
| `rule.mitre.id` | `wazuh.rule.mitre.technique.id` (+ `subtechnique.id`) | Arrays |
| `rule.mitre.tactic` | `wazuh.rule.mitre.tactic.name` | `tactic.id` (`TA0004`) is available as well |
| `rule.pci_dss`, `rule.gdpr`, … | `wazuh.rule.compliance.<framework>` | New frameworks: `iso_27001`, `nis2`, `cmmc`, `fedramp`, `nist_800_171` |
| `agent.id` | `wazuh.agent.id` | `"001"` |
| `agent.name` | `wazuh.agent.name` | |
| `agent.ip` | — | Not in findings. The states indices have `wazuh.agent.host.ip`. |
| `manager.name` | `wazuh.cluster.node` | `wazuh.cluster.name` holds the cluster |
| `location` | `wazuh.protocol.location` | e.g. `journald` |
| `decoder.name` | `wazuh.integration.name` | `system-auth`, `linux`, `wazuh-fim`; `wazuh.integration.decoders` lists the chain |
| `decoder.parent` | — | Closest field: the first entry of `wazuh.integration.decoders` |
| `predecoder.program_name` | `process.name` | |
| `predecoder.hostname` | `host.hostname` | |
| `full_log` | `event.original` | `message` holds the body without the syslog header |
| `data.srcip` | `source.ip` | type `ip`. Also `source.address`, `source.port` |
| `data.dstip` | `destination.ip` | type `ip` |
| `data.srcport` / `data.dstport` | `source.port` / `destination.port` | |
| `data.srcuser` | `user.name` | |
| `data.dstuser` | `user.target.name` / `user.effective.name` | sudo: `user.effective.name` is the target |
| `data.action` | `event.action` | e.g. `sudo`, `logged-in`, `modified` |
| `data.status` | `event.outcome` | `success` / `failure` |
| `syscheck.path` | `file.path` | |
| `syscheck.event` | `event.action` | `modified`, `accessed`, … (`event.changed_fields` lists what changed) |
| `data.vulnerability.*` (alerts) | — | 5.x has no vulnerability alerts in findings; use the state index |
| `vulnerability.*`, `package.*` (state) | unchanged | Agent is `wazuh.agent.*` |

New in 5.x with no 4.x equivalent: `wazuh.integration.category`, `wazuh.rule.status` (`stable` /
`experimental`), `wazuh.space.name`, `event.index` + `event.doc_id` (the source event in `wazuh-events-v5-*`),
`wazuh.event.id`, `rule.name` (an ECS field filled by some decoders: **not** the Wazuh rule).

## What the watch looks for (5.0.0 GA)

Findings carry no 4.x rule groups. `app/wazuh/v5/schema.py` maps them:

| 4.x | 5.x |
|---|---|
| `authentication_failed`, `authentication_failures` | `event.category: authentication` and `event.outcome: failure` (tag `attack.t1110`) |
| `authentication_success` | `event.category: authentication` and `event.outcome: success`; the account is `user.name` |
| `syscheck`, `rootcheck`, `sca`, `vulnerability-detector` | tags `wazuh-fim`, `wazuh-rootcheck`, `wazuh-sca`, `wazuh-vd` |
| `active_response` | not in the findings: data stream `wazuh-active-responses*` (not read yet) |

SCA results: `wazuh-states-sca*`, one document per check and agent, `check.result` (compared without case). The GA
templates set one primary shard per index.

## Severity

There is no numeric level in 5.x. To keep thresholds working, each severity stands for a band of 4.x-style
levels: informational 0-3, low 4-6, medium 7-9, high 10-12, critical 13-16, configurable per environment with
`severity_bands`. A finding counts as the top of its band (at most 15: 3/6/9/12/15 by default), and level
filters select by that number, so `rule.level >= 7` is medium, high and critical, `rule.level <= 2` matches
nothing, and a filter agrees with the levels that aggregations and the tools show. Sample distribution
(20 newest findings): low 11, high 4, medium 3, informational 2.

## Wazuh API (5.0.0-rc2)

- `POST /security/user/authenticate` (basic auth → JWT) is unchanged. `?raw=true` is accepted.
- Version detection: `GET /` returns `{"api_version": "5.0.0", "revision": "rc2", …}`.
- Present (200 with a readonly token): `/`, `/agents`, `/agents/summary/status`, `/overview/agents`,
  `/cluster/status`, `/cluster/local/info`, `/mitre/techniques`, `/security/users/me`.
- Gone (404, also without a token): `/manager/info`, `/manager/status`, `/manager/version/check`, `/rules`,
  `/decoders`, `/logtest`, `/syscollector/{agent}/*`, `/vulnerability/{agent}`, `/sca/{agent}`, `/server/*`,
  `/tasks/status`. Inventory, vulnerabilities and SCA come only from the `wazuh-states-*` indices. As a
  consequence: `logtest=False`, `rule_deploy=False`, and `detect.py` cannot rely on `/manager/info`.
- The API rate-limits quickly (429 after about 20 requests a minute without a token).

## Normalisation (how 4.x-shaped code reads 5.x)

- The 5.x schema names the level `occultera_level`: a number (`SEVERITY_LEVELS`) that `app/wazuh/v5/indexer.py`
  provides. Only environments bound to 5.x get this wrapper; 4.x environments keep the plain indexer.
- Aggregations on the level use an OpenSearch derived field (painless over `_source`). Tested on 3.6.0:
  `max` and `terms` work across `wazuh-findings-v5-*`. Queries on a derived field return no hits across the
  pattern, and a dotted derived name (`occultera.level`) does not query even on one index. Sorting on a
  derived field is refused.
- So level filters (`range`/`term`/`terms`/`exists`, and `rule.level:…` in query text) become `terms` on the
  `wazuh.rule.level` keyword, and a sort on the level becomes a script sort on the keyword. Unsupported
  level syntax in query text is refused (fail closed).
- Returned documents get `occultera_level`; level buckets get int keys (the derived field answers `12.0`).
- What the AI reads uses 4.x names: tool events (`_compact_event`), `aggregate_alerts` field names and the
  collector's samples (`schema.to_logical_doc`, which returns the same object on 4.x).
- The server API goes through `app/wazuh/v5/api.py`: daemon status and manager logs come from
  `/cluster/{node}/status|logs`, with daemons renamed `wazuh-manager-<x>` → `wazuh-<x>` so
  `required_daemons` keeps its meaning; `/agents` is called without `node_name`; `/cluster/status`
  (`running` only) counts as enabled. Rules, logtest and rule files raise a clear error.
- Capabilities: 5.x has no `logtest`, `rule_deploy` or `rule_simulate`. Rule deployment is off
  (`deploy_ready`), the what-if button and endpoint are hidden or refused (409), and the AI does not get
  the `logtest`, `rule_info`, `validate_rule_xml` and `simulate_rule` tools.

## Custom rules and logtest (indexer Content Manager)

Rule deployment and logtest did not disappear in 5.x: they moved from the server API to the indexer plugin
`wazuh-indexer-content-manager` (`/_plugins/_content_manager/…`). Tried end to end in the lab on 29 Nov 2026:
a custom rule went through draft → test → custom and produced a high finding in `wazuh-findings-v5-*`.

Rules are Sigma-style documents (`metadata`, `logsource`, `detection`, `level` as a severity name, `mitre`,
`status`) in `wazuh-threatintel-rules-a`, each tied to an integration (`logsource.product` = integration
title). Content lives in spaces: `standard` (Wazuh's ruleset), `draft`, `test`, `custom`.

| Step | Call | Notes |
|---|---|---|
| integration | `POST …/integrations` `{"resource": {metadata, category, enabled}}` | lands in draft; a `detector` block is not stored |
| rule | `POST …/rules` `{"integration": id, "resource": {…}}` | lands in draft; title must be unique |
| update / delete | `PUT` / `DELETE …/rules/{id}`, `…/integrations/{id}` | draft only |
| preview | `GET …/promote?space=draft` → `{"changes": {…}}` | |
| promote | `POST …/promote` `{"space": "draft", "changes": …}` | draft → test, then `space: test` → custom (live) |
| logtest | `POST …/logtest/detection` `{"space": "test", "integration": id, "input": <event>}` | not in draft; returns matched rules and conditions |

Pitfalls (5.0.0-rc2):

- **Promote hides failures.** It answers "Promotion completed successfully" while the Security Analytics sync
  failed (only a WARN `Failed to sync integrations … Log Type … cannot be updated` in the indexer log).
  Check the result after every step.
- **No detector for custom integrations.** Content in the custom space is indexed into Security Analytics but
  no detector is created (standard integrations get one each). Create it with
  `POST _plugins/_security_analytics/detectors`: `detector_type` = integration title, the seven
  `wazuh-events-v5-*` indices, `custom_rules: [{"id": <content document id>}]`, interval 2 minutes,
  `triggers: []`. Findings then go to `wazuh-findings-v5-*` like the standard ones. The Content Manager does
  not manage this detector: update or remove it when the rule changes.
- **An integration already in test/custom cannot be changed** (`Log Type … cannot be updated`): adding or
  removing a rule of an existing integration fails the promote and leaves orphans. Occultera therefore gives
  every rule an integration and a detector of its own (`occultera-custom-<draft id>`), added and removed
  together with it. Updating the rule alone works.
- **A removal is promoted in two rounds** (the rules, then the integration): repeat the promote until the
  preview is empty.
- **An update gives the rule a new Security Analytics id**: findings before and after an update carry
  different `wazuh.rule.id` values.
- **Three ids per rule.** The content document id (`document.id`) is what the API, logtest and the detector
  request take; each space has its own Security Analytics rule `_id`, and a finding's `wazuh.rule.id` is the
  custom-space one. Map them through `_plugins/_security_analytics/rules/_search?pre_packaged=false`
  (`document.id`, `metadata.space`).
- **Tags must be dotted** (`attack.t1552.001`); a tag without a dot crashes rule indexing
  (`SigmaRuleTag.fromStr`). The level and the integration title are added as tags by the system.
- The manager engine reports the custom space `disabled_by_policy` (custom policy has no `root_decoder`); that
  concerns custom decoders, not detection rules.
- Deployment user (`rule_deploy.username` on 5.x is an **indexer** user). The plugin runs part of its work with
  the caller's permissions, so the role needs more than the REST actions:
  cluster `cluster:admin/content_manager/*`, `cluster:monitor/content_manager/*`,
  `cluster:admin/opensearch/securityanalytics/*`, `cluster_composite_ops`, `indices:data/read/scroll*`;
  on `wazuh-threatintel-*` and `.opensearch-sap-*` read, crud, create_index, mapping put, refresh;
  read on `wazuh-events-v5-*` (Security Analytics refuses a detector whose user cannot read its sources).
  With crud on `wazuh-threatintel-*` this user could also write the standard ruleset directly — keep its
  password as safe as the admin one.

## Schema drift (checking a new Wazuh 5 release)

`app/wazuh/v5/reference_fields.json` lists the fields Occultera reads that the reference release (5.0.0-rc2)
maps: 41 in the findings indices, 9 in the vulnerability state indices. `app/wazuh/drift.py` checks a live indexer
against it with `_mapping/field` (the named fields only; objects such as `wazuh.rule.mitre` through `wazuh.rule.mitre.*`):

- the connection test shows a **Wazuh 5 fields** step (fails when a required field is gone: `@timestamp`,
  `wazuh.rule.id|level|title`, `wazuh.agent.id|name`; the vulnerability id, severity, package and agent);
- the daily report raises `schema_drift` (critical or warning) with each missing field and the closest field with the
  same last name part, e.g. `wazuh.rule.title → wazuh.rule.name?`.

When a new Wazuh 5 release is out: run the discovery script against it, then

```sh
python tools/wazuh5_drift.py fixtures/wazuh5/<date>                 # what changed; exit 1 on drift
# fix the field map in app/wazuh/v5/schema.py, then make the new release the reference:
python tools/wazuh5_drift.py fixtures/wazuh5/<date> --write-reference --release 5.0.0
```

`tests/test_schema_drift.py` keeps the reference in step with the schema: a field added to `SchemaV5` without
regenerating the reference fails the tests.
