# Wazuh 5

**For:** anyone running Wazuh who plans to move to 5.x. **Status:** **supported since Occultera 1.0**, checked
against Wazuh **5.0.0 GA** (December 2026) on a Kubernetes installation running next to its 4.x predecessor, after
being built on the 5.0.0 release candidates. Wazuh 4.x stays fully supported; 4.x and 5.x environments run side by
side in one installation.

> Setup: [`docs/wazuh5-setup.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-setup.md). Your own
> decoders and rules: [`docs/wazuh5-content-packages.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-content-packages.md).
> Technical details and what the GA check found:
> [`docs/wazuh5-schema.md`](https://github.com/occultera/occultera/blob/main/docs/wazuh5-schema.md).

## What changes in Wazuh 5.0

| | Wazuh 4.x | Wazuh 5.0 | What it means for Occultera |
|---|---|---|---|
| Alerts | `wazuh-alerts-4.x-*` | events in `wazuh-events-v5-*`, detections in `wazuh-findings-v5-*`, state in `wazuh-states-*` | collection, the watch and the MCP tools read new indices |
| Field names | `rule.level`, `rule.description`, `agent.name`, `data.srcip` | Wazuh Common Schema: `wazuh.rule.level`, `wazuh.rule.title`, `wazuh.agent.name`, `source.ip` | every query goes through a field map |
| Severity | a number, 0–16 | informational, low, medium, high, critical | thresholds and charts use categories |
| Detection | XML rules on the manager | Sigma-style rules run by Security Analytics detectors in the indexer | rule drafts are Sigma-style YAML, deployed through the indexer Content Manager |
| Custom XML rules | yes | not migrated automatically | see the migration tool below |
| Rule test | `wazuh-logtest`, API `/logtest` | indexer Content Manager (`/_plugins/_content_manager/logtest`) | two-way logtest on both: Occultera replays real events before a rule goes live |
| Rule ID | a number (5710) | a UUID (custom rules: a Security Analytics id per space) | the Noisy rules page and the knowledge base key on rule ID and title |
| Manager paths | `/var/ossec`, `ossec.conf` | `/var/wazuh-manager`, `wazuh-manager.conf` | promotion scripts |
| Indexer | OpenSearch 2.x | OpenSearch 3.x | queries are tested on both |

## Status (29 November 2026)

| Part | Status | Where |
|---|---|---|
| Schema layer between Occultera and Wazuh (4.x queries unchanged, golden report) | ✅ released | 0.18.0 |
| One query vocabulary: the AI and MCP clients use 4.x field names, translated per version | ✅ released | 0.18.0 |
| Rule migration tool, 4.x XML → Sigma (preview, field names from the 5.0 release candidates) | 🚧 preview | 0.18.0 |
| 5.x schema: findings / events / states, categorical severity, rule UUIDs; `wazuh_version: auto` per environment | 🧪 test mode | 0.19.0 |
| Tool results normalised to 4.x names on 5.x; 5.x investigation fields queryable | 🧪 test mode | 0.19.0 |
| Configurable severity bands | 🧪 test mode | 0.19.0 |
| Sigma-style rule drafts and one-click deployment on 5.x (draft → test → logtest → live) | 🧪 test mode | 0.19.0 |
| 4.x / 5.x test matrix with masked 5.0 lab data | ✅ | 0.19.0 |
| Demo with a 4.x and a 5.0 source side by side, including one-click rule deployment (`WDT_DEMO=true`) | ✅ | 0.19.0 |
| **Wazuh 5.x full support** | ⬜ **Occultera 1.0**, after Wazuh 5.0 is generally available | |

## How it works

1. **Version per environment.** `wazuh_version: auto` (the default) detects 4.x or 5.x for each environment at
   start-up and in the connection test; `4` or `5` pins it. A 4.x and a 5.x environment run side by side.
2. **One vocabulary for the AI.** Reports, the watch, the dashboard and the MCP tools show 4.x field names on both
   versions. On 5.x the AI may also query the fields that have no 4.x name (`process.command_line`,
   `event.action`, `user.effective.name` …). The 5.x log text is not full-text indexed, so a search names a field.
3. **Severity mapping.** Wazuh publishes no mapping between 4.x levels and 5.x severities. Occultera's default,
   configurable per environment with `severity_bands`; a finding counts as the top of its band:

   | 4.x level | 5.x severity |
   |---|---|
   | 0–3 | informational |
   | 4–6 | low |
   | 7–9 | medium |
   | 10–12 | high |
   | 13–16 | critical |

4. **Rule drafts on 5.x.** The AI drafts Sigma-style YAML rules with test queries that select real events. "Approve
   and deploy" creates the rule in the Content Manager's draft space, promotes it to test, replays the events
   through logtest (must match / must not match), promotes it to custom (live) and starts its detector — verified
   in the indices after every step, rolled back on failure. The standard Wazuh ruleset cannot be changed from
   here (5.0 has no per-rule override): for a noisy standard rule the AI proposes known noise (a baseline entry
   that reports and the watch respect once approved) and a request for the change in Wazuh. See [Rule deployment](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md).
5. **Not on 5.x:** the what-if replay of XML rules and the 4.x logtest/rule lookup tools (the server API no
   longer has them).

## When Wazuh changes a field

Occultera keeps the list of 5.x fields it reads as they were in 5.0.0-rc2 and checks your indexer against it. If a
later Wazuh release renames or drops one, the connection test shows it in the **Wazuh 5 fields** step and the daily
report raises a health flag naming the field and its likely new name (for example `wazuh.rule.title →
wazuh.rule.name?`), instead of reports quietly going empty. Update Occultera when that happens; the fix is a
field map change.

## Migration tool for custom 4.x rules

Usable inside Occultera or alone, without the rest of the application.

| Input | Output |
|---|---|
| `local_rules.xml` and other custom rule files | Sigma rules for the rules that convert cleanly |
| custom decoders, CDB lists | a "needs a person" list with the reason per rule |
| optional: sample events | a match check per rule: the 4.x rule and the Sigma rule on the same events |
| your watch rules | the same rules with 4.x field names mapped to the Wazuh Common Schema |

Converted automatically: field matches, `match` / `regex`, groups, level → severity, MITRE ATT&CK.
Listed for review: `if_sid` / `if_matched_sid` chains, `if_group` / `if_level` (5.x rules run on events, which
carry no rule group or level), `frequency` / `timeframe`, CDB lists, `overwrite="yes"`
rules, regex dialect differences. Custom decoders are reported, not converted, in the first version.

### Try the preview (0.18)

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" -w /w ghcr.io/occultera/occultera:1.4.2 \
  python -m app.migrate /w/local_rules.xml --events /w/alerts.jsonl --out /w/migrate-out --json
```

`migrate-out/` gets one Sigma file per convertible rule (`wazuh-<id>.yml`; rules with `frequency` also carry a
Sigma *correlation* draft), `report.md` with the status, the review reasons and the match check per rule, and the
field map. `--events` takes 4.x alert documents, one JSON object per line — for example an export of a day of
`wazuh-alerts-4.x-*`; each event goes through the 4.x rule and the Sigma rule and the report shows where they agree.
Rules whose parent (`if_sid`) is in the same file get the parent's conditions inlined; a stock parent is listed for
review. Field names follow the 5.0 release candidates and are re-checked at GA.

## Custom rules: exceptions and drift (1.1)

Standard 5.x rules are read-only; your custom rules are not. The **Rules** page lists every custom rule with all its
ids (the Security Analytics id findings carry, one per space; Content Manager id; Sigma id; integration; package
file), its content in draft / test / custom and its filters. **Add exception** turns a noisy routine into
`filter_<name>` on the live rule, with what it would drop, logtest on real events, a detector check and rollback
([Rule lifecycle](Rule-Lifecycle)). For a standard rule the AI proposes a baseline, a quieter copy that
`replaces` it (you switch the original off in its detector), or a manual event filter.

## What you can do now

- Stay on Wazuh 4.x in production; 5.0 is a migration, not an in-place upgrade. The 5.x support is a preview
  until Wazuh 5.0 is generally available.
- Keep custom rules in `local_rules.xml` or dedicated files with your own ID range, so the migration tool can find
  them.
- Running a 5.0 test system and willing to try a preview? Write to hello@occultera.dev.
- Follow [releases](https://github.com/occultera/occultera/releases) and the
  [CHANGELOG](https://github.com/occultera/occultera/blob/main/CHANGELOG.md).

See also: [Compatibility](Compatibility) · [Upgrade](Upgrade) · [Türkçe](Wazuh-5-TR)
