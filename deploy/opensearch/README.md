# Fewer shards and a retention policy for Wazuh 4.x indices

Occultera raises `indexer_shards` when a node holds more than ~20 shards per GB of heap, and
`indexer_heap` / `indexer_breaker` when the heap fills up. On a single-node Wazuh 4.x the usual cause is the
daily `wazuh-alerts-4.x-*` indices: the Wazuh template gives each one 3 shards, and nothing deletes old ones.
The files here fix both. Review them and apply them yourself; Occultera never changes the indexer's templates or
policies.

| File | What it does |
|---|---|
| `wazuh-alerts-1-shard.template.json` | Legacy index template, `order: 10`, so it wins over the Wazuh template (`order: 0`) for `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*`: **1 shard, 0 replicas**. Only indices created after it is installed get the new settings. On a cluster with several data nodes, keep `number_of_replicas: 1`. |
| `ism_policy.py` | Prints an ISM policy that deletes those daily indices once they are N days old (`--days`, default 180; `--pattern` to choose the indices). The `ism_template` attaches it to new indices automatically. Existing indices have to be added to the policy separately. |
| `wazuh-retention-180d.policy.json` | The output of `python3 ism_policy.py --days 180`. |

Before you apply them:

- **Retention is a decision about evidence.** Deleted alert indices are gone. Check what your audit and
  regulatory obligations require (for example ISO 27001 log retention) before choosing the number of days, and keep
  a snapshot if you need older data.
- **Never attach a delete policy to Occultera's own indices** (`<storage_prefix>-runs`, `-knowledge`, `-events`,
  `-settings`; the default prefix is `daily-triage`). They are not split by date, so a delete-after-N-days policy
  removes the whole knowledge base once the index is N days old. `ism_policy.py` refuses `*` and any pattern that
  matches them. Occultera's indices are already created with 1 shard and 0 replicas.
- **Existing indices keep their 3 shards** until the retention policy deletes them. To reduce them sooner, use
  the `_shrink` API on old, read-only indices.
- Wazuh 5.x uses data streams (`wazuh-findings-v5-*`, `wazuh-events-v5-*`) with their own policies; these files are
  for 4.x only.
