# Adding a Wazuh 5.0 environment to Occultera

Occultera 1.0 reads Wazuh 4.x and 5.x side by side. A 5.0 environment is one more entry in
`config/environments.yaml`; nothing in the 4.x entries changes. Checked against Wazuh **5.0.0 GA**
(15 Dec 2026). What changes on the Wazuh side and why: [wazuh5-schema.md](wazuh5-schema.md).

## 1. What Occultera needs from Wazuh 5.0

| What | Port | Why | Required |
|---|---|---|---|
| Indexer (OpenSearch 3) | 9200 | findings, events, vulnerability and agent states; Content Manager for rules | yes |
| An indexer user with the `daily_triage` role | | read-only queries, Occultera's own results | yes |
| Server API | 55000 | agent and daemon health, rule information | no |
| An indexer user for rule deployment | | one-click deployment of approved rule drafts | no |

There is no `wazuh-alerts-*` on 5.0: alerts are **findings** in `wazuh-findings-v5-<category>`, every decoded
event is in `wazuh-events-v5-<category>`, and vulnerabilities are a state index without a date suffix
(`wazuh-states-vulnerabilities`). Occultera picks these patterns itself for a 5.x environment.

## 2. The read user

The same role as on 4.x covers 5.x (it lists both index families); create it once on the 5.0 indexer as in
[permissions.md](permissions.md):

```sh
IX=https://wazuh5-indexer.example.internal:9200
curl -sk -u 'admin:ADMIN_PASSWORD' -X PUT "$IX/_plugins/_security/api/roles/daily_triage" \
  -H 'Content-Type: application/json' -d '{
  "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor", "indices:data/write/bulk"],
  "index_permissions": [
    {"index_patterns": ["wazuh-findings-v5-*", "wazuh-events-v5-*", "wazuh-states-*", ".ds-wazuh-*"],
     "allowed_actions": ["read"]},
    {"index_patterns": ["daily-triage-*"], "allowed_actions": ["indices_all"]},
    {"index_patterns": ["*"], "allowed_actions": ["indices:monitor/stats"]}
  ]}'
```

then the user and the role mapping (same file). Check it: `curl -sk -u 'daily-triage:…' "$IX/wazuh-findings-v5-*/_count"`.

### Server API user (optional)

On 5.0 the dashboard's API user is **`wazuh-internal-client`**, no longer `wazuh-wui`; the password is still
`WAZUH_MANAGER_WUI_PASSWORD` (wazuh-docker / wazuh-kubernetes `manager.env`). The old name gives
`401 Invalid credentials`. The full-rights user is `wazuh` (`WAZUH_MANAGER_API_PASSWORD`). Check before you
configure it:

```sh
curl -sk -o /dev/null -w '%{http_code}\n' -u 'wazuh-internal-client:WUI_PASSWORD' \
  -X POST https://wazuh5-manager.example.internal:55000/security/user/authenticate
```

### Kubernetes network policies

wazuh-kubernetes 5.0 ships `default-deny-all`; `indexer-ingress` opens 9200 only to the dashboard and the managers,
`wazuh-api-ingress` opens 55000 only to the dashboard. Without extra rules the connection test shows
`indexer query timed out after 30s`. Allow Occultera's namespace (here `occultera`) into the Wazuh namespace:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-occultera-to-indexer}
spec:
  podSelector: {matchLabels: {app: wazuh-indexer}}
  policyTypes: [Ingress]
  ingress:
    - from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: occultera}}}]
      ports: [{protocol: TCP, port: 9200}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-occultera-to-api}
spec:
  podSelector: {matchLabels: {app: wazuh-manager, node-type: master}}
  policyTypes: [Ingress]
  ingress:
    - from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: occultera}}}]
      ports: [{protocol: TCP, port: 55000}]
```

## 3. The environment entry

```yaml
environments:
  - id: prod5
    name: Production (Wazuh 5.0)
    indexer:
      url: https://wazuh5-indexer.example.internal:9200
      username: ${PROD5_INDEXER_USER}
      password: ${PROD5_INDEXER_PASSWORD}
      ca_file: /app/config/certs/wazuh5-root-ca.pem
    api:                                   # optional
      url: https://wazuh5-manager.example.internal:55000
      username: ${PROD5_API_USER}
      password: ${PROD5_API_PASSWORD}
      ca_file: /app/config/certs/wazuh5-root-ca.pem
    wazuh_version: auto                    # or "5" to skip detection
    storage_prefix: daily-triage           # results live in THIS indexer
    high_level: 7                          # a 4.x-style threshold, mapped to the 5.x severities
    # severity_bands:                      # how 5.x severities map to 4.x levels (these are the defaults)
    #   informational: [0, 3]
    #   low: [4, 6]
    #   medium: [7, 9]
    #   high: [10, 12]
    #   critical: [13, 16]
    rule_deploy:                           # optional: deploy approved Sigma drafts
      enabled: true
      username: ${PROD5_DEPLOY_USER}       # an INDEXER user on 5.x (role below)
      password: ${PROD5_DEPLOY_PASSWORD}
      require_tests: true
```

With `wazuh_version: auto` the connection test reads the indexer and decides per environment; a 4.x and a 5.x
environment can point at different clusters in the same Occultera.

## 4. Check the connection

Run the connection test from the command line, or with **Test connections** in the web interface:

```sh
docker compose run --rm occultera python -m app.check prod5 --no-llm
```

On 5.0 it has two extra rows:

- **wazuh** — the detected version (`5.0.0`);
- **Wazuh 5 fields** — every field Occultera reads exists in the live mapping (fails when one of `@timestamp`,
  `wazuh.rule.id|level|title`, `wazuh.agent.id|name` or the vulnerability fields is gone).

A new installation often has **no findings yet** for its first minutes: on the first start the indexer registers
the standard ruleset in Security Analytics and builds one detector per integration. Until that is done the
Dashboard shows 0 or 1 detector and Occultera reports "SIEM may be down". If it lasts longer than 15 minutes,
read the first item of [Known problems](#known-problems).

## 5. Rules on 5.0

There are no XML rules and no `local_rules.xml` on 5.0. Two ways to add your own detection:

- **From Occultera** — the AI (or you) proposes a Sigma draft with test events; **Approve and deploy** puts it
  through draft → test → logtest → custom and creates its detector ([rule-deployment.md](rule-deployment.md#wazuh-5x)).
  The deploy user needs the Content Manager role listed there.
- **Your own package** — decoders and rules you keep in Git, pushed with
  `python -m app.wazuh.v5.package` ([wazuh5-content-packages.md](wazuh5-content-packages.md)). Use this for
  a new log source (a decoder plus its rules), and for porting a set of 4.x rules at once.

Porting 4.x rules: `python -m app.migrate local_rules.xml --events alerts.jsonl --out out/` writes Sigma drafts
and a review list (`frequency`/`timeframe` rules become correlation drafts, see below).

## Known problems

- **Detectors stay at 1, findings stay at 0** (5.0.0 GA, wazuh-indexer#2224). The first sync of the standard
  ruleset into Security Analytics must finish within `plugins.content_manager.security_analytics.sync_timeout_seconds`
  (default 60). On slow storage (NFS, network disks) it does not, starts again from the beginning on the next
  run and never finishes. Raise the setting (static: `opensearch.yml` or the container environment, then
  restart the indexer) and put the indexer on local disk. On a Kubernetes test with NFS the first sync did not
  finish in 19 minutes; on a local-disk volume it took 13 seconds for the rules and 10 for 31 detectors.
- **Threshold rules.** 5.0.0 has no `frequency`/`timeframe` rules and no Sigma correlation yet (wazuh#40682).
  Occultera's watch (repeat counts per key) and the daily review cover the common cases (brute force, scans);
  `app.migrate` keeps such rules as correlation drafts for later.
- **`|re` in Sigma** is a Lucene regexp: whole-value match, no `^`/`$`, and never a match on a numeric field.
  Occultera refuses or warns about such conditions before anything is sent.
- **Webhook sources.** Kubernetes audit webhooks send `EventList` items without `kind`/`apiVersion`; the stock
  Kubernetes decoder needs them. Add them in the receiver before writing the file the agent reads.
- **Re-installing the indexer** turns the integrations you had enabled in the Dashboard off again and the
  Dashboard loses its index patterns until it is restarted.
