# Features and day-2 operations

Everything below is configured per environment in `environments.yaml` (see [Configuration](Configuration)).
Defaults are shown; omit a key to keep the default.

The **About** page (**Administration → About**) shows, per environment, which of these features are on, with links here.

![About page: features per environment](images/about.png)

## Rule drafts: approve and deploy

The AI proposes rule drafts (`rule_draft`) when it sees noise or a detection gap. With `rule_deploy` enabled,
**Approve and deploy** writes the draft into one dedicated rules file through a **separate** Wazuh API user. It
then validates the manager configuration and restarts the manager or cluster. Logtest samples are replayed after
the restart, and the change is rolled back if a sample no longer matches. Without `rule_deploy`, drafts show
copy-paste commands only, and the **Deploy** button is shown disabled with a link to this section.

```yaml
rule_deploy:
  enabled: false
  username: ${PROD_DEPLOY_USER:-}     # NOT the read-only user — startup warns on a shared account and refuses an empty or example password
  password: ${PROD_DEPLOY_PASSWORD:-}
  file: wdt_rules.xml                 # plain file name in etc/rules; nothing else is written
  id_min: 100000                      # drafts outside the range are refused
  id_max: 119999
  restart_timeout: 180
  require_tests: false                # true: every draft needs logtest samples
  allow_inconclusive: false           # true: deploy even if a sample cannot be reproduced (with a warning)
```

The deploy user's exact RBAC policy is in
[docs/rule-deployment.md](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md).
Every deploy and undeploy is audited and, with `notify.on_rule_deploy: true`, notified. **Verify** later
checks live alerts to confirm that a deployed rule really fires.

### Wazuh 5.x: exceptions on custom rules (1.1)

**Rules → Add exception**: the fields a rule's findings share, what a filter would drop in 14 days, a
`rule_exception` proposal that adds `filter_<name>` to the live rule, logtest on real events, a detector check,
rollback and **Verify**. The same page shows drift between draft, test, custom and your package files.
[Rule lifecycle](Rule-Lifecycle)

## What would it do? (replay a draft)

Every rule draft has a **What would it do? (14 days)** button. It replays the draft against the last 14 days of
real alerts of its parent rules (`if_sid`) and shows, before anything is deployed:

- how many alerts it would take over (total, per day, share of the parent's alerts) and the new level,
- how many of them were at or above the high level, before → after — lowering a real alert shows up here,
- the top agents, source IPs and log locations, matching examples and parent alerts it would **not** match.

`<match>` / `<regex>` (OS_Match, OS_Regex or `type="pcre2"`), `<field>`, `<srcip>`, `<user>`, `<url>`,
`<location>`, `<decoded_as>` and similar are evaluated on a random sample of up to 2 000 alerts (exact when there
are fewer). CDB lists, time windows and frequency rules are listed as *not evaluated*; the numbers are then an
upper bound. The AI uses the same check (`simulate_rule`, also over MCP) before it proposes a draft and puts the
numbers in the proposal.

## MITRE ATT&CK view

*Since 0.11.* **ATT&CK** in the environment menu groups the alerts of the last 1, 7, 14 or 30 days by the tactics
and techniques in the rules' `<mitre>` blocks (`rule.mitre.id`, `rule.mitre.tactic`, `rule.mitre.technique`).
No AI is involved. It shows a tactic × technique matrix with heat colours, the change against the previous period,
techniques seen for the first time in 30 days, techniques that disappeared, and tactics without any alert — a
hint for a detection gap, not a measured coverage. The dashboard shows the same 14 tactics as a strip.

Report findings carry the technique ids of their rules (plus the model's own, when the evidence supports it) as
links to attack.mitre.org. Details: [User guide](User-Guide).

## Detection test

*Since 1.4.* **Analysis → Attack techniques → Detection test** answers "would Wazuh tell us about this attack?" It shows
eight harmless commands for Linux and Windows, each with a unique marker, and takes your own test, such as a penetration
test finding. You run the command; Occultera looks for the marker in the alerts. The result is *detected*, *recorded, low
level* or *no alert*; on Wazuh 4.x a gap also shows its reason (no rule, or the log does not arrive). Gaps appear on
**Today**. → [User guide](User-Guide#detection-test)

## Vulnerabilities

*Since 1.4, with DefectDojo.* **Analysis → Vulnerabilities** lists the open findings of every scanner that writes to
DefectDojo. Records of a Windows build that is no longer installed are not counted (1.4.1). → [DefectDojo](DefectDojo)

## Connections

*Since 1.4.* **Administration → Connections** shows what comes in, what goes out and whether each connection works.
→ [User guide](User-Guide#connections)

## Fallback model

*Since 1.4.* `llm.fallback` names a second model. It continues the round when the first one fails, and the report says so.
→ [Providers](https://github.com/occultera/occultera/blob/main/docs/providers.md)

## Cluster status

With a Prometheus source, a page per environment shows the last 24 hours against the daily average of the six
days before: outbound transfer per workload, ingress 401/403/404/5xx and the routes behind them, Kubernetes API
reads of secrets, DNS, CPU outliers, restarts, certificates and scrape targets that are down — plus the alerts the
cluster's own Prometheus is firing, with an **Explain with AI** button. Several clusters get a selector. The watch
can announce an unusual outbound transfer and new cluster alerts. → [Cluster status](Cluster-Pulse)

## Noisy rules

**Analysis → Noisy rules** (no AI) answers "where does the volume come from?":

- the busiest rules of the last 1 / 7 / 14 / 30 days: alerts per day, share of all alerts and of the high-level
  band, change against the previous period, the dominant agent and log location;
- a 28-day daily chart of all alerts and of high-level alerts — is the high band getting cleaner?
- **candidates** for a level reduction: high level and either ≥ 5 % of the high band or ≥ 100 a day.

For a rule, **Ask AI for a draft** queues a request: the next run looks for the routine part, writes a child
rule at level 3–5, measures it with `simulate_rule` and proposes it. **Skeleton draft** creates an editable child
rule right away (next free id in the `rule_deploy` range); narrow it, then use *What would it do?*.

## Promotion package

A deployed draft lives in the app's own file. A **promotion package** moves it into your configuration
management. For the draft it generates:

- the rule block with provenance,
- an optional alert-catalogue section,
- a script that backs up the rules file, runs `wazuh-analysisd -t`, rolls out (`kubectl apply -k` or a host
  restart) and refuses to run while the draft is still deployed through `rule_deploy.file`.

```yaml
promote:
  mode: host                     # host | kubernetes
  repo_dir: ""                   # kubernetes: repository root on the operator's machine
  rules_file: /var/ossec/etc/rules/local_rules.xml   # kubernetes: relative to repo_dir
  catalog_file: ""               # optional markdown catalogue
  kubeconfig: ""
  namespace: wazuh
  master_pod: wazuh-manager-master-0
  kustomize_dir: ""              # e.g. k8s/wazuh
  manager_label: app=wazuh-manager
```

Viewing the package needs only `read`. Marking a draft as promoted needs `deploy`.

## Incident records, Zammad and Jira

From any finding, **Incident draft** lets the AI fill an incident record in ISO 27001 A.5.24–A.5.28 style. It
uses read-only tools for exact times, agents and counts, and leaves "…" for anything it cannot establish. The
record is saved with the finding and can be opened as an internal Zammad ticket or a Jira issue.

```yaml
incident:
  id_prefix: INC-
  template_file: null            # your markdown skeleton; placeholders {id} {title} {by}
  zammad: {url: "", token: "", group: Users, customer: "", verify_tls: true}
  jira: {url: "", email: "", token: "", project: "", issue_type: Task, verify_tls: true}
```

## Open vulnerabilities to DefectDojo

Sends the open vulnerabilities of an environment to DefectDojo, on Wazuh 4.x and 5.x: one finding per agent, CVE and
package. Fixed ones are closed there. `python -m app.dojo --env <id>` is a dry run; `--send` or a daily `time` sends.
The export stops without sending when the list is incomplete, empty or much shorter than last time.
Setup, step by step: [DefectDojo](DefectDojo).

```yaml
defectdojo:
  enabled: false
  url: ""
  token: ""
  product_type: ""               # must already exist in DefectDojo
  product: ""                    # default: "Wazuh - <environment name>"
  engagement: Wazuh vulnerabilities
  min_severity: High             # Critical | High | Medium | Low
  time: ""                       # HH:MM, once a day; empty = only by command
  max_drop_percent: 30
```

DefectDojo receives real host names; `privacy.mode` masks what goes to the AI, not this export.

## Extra sources: Prometheus, Loki, Kubernetes

The AI can explain what Wazuh alone cannot, such as pod restarts, OOM kills, node pressure and service logs
around an alert.

```yaml
sources:
  prometheus: {url: "", username: "", password: "", bearer_token: "", verify_tls: true, ca_file: null, timeout: 30}
  loki:       {url: "", org_id: ""}          # same keys as prometheus; org_id = X-Scope-OrgID
  kubernetes:
    enabled: false
    in_cluster: true            # needs the rbac-readonly component (or Helm rbac.create)
    namespaces: []              # allow-list; empty = all
    pod_logs: true              # k8s_logs tool
```

Secrets and configmaps are never read. Also allow the egress in your NetworkPolicy. See
[docs/sources.md](https://github.com/occultera/occultera/blob/main/docs/sources.md).

### Several clusters behind one Wazuh

When one Wazuh watches several Kubernetes or OpenShift clusters, give each extra cluster a name. The
[Cluster status](Cluster-Pulse) page gets a selector, the watch's outbound-transfer trigger checks every cluster
(event key `egress:<cluster>:<namespace>/<workload>`) and the AI's `prom_query` / `prom_range` tools take a
`cluster` argument (`list_environments` lists the names).

```yaml
sources:
  prometheus: {name: main, url: "http://prometheus.monitoring:9090"}
  prometheus_extra:
    - name: ocp-prod                # a-z, 0-9, -; unique
      url: https://thanos-querier-openshift-monitoring.apps.ocp-prod.example.com
      bearer_token: ${OCP_PROD_THANOS_TOKEN}
      ca_file: /app/config/ocp-prod-ingress-ca.pem   # or verify_tls: false while testing
```

**OpenShift.** The Thanos Querier route needs a bearer token of a service account with the
`cluster-monitoring-view` cluster role. On each cluster:

```sh
oc create serviceaccount occultera-reader -n openshift-monitoring
oc adm policy add-cluster-role-to-user cluster-monitoring-view -z occultera-reader -n openshift-monitoring
oc apply -n openshift-monitoring -f - <<'YAML'
apiVersion: v1
kind: Secret
metadata:
  name: occultera-reader-token
  annotations: {kubernetes.io/service-account.name: occultera-reader}
type: kubernetes.io/service-account-token
YAML
oc -n openshift-monitoring get secret occultera-reader-token -o jsonpath='{.data.token}' | base64 -d
```

The OpenShift router counts responses by class only, so the Cluster status page shows 4xx instead of 401/403 there.
Namespaces matching `openshift-*` are left out of the per-workload panels by default.

## Health without the AI

- **Liveness.** A check every few minutes, without the LLM. It notifies on a new problem (no alerts, indexer
  red or unreachable, disk ≥ 90 %, daemon down, API down, cluster stopped), reminds while the problem persists and notifies on recovery. Outages appear in the
  audit report.
  ```yaml
  liveness: {enabled: true, interval_minutes: 10, silence_minutes: null, repeat_hours: 2, notify_recovery: true}
  ```
- **Anomalies** (`anomaly: true`). Spikes are rule × agent counts far above the 14-day daily mean. New pairs are
  rules firing on an agent where they never fired in 14 days.
- **Coverage.** With the Wazuh API, the app reconciles agents against `inventory` / `inventory_file` (one name
  per line). It also reports version drift and agents inactive for a long time.
- **Mail saturation** (`mail: {alert_level: 7, max_per_hour: 12}`, off unless set). Shows the hours in which the
  alert-mail channel was full, and the alerts that may never have been mailed.
- **Vulnerability SLA** (`vuln_sla: {critical: 15, high: 30, medium: 90, low: 0}` days; 0 = not tracked).
  Raises a flag and feeds the audit report.
- **Personal data in logs**: see [Privacy (GDPR / KVKK)](Privacy).
- **Waiting decisions.** On weekdays after `notify.pending_time` (default 09:30) one message per environment lists
  the recommendations that have waited longer than `notify.pending_days` (default 7), with age and how often they
  were seen. Teams cards get buttons that open the inbox and the three oldest items directly. The inbox marks
  items older than 7 days. Turn it off with `notify.on_pending: false` (`NOTIFY_ON_PENDING=false`).

Other per-environment keys:

| Key | Default |
|---|---|
| `disk_warn_percent` | `75` |
| `indexer_health` | heap 85/95 %, 20 shards per GB heap, disk critical 90 %, slow search 1000 ms (after 1000 queries; 0 = off) |
| `required_daemons` | five core daemons |
| `max_silence_minutes` | `60` |
| `watch_rules` / `watch_groups` | — |
| `language` | — |
| `run_retention_days` | `0` (keep forever; knowledge is never pruned) |

## The watch: urgent alerts without the AI

Off by default; switch it on in **Settings → Watch**. Every few minutes local rules check the alerts — an
alert at a critical level, a watched rule or group, Active Response, a successful login after failed
attempts from the same source, a sudden increase, agents that stopped reporting — and notify at once as
"rule-based alert — not reviewed by AI". No model is called. The next scheduled **AI round** (one or two a
day, times set in Settings) receives all events in one request and returns a verdict per event and tuning
suggestions; a suggestion changes nothing until an administrator accepts it. Channels are chosen among the
configured ones, quiet hours hold back everything but critical events. Details: [Watch](Watch).

## Settings, masking profile, backup

`/e/<env>/settings` (admin only) holds what can change without a redeploy: the watch, AI-round times, the
masking profile (your own `x_…` detectors, exceptions, preview, YAML import/export; secret detectors cannot
be switched off) and backup. **Backup** exports an encrypted archive of the knowledge base, reports, watch
events and settings — as a download and optionally to S3 — and imports it with a preview. **Storage safety**
shows whether an index retention policy would delete the application's own indices and raises a critical
flag when one went missing. Details: [Backup](Backup).

## Noise pack

**Knowledge base → Noise pack** lists standard Wazuh 4.x rules that are routinely noisy (SSH guessing, web scanners,
sudo, PAM sessions, package installs, netstat, busy FIM paths, rootcheck, Windows logons and application errors,
vulnerability-detector volume), each with why and what would make it worth a look again, and how often it fired in
your environment in the last 7 days. Tick the ones that are normal for you: they are added to the knowledge base as
**proposals** and change nothing until approved there. The pack ships with the application (`app/noisepack`);
nothing is sent anywhere. Wazuh 5 follows after 5.0 is generally available.

## Impact

**Analysis → Occultera's impact** shows what Occultera did for an environment over 7, 30 or 90 days, from measured numbers
only — no estimates and no AI: alerts the AI rounds reviewed and the alert volume against the period before; SIEM
outages the liveness check noticed; findings that needed a person, how many were decided and the median time from
the report to the decision; urgent watch events, how many were notified and the median minutes from the alert to
the message; known-noise entries and rule changes with their measured effect (level-N+ alerts per day before and
after); and what the knowledge base gained. Decisions are timed from 0.19.0 on.

## Monthly audit report

`/e/<env>/audit` produces a deterministic report with no LLM involved: volume, runs, findings and decisions, rule
changes, liveness outages, coverage and vulnerability SLA. It is available as Markdown (`/api/e/<env>/audit.md`),
as PDF (`audit.pdf`) and through MCP (`audit_report`, `month: YYYY-MM`).

### ISO 27001 Annex A evidence *(0.18)*

The report ends with an **Annex A evidence** table for the ten controls a SIEM review really produces evidence for
(A.5.9, A.5.25–A.5.28, A.8.8, A.8.9, A.8.15, A.8.16, A.8.32): *evidence*, *gap*, *no data* or *excluded*, each with
the number behind it ("19 finished rounds in 30 days, expected at least 24"). No model, no score — supporting
monitoring evidence, not a statement of conformity. The report's SHA-256 fingerprint is printed and written to the
audit trail (`audit.generated`). Per environment:

```yaml
compliance:
  max_outage_minutes: 60      # A.8.15
  min_run_ratio: 0.8          # A.8.16: finished rounds per day
  exclude: {A.5.9: "Inventory kept in the CMDB (SoA)"}
  isms_refs: {A.8.16: "ISMS-23 §4", A.5.25: "ISMS-18"}
```

## Knowledge base import / export

- UI: knowledge page → **Import / export**. Download a template (**TXT**, **Excel CSV** or YAML), fill it in with
  Notepad or Excel, upload it, run the preview, then import. TXT is one entry per block:
  ```text
  [baseline] 31101 web scanner noise, about 6,000 a day
  rules: 31101, 100211
  Why it is normal, and what would make it abnormal.
  ---
  [decision] Do not recommend closing Jenkins to the Internet
  Accepted risk; judge findings by the compensating controls.
  ```
  Kinds: `context`, `baseline`, `decision`, `open_item`, `request`, `lesson` (Turkish names such as `karar`,
  `gürültü`, `ders` work too). CSV columns: `kind;title;body;rule_ids`. Export is YAML (`?kind=&status=`).
- CLI:
  ```sh
  python -m app.kb import seed.yaml -e prod --dry-run      # then without --dry-run; --update overwrites
  python -m app.kb export -e prod --kind decision --status active > decisions.yaml
  ```
- `seed_file` is imported once (a marker document prevents a second import).

## Evaluation: compare models and prompts

```sh
python -m app.eval cases.yaml --model deepseek-v4-pro --repeat 2 --out eval.json
kubectl exec -i deploy/occultera -- python -m app.eval - < cases.yaml
```

Eval replays past windows and scores recall against `expect` cases and noise against `forbid` cases. Nothing is
written. `config/eval/demo.yaml` is a worked example. See [docs/eval.md](https://github.com/occultera/occultera/blob/main/docs/eval.md).

## Query guard

Every query the AI or an MCP client triggers is bounded:

| Limit | Default |
|---|---|
| `max_range_hours` | 336 |
| `max_buckets` | 200 |
| `max_terms_size` | 50 |
| `max_size` | 25 |
| `min_interval` | `1m` |
| `max_concurrent` | 8 |

Fields are checked against a built-in allow-list. Add your own decoders' fields with `query.extra_fields`, for
example `data.remote_addr` or `data.objectRef.namespace`.

---

[English](Features) · [Türkçe](Features-TR)

## Weekly summary and measured effect *(unreleased)*

```yaml
notify:
  on_weekly: true
  weekly_day: mon        # mon … sun
  weekly_time: "09:00"   # app.timezone
```

One message a week to the configured channels: alerts and level 7+ alerts against the week before, AI rounds by
health, findings (real incidents, to investigate, detection gaps), recommendations waiting, and every rule draft
deployed or promoted in the last 60 days with its **measured effect** — the level 7+ alerts of the rule family per
day in the days before and after the change. The effect is also shown on the draft's card in the knowledge base.
Deterministic: no model is called.
