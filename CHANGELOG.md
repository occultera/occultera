# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- **A regular expression in a rule can no longer stall the application.** `|re` conditions of exceptions, the 5.x demo,
  the match check of the rule converter and the `<regex>`/pcre2 conditions of the 4.x rule replay are matched with RE2
  (new dependency `google-re2`), in time linear in the text. Look-around and back-references are refused with the
  reason; an invalid pattern in an exception is now a clear message instead of an internal error. The replay lists a
  pcre2 pattern it cannot run under "not evaluated".
- **The MCP rate limit counts messages, not HTTP requests:** a JSON-RPC batch passed any number of tool calls as one
  request. A batch may hold 50 messages at most.
- **A personal MCP token follows its owner's rights.** It kept the role and environments of the day it was created. Now
  `ADMIN_ENVS` / `VIEWER_ENVS` apply as they are, and behind SSO a former admin's token becomes read-only and the token
  of a user without a role is refused. `MCP_SSO_RECHECK_DAYS` (off by default) also pauses tokens whose owner no longer
  opens Occultera.
- **MCP results are marked as untrusted data,** with the boundary the built-in AI already uses. **A script that parses
  the JSON of a tool result needs `MCP_UNTRUSTED_WRAP=false`.**

### Added
- **MCP access log:** every tool call, reads included, and every refused token in `logs/mcp-access.jsonl` (hash-chained,
  arguments masked, no results).

### Changed
- **The container image has the library versions the tests run with:** `requirements.lock` was behind `requirements.txt`
  for httpx, pydantic, PyYAML and ReportLab. A test now keeps the two files together.

## [1.4.4] — 2026-12-28

A new version is shown when you sign in. Update from 1.4.3 without configuration changes. Helm chart 0.16.4.

### Changed
- **The update check runs at the start and at sign-in,** not only once a day: a few seconds after the container starts,
  and when an administrator signs in or opens Today or About (at most every 10 minutes; also behind SSO). The page waits
  two seconds at most.
- **The notice is on the Today page too,** next to the badge in the top bar.

### Fixed
- **A failed update check is no longer silent for a day.** It is tried again after 15 minutes, then less often, leaves a
  line in the log, and the About page shows when the last check ran and why it failed.
- **The badge no longer depends on the notification:** when the message cannot be stored or sent, the release is still
  shown.

## [1.4.3] — 2026-12-25

The watch finds what it should on Wazuh 5.x. Recommended for every 5.x environment. Update from 1.4.2 without
configuration changes. Helm chart 0.16.3.

### Fixed
- **Wazuh 5.x: a login after failed attempts is found.** The watch looked for the 4.x rule groups
  (`authentication_failed`, `authentication_success`), which no 5.x finding carries, so this trigger never fired. It now
  reads the event's category and outcome, and names the account that logged in.
- **Wazuh 5.x: a password attack nobody succeeds with is announced.** Failed logins are severity low on 5.x and 5.0 has
  no frequency rules, so nothing rose above the threshold. Failed logins with a source address now count for *Sudden
  increase* whatever their level.
- **Wazuh 5.x: scan results are left out of *Sudden increase* again** (vulnerability detector, rootcheck, file integrity,
  SCA). 4.x group names in the watch settings and in `watch_groups` are translated to the 5.x tags.
- **Wazuh 5.x: vulnerabilities of severity high are no longer announced at once** by the level trigger, as on 4.x where
  they are level 10. Critical ones are.
- **Wazuh 5.x: no more false "Wazuh 5 changed" flag** for a field that no finding has filled yet
  (`user.target.name → package.name?`).
- **Wazuh 5.x: the advice for too many shards fits 5.x**, whose templates already use one shard per index.
- **The working directory in sudo log lines (`PWD=/…`) is no longer masked as a password.** 4.x and 5.x.

### Added
- **Wazuh 5.x: configuration assessment (SCA) in the audit report**: checks passed and failed as evidence for A.8.9, read
  from `wazuh-states-sca*`.

### Known limits
- The *Active Response* trigger does not work on Wazuh 5.x: 5.0 writes these events to an index of its own
  (`wazuh-active-responses*`), which Occultera does not read yet.

### Fixed in the demo
- **Demo: the sample integrations appear with any configuration file.** 1.4.2 defined them in `config/demo.yaml`; a demo
  running with its own older copy had none of them, and the Cluster status page answered with an error.

## [1.4.2] — 2026-12-24

The demo is complete: every integration has sample data. Update from 1.4.1 without configuration changes. Helm chart
0.16.2.

### Added
- **"Check for updates" on the About page** for administrators. The automatic check runs once a day, so a release that came
  out after it was only shown the next day.
- **The demo shows every integration.** Prometheus, Loki, Kubernetes, DefectDojo with the Vulnerabilities page, Slack,
  Teams and webhook notifications, Zammad and Jira tickets and the S3 backup are connected to invented systems. They are
  answered inside the process with the same client code; the demo sends no request to any of them.

## [1.4.1] — 2026-12-24

An updated Windows server no longer looks vulnerable because of old records. Update from 1.4.0 without configuration
changes. Helm chart 0.16.1.

### Fixed
- **Records of a Windows build that is no longer installed are left out.** Wazuh can keep the vulnerabilities of the
  previous build after an update. Occultera now compares them with the build the agent reports: older ones are not
  counted in the report, the SLA figures and the MCP tool, and are not sent to DefectDojo, which closes them there. The
  report names the servers. How to remove the records from Wazuh:
  [Troubleshooting](https://github.com/occultera/occultera/wiki/Troubleshooting). Needs the Wazuh API (`api:`).

## [1.4.0] — 2026-12-24

Everything that waits for you is on the Today page, and a new page shows what Occultera receives, what it sends, and
whether each connection works. Update from 1.3.0 without configuration changes. Helm chart 0.16.0.

### Added
- **Connections page** (Administration → Connections). Two lists per environment: what comes in (Wazuh, Prometheus,
  Loki, Kubernetes) and what goes out (AI provider, notifications, DefectDojo, MCP, tickets, rules, backup, anonymous
  usage data). Each row says in one sentence what the connection is for and shows its state; a failed one shows the
  error. What is not set up is listed separately with a link to the instructions. Opening the page repeats the
  connection test when the last one is older than 15 minutes, without calling the AI.
- **Detection test** (Analysis → Attack techniques → Detection test): would Wazuh tell you about this attack? Eight harmless
  commands for Linux and Windows and your own test, for example a penetration test finding. You run the command, Occultera
  looks for its unique marker in the alerts; a gap shows its reason (no rule, or the log does not arrive, from logtest on
  4.x), appears on Today and can be handed to the AI as a rule request.
- **A second model for outages** (`llm.fallback`, `LLM_FALLBACK_*`): when the first model fails, for example without
  balance, the round continues with the second one. The report, the summary message and the Connections page say so.
- **Vulnerabilities page** (Analysis → Vulnerabilities) for environments with DefectDojo: the open findings of the product
  type from every scanner, with severity, product, scanner, age and time left. Read only; `defectdojo.ui_url` is the
  address for links when `url` is a cluster-internal name.
- **A failed DefectDojo export stays visible** on that page until the next successful send.
- Wiki: [DefectDojo](https://github.com/occultera/occultera/wiki/DefectDojo) setup page.

### Changed
- **Today holds everything that waits for you:** findings, questions, rule changes, knowledge base proposals, open items,
  the urgent alerts of the last 24 hours and the Wazuh health flags. Questions, proposals and open items are settled on
  the page. The separate *Work list* tab and the second list at the bottom of the overview are gone; links from
  notifications still open the finding.
- **The audit report moved** from Administration to Reports.
- **Clearer names and order under Analysis:** Alert summary (was Overview), Attack techniques (ATT&CK), Noisy rules
  (Noise map), Cluster status (Cluster pulse), Occultera's impact (Impact). Addresses are unchanged. Each page starts
  with the question it answers.

## [1.3.0] — 2026-12-24

Occultera tells administrators when a newer version is available, and fixes errors seen in anonymous error reports.
Update from 1.2.0 without configuration changes. Helm chart 0.15.0.

### Added
- **Update notice with release notes.** Once a day Occultera reads a public file on occultera.dev and compares versions.
  Administrators see a badge in the top bar and the notes of every newer release under **About**; the notification
  channels get one message per version (`notify.on_update`). The request carries no installation id, version or other
  data, and nothing is installed by itself. `UPDATE_CHECK=off` switches it off; it is also off with `TELEMETRY=off`.
  [Telemetry](https://github.com/occultera/occultera/wiki/Telemetry)

### Fixed
- **A wrong model address no longer ends the round with `JSONDecodeError`.** A base URL without `/v1`, a web page
  or a redirect often answers without an error code. The round now keeps its deterministic report, and the error
  names the address, what came back and what to check. The same for an answer without `choices`.
- **A slow indexer no longer costs a daily round.** Saving a run is tried again twice (after 2 and 10 seconds) when
  the indexer times out, is overloaded or cannot be reached. Before, one timeout ended the scheduled round, and a
  timeout on the last write lost the finished AI report. Error reports showed this on three mornings in a row.
- **A round that could not be stored at all is reported** on the notification channels when `on_run_error` is on;
  until now it only appeared in the log.
- An indexer answering 502, 503 or 504 is described as unreachable instead of an internal error.

## [1.2.0] — 2026-12-24

Open vulnerabilities can be sent to DefectDojo, on Wazuh 4.x and 5.x alike. Update from 1.1.0 without configuration
changes; the export is off until you configure it. Helm chart 0.14.0.

### Added
- **Open vulnerabilities to DefectDojo (optional, off by default).** `python -m app.dojo --env <id>` shows what
  would be sent; `--send` or a daily `defectdojo.time` sends it. Works the same on Wazuh 4.x and 5.x, one
  finding per agent, CVE and package. Fixed vulnerabilities are closed by the reimport; the export stops without
  sending when the list is incomplete or drops by more than `max_drop_percent`. The connection test checks the DefectDojo account, and a failed scheduled export is
  reported on the notification channels. Written against DefectDojo 3.5 and tested with a simulated API: start with
  the dry run and `min_severity: Critical`. [docs/defectdojo.md](docs/defectdojo.md)

### Fixed
- **A missing storage permission is named instead of a bare 403.** When the indexer user may not create or write
  Occultera's own indices (`<storage_prefix>-*`), the error now says which user, which index, and that the role
  needs `indices_all` on `<storage_prefix>-*` plus the cluster permission `indices:data/write/bulk`
  ([docs/permissions.md](docs/permissions.md)). Error reports showed new installations stopping here.

## [1.1.0] — 2026-12-21

Wazuh 5.x custom rules can be changed from Occultera: an exception on a live rule, end to end in the UI. Update
from 1.0.x without configuration changes; for rule deployment on 5.x, re-create the deploy role (one more
permission, see below). Helm chart 0.13.0.

### Added
- **"Add exception" for Wazuh 5.x custom rules.** From the noise map or the new **Rules** page: Occultera finds the
  rule behind a finding, pre-selects the fields its findings share (`user.name`, `orchestrator.namespace`,
  `url.path` …), shows what the filter would have dropped in the last 14 days (how many were high or critical,
  a warning when it covers more than one user or namespace), and creates a `rule_exception` proposal. Approving
  it adds `filter_<name>` and `and not filter_<name>` to the live rule — nothing else of the rule changes — with
  real logtest events picked automatically (a routine event that must stop matching, another that must still
  match), then checks that the live copy carries the filter and that an enabled detector runs the rule.
  **Verify** confirms that the routine raised no new finding while the rule's other findings go on. A deployed
  exception can be removed (the version before is put back). Deployment asks for the filter name to be typed.
  [Rule lifecycle](https://github.com/occultera/occultera/wiki/Rule-Lifecycle)
- **Rules page (Wazuh 5.x):** every custom rule with all its ids in one table — the id findings carry (Security
  Analytics, one per space), the Content Manager id, the Sigma id, the integration and the package file — its
  content hash in draft, test and custom, its filters, and the changes still waiting for a promote.
- **Drift between spaces and package files.** With `rule_deploy.package_dir` (a directory with the Sigma YAML of
  your rule packages, mounted read-only) Occultera lists rules that differ from the live ones (for example a
  filter that is only in the YAML), rules in the files that are not live, and live rules that are in no file.
- **AI on Wazuh 5.x:** `rule_info` returns the live custom rule (ids, detection, existing filters, drift);
  `validate_rule` checks a Sigma rule and that its fields exist in the event mapping (`url.original` → "use
  `url.path`"); `simulate_exception` shows a filter's effect; `propose_knowledge(kind="rule_exception")`. For a
  noisy custom rule the AI now proposes an exception instead of a new rule; rule drafts with unknown fields are
  refused with the nearest mapped field. Also in MCP.
- **Quieter copy of a standard rule:** a 5.x rule draft can name the standard rule(s) it `replaces`; deployment
  adds the copy and lists the manual step that switches the standard rule off in its detector.
- `python -m app.setup deploy-user --env <id>` creates the Wazuh 5.x deploy role and user and checks them; the
  connection test has a **rule deploy** line that names a missing permission.

### Fixed
- **A deployment whose rollback failed is no longer silent.** The draft shows **Deploy failed — content left
  behind** and a **Clean up leftovers** button that removes its rule and integration from draft, test and custom
  (the rule id is recorded even when the failure came before it was saved) and verifies each space. The
  commands view lists the clean-up calls. A clean-up does not close the draft.
- **The deploy role was missing a permission on 5.0.0 GA:** `cluster:admin/wazuh/securityanalytics/*` (the
  detector step failed with 403 on `…/logtype/write`). [docs/rule-deployment.md](docs/rule-deployment.md)
- The AI may query Kubernetes audit fields on 5.x: `orchestrator.*`, `url.path`, `url.query`,
  `user_agent.original`, `user.roles` (a rule on the API server log could not be checked before).
- The AI no longer proposes a 4.x-style "child rule that lowers the level" on Wazuh 5.x.

## [1.0.3] — 2026-12-17

Wazuh 5.0 rounds work again; update from 1.0.x without configuration changes. Helm chart 0.12.3.

### Fixed
- **Wazuh 5.0: the daily round failed with `AttributeError: 'list' object has no attribute 'get'`** whenever the
  connection test reported optional fields missing from the live mapping (schema drift) — common on a new 5.0
  installation. The health flags reused the round's data variable for the drift list, so the check for new
  high-level rules that follows read the wrong object. Scheduled rounds, **Run now** and MCP `start_review` failed.
- **Optional Wazuh 5.0 fields that no document has filled yet are no longer reported as schema drift.** A new
  installation showed a "schema drift" warning in every round for fields such as `file.owner` or `source.port`;
  only required fields and probable renames are flagged now.
- MCP `list_environments` no longer gives a 4.x XML `rule_id_range` for a 5.x environment (rule drafts there are
  Sigma with UUIDs); the connection test no longer calls the 5.x schema "preview".

### Changed
- **Crash reports carry the message of `AttributeError` and `TypeError`.** These messages name types and attributes
  from the code (`'list' object has no attribute 'get'`) and show the cause at a glance; the 1.0.2 crash above was
  reported only as `AttributeError` in `app.collector.core:_flags`. A quoted part that is not a code name becomes
  `'…'`, a message with anything else (paths, digit runs, `@`, non-ASCII) is not sent, and every other exception
  still sends no message. `TELEMETRY=off` and `errors` work as before. [Telemetry](https://github.com/occultera/occultera/wiki/Telemetry)

### Documentation
- **Wazuh 5.0 server API user.** The dashboard's API user is `wazuh-internal-client` on 5.0 (it was `wazuh-wui` on
  4.x); its password is still `WAZUH_MANAGER_WUI_PASSWORD`. With the old name the connection test fails with
  `401 Invalid credentials`. On Kubernetes, the upstream network policies (`default-deny-all`, `indexer-ingress`,
  `wazuh-api-ingress`) also block Occultera from the indexer (9200) and the API (55000) until two allow rules are
  added. [docs/wazuh5-setup.md](docs/wazuh5-setup.md)

## [1.0.2] — 2026-12-17

Fixes from the 1.0.1 CI run; update from 1.0.0 or 1.0.1 without configuration changes. Helm chart 0.12.2.

### Fixed
- **MCP tokens: the first use after a host start is recorded.** The "last used" throttle compared the clock with
  zero, and on a host up for less than five minutes the first use of a token was not written.
- **Wazuh 5.x environments show a neutral "Wazuh 5.x" tag** in the top bar again (the 1.0.0 release had removed
  the old test-mode badge together with the tag).
- CI: the golden report test follows the rule list added to the `new_high_rules` flag.

## [1.0.1] — 2026-12-17

### Fixed
- **Content packages: rules promoted to live now run.** Wazuh 5.0.0 GA creates detectors only for its standard
  integrations, so a package's rules were live in the custom space with nothing running them. `promote … test
  --live` now ends with one Security Analytics detector per integration (created, updated or left as it is), and
  `python -m app.wazuh.v5.package detectors` does that step alone. [docs/wazuh5-content-packages.md](docs/wazuh5-content-packages.md#detectors)

## [1.0.0] — 2026-12-17

Wazuh 5.0 is supported: checked against Wazuh 5.0.0 GA on a Kubernetes installation that runs next to its 4.x
predecessor, with the custom Kubernetes audit rules of that installation ported and live. 4.x environments need
no change. Helm chart 0.12.0.

### Added
- **Wazuh 5.0 content packages** (`python -m app.wazuh.v5.package check|push|preview|promote|logtest`): your own
  decoders and Sigma rules in a folder, pushed to the indexer Content Manager, tested with Log test through the full
  pipeline (decoders + rules) and promoted to live only on `--live`. Ids are kept next to the package, so a second
  push updates; a promote carries only the package's own changes. Example package: Kubernetes / Rancher audit
  (`examples/wazuh5-packages/kubernetes-audit`, 2 decoders, 9 rules). [docs/wazuh5-content-packages.md](docs/wazuh5-content-packages.md)
- **MCP guide as a file.** The MCP access page (and About) has **Download the MCP guide (.md)**: connection settings
  for every client, usage rules for the AI and this installation's tool guide in one Markdown file, with a token
  placeholder. A ready-made copy is in [docs/mcp-quickstart.md](docs/mcp-quickstart.md).
- **Adding a Wazuh 5.0 environment**, step by step: [docs/wazuh5-setup.md](docs/wazuh5-setup.md).

### Changed
- **Sigma checks for Wazuh 5.0 GA behaviour.** `|re` becomes a Lucene regexp in the indexer: it must match the
  whole value, has no `^`/`$` anchors and never matches a numeric field. A regexp on a numeric field
  (`*.status_code`, `*.port`, `*.bytes` …) is refused; anchored or partial patterns get a warning that names the
  `|contains` / `|startswith` / `|endswith` alternative. Applies to drafts, Approve and deploy, and packages.
- Wazuh 5.x is no longer marked as a preview.

### Fixed
- **Watch: the event sample has a Copy button**, like the other code blocks.

## [0.21.1] — 2026-12-04

Fixes the repeated AI suggestions on the settings page and the broken menu links on the MCP access page, and
ships the security review below. No configuration change. Helm chart 0.11.1.

### Fixed
- **AI suggestions for the watch are shown once.** The same mute (same event key) or the same parameter value
  proposed on several events is one row with a repeat count (×N). Accepting or dismissing it settles every open copy,
  and a round no longer proposes what is already in effect (key already muted, parameter already at that value).
- **Menu links on the MCP access page pointed to `/e//…`** ("unknown environment"): the page's own list of token
  environments shadowed the environment list the top bar is built from.

### Security
- **Wazuh 5: a deployment never promotes someone else's content.** Every promote sends only the rule's own
  integration and rule ids instead of the whole draft / test space, and a deployment does not start while changes
  that are not its own are pending there (a Dashboard user's unfinished draft would otherwise have gone live with
  it, and a rollback could have taken it along).
- **Deployments are serialised across processes.** A lock document in the shared settings index, keyed by the
  manager API (4.x) or indexer (5.x) URL, stops two replicas or two environments on the same target from
  deploying at once (HTTP 409); it expires after 30 minutes if its holder crashed.
- **The model's verdict alone no longer closes a watch event that matters.** A held event keeps `held` (and is
  still delivered after the quiet hours), and a critical/high event judged `noise` / `expected` keeps its status
  with "AI verdict only — needs a human look". Log contents are attacker-controlled; a prompt injection could
  otherwise have silenced exactly these.
- **Attacker-influenced text reaches the model only inside a data boundary.** The collected summary, watch events,
  the drill-down of the file channel and — new — the earlier reports (model output written from log data, before
  outside any block) are wrapped in `<untrusted_data id=…>` tags with a random id per message that the text cannot
  close; the system prompt treats instructions found there as a possible injection finding.
- **Backups scrub secrets from log contents.** Passwords, tokens and keys that appear in collected samples of runs
  and watch events are replaced irreversibly before export (the application's own credentials were never in it).

## [0.21.0] — 2026-12-02

A calmer, task-first interface: the start page shows what needs you today, navigation moves to a two-row top bar,
and the interface gets colour and a light / dark / system theme choice. No configuration change. Helm chart 0.11.0.

### Changed
- **Today is the landing page.** `/` answers "what needs me today" for one environment: counts of urgent items,
  items waiting for a decision and open questions; the urgent list (critical/high, real incidents, detection gaps)
  and the rest, each row led by its severity; the assistant's questions with an answer box; and **Wazuh health**
  apart — a health flag of the last report is shown there once and no longer repeated as a work item. The former
  overview (charts, ATT&CK tiles, top lists) moves to **Analysis → Overview** (`/overview`).
- **Navigation moves to a two-row top bar.** Row one: product, environment switcher, badges, theme, language and
  account menus. Row two: four sections — *Today* (Today, Work list, Watch), *Reports*, *Analysis* (Overview,
  ATT&CK, Cluster pulse, Noise map, Impact) and *Administration* (Knowledge base, Audit, Settings, MCP access,
  About) — and the tabs of the current section. The left sidebar and the phone drawer are gone; on a phone the
  section bar scrolls inside itself.
- **Colour and a theme choice.** A coloured top bar, coloured count cards and section markers; light, dark or
  "follow the system" from the moon menu (kept in this browser only).

### Fixed
- A long command in an inbox check widened the page on phones, and a missing brace in the stylesheet could drop
  later rules; both found by the new phone-width test (390/360/320 px on Today, Work list and Settings).

## [0.20.0] — 2026-12-02

Builds on 0.19.0: an easier start (one-command demo, adding an environment from the interface), measured impact,
a noise pack, model comparison, indexer search health and a Wazuh 5 schema drift check. Wazuh 5.x stays in **test
mode (preview)** until Wazuh 5.0 is generally available; full 5.x support comes with Occultera 1.0. Helm chart 0.10.0.

### Added

- **Model comparison in the evaluation tool.** `python -m app.eval cases.yaml --compare models.yaml --report
  eval.md` runs several model configurations on the same cases and writes one table: recall, noise violations,
  reports submitted, findings, tool steps, seconds, tokens and cost per run (with prices). `--cases-from-history ENV`
  builds labelled cases from the decisions people made on past reports (rule ids and windows only, no personal
  data). Example configurations: `config/eval/models.example.yaml`.
- **Noise pack** (Knowledge base → Noise pack): eleven groups of routinely noisy standard Wazuh 4.x rules, each
  with why and what to keep in view, and how often it fired here in the last 7 days. Ticked entries are added as
  known-noise **proposals** that change nothing until approved; already-known rules are marked. Shipped with the
  application, nothing sent anywhere; Wazuh 5 after 5.0 GA.
- **Impact page** (Analysis → Impact, 7/30/90 days): what Occultera did for an environment, from measured numbers
  only — alerts reviewed by the AI rounds and the volume against the period before, SIEM outages noticed, findings
  that needed a person and how many were decided (median time from report to decision), urgent watch events and the
  median minutes from alert to message, known-noise entries and rule changes with their measured effect, knowledge
  added. Decisions now record when they were taken (`user_status_at`); earlier ones are counted but not timed.
- **Add an environment from the interface** (Settings → Add environment, administrators). Tests a Wazuh
  connection with the credentials typed in before any file changes: indexer, which account (an administrator account
  is flagged), version, alerts and vulnerabilities readable, results indices, server API and its role, the Wazuh 5
  schema check. Hands back the `environments.yaml` block and the `.env` lines (passwords as variable names only).
  Nothing is stored or written; link-local and metadata addresses are refused; one test at a time; off in the public
  demo; recorded in the audit log without secrets. Checked against the 5.0 lab.
- **Wazuh 5 schema drift check.** The fields Occultera reads on 5.x are kept as they were in 5.0.0-rc2
  (`app/wazuh/v5/reference_fields.json`). The connection test checks them on the live indexer (`_mapping/field`, the
  named fields only), and the daily report raises `schema_drift` with each missing field and its likely new name, so a
  renamed field in a later Wazuh release shows up at once instead of as empty reports. `tools/wazuh5_drift.py`
  compares a discovery dump offline and makes a new release the reference. Checked on the 5.0 lab: 50 fields as in
  rc2.
- **Browser tests** (Playwright, Chromium; CI job `e2e`) for every page and the main flows, and
  `tools/screenshots.py`, which renders the README and wiki pictures (and a full-length review set) from the demo;
  the pictures were regenerated with the new design.
- **Indexer health: slow and rejected searches.** The average search time per node (from `_nodes/stats`, judged
  after 1000 queries) and searches rejected because the search queue was full are reported with advice. All
  indexer thresholds are now set per environment under `indexer_health` (heap 85/95 %, 20 shards per GB of heap,
  disk critical 90 %, slow search 1000 ms; `slow_query_ms: 0` turns that check off).
- **`deploy/opensearch/`:** a 1-shard index template for the daily `wazuh-alerts-4.x-*` / `wazuh-archives-4.x-*`
  indices and `ism_policy.py`, which prints a delete-after-N-days ISM policy and refuses patterns that would match
  Occultera's own indices (the only copy of the knowledge base). Files only; nothing is applied by the application.
- **One-command demo** at the top of the README: `docker run … ghcr.io/occultera/occultera:0.20.0` opens the web
  interface with the 4.x and 5.0 demo sources, no clone and no sign-in.
- **Wiki:** Getting started in Spanish, French and German; `docs/telemetry-review.md` with the weekly crash review
  query (issues are opened by hand, never automatically).
- **Artifact Hub metadata:** `artifacthub-repo.yml` is published next to the Helm index, and the chart lists its
  image (`artifacthub.io/images`).

### Changed

- **A calmer interface.** Report findings are one row each (label, title, decision, severity) and open on
  click, with "expand all"; the health flags are one list instead of a coloured bar each (the report page is less
  than half as long). Settings show one tab at a time (watch, AI round, masking, backup, storage; the address
  keeps the tab), and the 66-row field table starts collapsed. The Overview's work queue is a compact list and the
  setup checklist a progress line with the next step. Flatter surfaces, one radius, quieter secondary buttons in
  the knowledge base; checked in light and dark mode.
- **Clearer navigation.** The environment is picked from a switcher at the top of the sidebar (it keeps the current
  page), and the pages are grouped into *Daily work* (Recommendations, Watch, Reports), *Analysis* (ATT&CK, Cluster
  pulse, Noise map) and *Administration* (Knowledge base, Audit report, Settings). A slim top bar shows where you are
  (environment / page) and the environment's badges (5.x test mode, public demo, viewer) instead of full-width
  banners; the public-demo note can be closed. Reports keep *Check now* in front and move the connection test,
  notification test and external AI round into a *More* menu; Settings gets section links that follow the scroll;
  the Recommendations queue moves to the left of the item. The dashboard is called *Overview* like its menu entry.
  On a phone the sidebar opens as a drawer from the menu button.
- Rule drafts wrapped by Occultera use the group name `occultera,`, and a Zammad ticket without a configured
  customer uses `guess:occultera@localhost` (both carried the project's old name).

### Fixed

- **`docs/permissions.md`: the documented indexer role could not save reports.** OpenSearch checks every write,
  also a single document, against the cluster permission `indices:data/write/bulk`; the role now has it (with
  `indices_all` alone the results indices answered 403). The role also covers the Wazuh 5.x indices
  (`wazuh-findings-v5-*`, `wazuh-events-v5-*`, `wazuh-states-*`, their `.ds-` backing indices) and, optionally,
  `indices:monitor/stats` for the unassigned-shard list. Checked on the 5.0 lab with a dedicated account; the
  connection test passes and writes to Wazuh's indices stay refused. **Upgrade:** add the cluster permission to an
  existing role if reports fail to save.
- The `docker run` example of the rule migration tool (wiki Wazuh 5) failed with "Permission denied" on the
  mounted directory; it now runs as the calling user (`--user "$(id -u):$(id -g)"`).

## [0.19.0] — 2026-11-30

Wazuh 5.x support in **test mode (preview)**, built and tested against a Wazuh 5.0.0-rc2 lab: reading, the AI
round, the MCP tools, rule drafts and one-click rule deployment work on 4.x and 5.x environments side by side.
Use 5.x on test systems: field names and Content Manager behaviour are re-checked when Wazuh 5.0 is generally
available, and full 5.x support comes with Occultera 1.0. Wazuh 4.x behaves as before; every 4.x test and the
golden report pass unchanged; no configuration change is required. Helm chart 0.9.0.

### Added
- **Wazuh 5.x adapter (preview).** `wazuh_version: auto | 4 | 5` per environment; `auto` detects each environment's
  version at start-up and in the connection test (`GET /` of the server API, else the index patterns), so a 4.x
  and a 5.x environment run in one installation. The 5.x schema reads `wazuh-findings-v5-*` and
  `wazuh-states-vulnerabilities*`; the level is a number again for everything that compares it (a severity counts
  as the top of its band), and every result the AI or an MCP client sees uses the 4.x field names.
- **Configurable severity bands** for 5.x (`severity_bands`, default informational 0–3 … critical 13–16).
- **5.x server API adapter:** daemon status and manager logs from `/cluster/{node}/status|logs` with 4.x daemon
  names (so `required_daemons` keeps its meaning), agents without `node_name`.
- **Rule drafts and deployment on 5.x.** The AI proposes Sigma-style YAML rules with test queries over real
  events; Occultera stores the events it found. "Approve and deploy" goes draft → test → logtest (must and must
  not match) → custom (live) → detector through the indexer Content Manager, verified against the indices after
  every step and rolled back on failure. `rule_deploy.username` is an indexer user on 5.x
  ([rule deployment](docs/rule-deployment.md)).
- **Noisy standard rules on 5.x** are handled as known noise: the AI and the noise map propose a `baseline` entry
  keyed on the rule UUID plus a request for the change in Wazuh (5.0 has no per-rule override; an event filter
  would drop the events). Approved, reports and the watch treat the rule as known noise.
- **The demo has two sources:** `WDT_DEMO=true` opens "Demo Wazuh" (4.x) and "Demo Wazuh 5.0 (preview)" side by
  side. The 5.x one has the same synthetic story in the 5.0 shape, read through the real 5.x adapter, plus two 5.x
  stories (a stock rule's hourly noise on the anacron cron line; `sudo cat /etc/shadow` that no rule reports). The
  mock model drafts a Sigma-style rule for it and "Approve and deploy" goes through an in-memory Content Manager
  (draft → test → logtest → live); the live rule turns the event into a finding.
- **Personal MCP tokens from the UI.** Every signed-in user creates their own token on the new **MCP access**
  page and copies a ready configuration for Claude Code, Cursor / Windsurf, VS Code or Claude Desktop (the stdio
  bridge downloads from the same page) — no server change, no restart. A viewer's token is read-only (the write
  tools are not listed); an admin chooses read or write. Environments follow the user (`MCP_ENVS`,
  `VIEWER_ENVS`); expiry 30 / 90 / 365 days or none; revoke on the same page; last use shown; MCP calls are
  audited as `mcp:<owner>/<token>`. Only a SHA-256 is stored. `MCP_USER_TOKENS=false` turns it off;
  `MCP_TOKEN` / `MCP_TOKENS` work as before.
- **`WDT_PUBLIC_DEMO=full`:** a public demo where every visitor is an admin (`true` stays read-only); only with
  `WDT_DEMO=true`. `deploy/demo` uses it.
- **Field policy for what the AI reads** (settings → personal data masking): per field allow, anonymize
  (reversible pseudonym, also masked wherever the same value appears) or never send, over the fields Occultera
  sends and the Wazuh 5.x vocabulary. Off by default.
- **MCP guide:** a `help` tool and prompt (environments, tools per environment, examples, rules), a first-contact
  hint in the server instructions, and the same guide on the About page.
- **Queries on 5.x:** the AI may also filter on the 5.x investigation fields (`process.command_line`,
  `event.action`, `user.effective.name` …), which compact events now carry; a word without a field is refused with
  an explanation (5.x log text is not full-text indexed).
- `docs/wazuh5-schema.md`: indices, field map, API routes and the Content Manager flow of 5.0.0-rc2, with its
  pitfalls; v4/v5 test matrix and masked lab fixtures.

### Changed
- Capabilities follow the version: on 5.x there is no XML replay (what-if), no 4.x logtest/rule lookup tools, and
  the noise map offers requests instead of XML skeletons.
- `tests/test_layering.py` also keeps 5.x field paths inside `app/wazuh`.

### Fixed
- The `daily_review` MCP prompt no longer assumes XML rules.

## [0.18.1] — 2026-11-29

A patch release. Wazuh 4.x behaves as before; no configuration change is required. Helm chart 0.8.3.

### Fixed
- **Liveness check survives an indexer outage.** Reading the stored liveness state no longer raises
  `IndexerError` when the indexer cannot be reached; the probe reports the outage and the state is read again once
  the indexer is back. The indexer error now names the endpoint it could not reach.
- **Stable telemetry installation id.** Without `PRIVACY_SALT` or `APP_SECRET` the id was derived from a salt that is
  random per process, so every restart looked like a new installation. A random id is now kept in the settings
  index of the first reachable environment; events queued before it is known are sent with it.
- AI answers pasted into the "AI round in another assistant" page are parsed without a polynomial regular
  expression (CodeQL ReDoS finding).

### Changed
- The review window now starts where the last report **with a successful AI analysis** ended. A run that
  only saved the deterministic part (provider error, no balance) no longer moves the start forward, so the next
  round — scheduled or through MCP — covers the unanalysed period too (still capped by `window_max_hours`).
- About page: telemetry shows the current `TELEMETRY` value and explains that it is an environment variable,
  not a UI setting, with the exact place to set it for Docker Compose, Kubernetes and Helm.

## [0.18.0] — 2026-11-23

An AI round without an API key, indexer health with advice, error reports, the rule migration preview and ISO 27001
Annex A evidence. Wazuh 4.x behaves as before; Wazuh 5.x support stays planned for 1.0.

### Changed
- **Every module is under 450 lines.** Rule deployment moved to `app/rules_apply.py`, log scanning to
  `app/privacy_scan.py`, export and maintenance routes to `app/web/reports_api.py`; every name stays importable from
  its old place. The size ceiling in `tests/test_layering.py` is empty.
- **Interface:** visible keyboard focus on links and buttons, `prefers-reduced-motion` respected, emoji icons in
  the settings, watch, report and knowledge pages replaced by inline SVG icons; the delete button of a masking rule
  has a label for screen readers.

### Added
- **ISO 27001 Annex A evidence in the monthly audit report** (`app/controls.py`): ten controls marked evidence,
  gap, no data or excluded, each with its number; Statement-of-Applicability exclusions and ISMS references per
  environment (`compliance:`); SHA-256 fingerprint in the report, the PDF and the audit trail. Deterministic, not a
  conformity statement.
- **Rule migration tool (preview): custom 4.x XML → Sigma** — `python -m app.migrate local_rules.xml --events
  alerts.jsonl`. Converts field, match/regex (OS_Match/OS_Regex translated), IP, decoder, group, level and ATT&CK
  conditions; inlines parents from the same file; writes Sigma correlation drafts for `frequency` rules; lists what
  needs a person (stock parents, CDB lists, time conditions, same_*/different_*, overwrites); maps 4.x fields to the
  Wazuh Common Schema; and checks 4.x rule and Sigma rule on the same sample events. Works without the rest of
  Occultera.
- **Error reports and anonymous usage data** (`app/telemetry/`, wiki *Telemetry*). On by default, `TELEMETRY=off`
  switches it off, `TELEMETRY=errors` keeps crash reports only; never sent by the public demo. Structured data only:
  exception class, `module:function` frames, error category, versions, installation type and yes/no feature flags —
  never a message, alert, log line, address, name, model or key; each event is checked against a fixed key list.
  The About page shows exactly what is sent. Collector: a Cloudflare Worker (`occultera-telemetry`). GitHub issue
  forms for crashes and Wazuh 5 compatibility. Manifests set `OCC_INSTALL`.
- **One query vocabulary for every Wazuh version.** The AI and MCP clients keep naming fields with their 4.x names;
  `query_guard.field()` and `query_string()` translate them to the environment's schema (`app/wazuh/schema.py`).
- **AI round without an API key.** `LLM_PROVIDER=none` keeps scheduled rounds deterministic, and the analysis is done
  by an MCP client — the `daily_review` prompt, `start_review` and `submit_review` — or by any chat assistant: the
  environment page downloads a masked brief and the report page takes the pasted answer back. Pseudonyms resolve
  inside the installation, rule drafts go through `propose_knowledge`, watch verdicts and ATT&CK mapping apply as in a
  built-in round; the brief for a chat assistant carries the timeline and sample events of the busiest high-level
  rules, since it has no tools. Internally `run_triage` is split into `_prepare_round` / `_finish_round`, shared by both paths.
- **Wazuh version in the connection test.** A new `wazuh` row shows the Wazuh version the environment talks to (from
  the server API, or from the index patterns without it). A Wazuh 5.x server fails the row with a pointer to the
  wiki page *Wazuh 5*; support is planned for 1.0. `wazuh_version` (`WAZUH_VERSION`) is `auto` or `4`.

## [0.17.0] — 2026-11-22

Groundwork for Wazuh 5.x. Nothing changes for users on Wazuh 4.x: every query and report is the same as in 0.16.0.

### Changed
- **Internal: a schema layer for the Wazuh 5 work.** Field paths and the level predicate come from
  `app/wazuh/schema.py`, bound per environment; the 4.x queries are byte-for-byte what they were (recorded before and
  after, `tools/compare_queries.py`) and the 4.x outputs match a golden file (`tests/test_golden_v4.py`).
  `tests/test_layering.py` keeps raw Wazuh paths inside `app/wazuh` and caps module size.
- **Internal: smaller modules.** `app.watch`, `app.collector` and `app.config` are packages now, the tool schemas,
  event filters and source tools left `app/agent/tools.py`, the demo query engine is `app/demo_engine.py`, and the
  UI texts are one module per language in `app/i18n/` instead of a base file plus nine release-named add-ons.
  Every name stays importable from its old place.

### Changed (names)
- **The container and the Compose service are called `occultera`** (were `triage`): `docker compose exec occultera …`,
  `kubectl … -c occultera`. The system user in the image is `occultera` (same UID 10001). Index names (`daily-triage-*`)
  and the Wazuh account `daily-triage` are unchanged.

### Fixed
- **Each environment queries with its own field names.** Audit reports, the weekly summary, rule verification and
  deployment and background jobs bind the schema of the environment they work on (`Runtime.get`), so several
  environments in one installation never mix fields.
- Wiki *Wazuh 5*: 4.x levels run 0–16; the default critical band is 13–16.

## [0.16.0] — 2026-11-21

### Added
- **Named MCP tokens.** `MCP_TOKENS` / `MCP_TOKENS_FILE` take `name=token` pairs. Each client is audited as
  `mcp:<name>`, has its own rate limit and is revoked by removing its line (read per request). `MCP_TOKEN` keeps
  working as the client `default`.
- **Reverse-proxy hint.** When requests arrive with `X-Forwarded-For` from a peer that is not in `TRUSTED_PROXIES`,
  the connection test shows a failed *Reverse proxy* row and the log warns once: without the setting every user and
  MCP client shares one rate limit and lock-out. No hint when uvicorn's `FORWARDED_ALLOW_IPS` already
  resolved the client.
- **Optional `person_name` detector** (off by default): a common Turkish given name followed by a capitalised
  surname. Enable it in `privacy.kinds`.
- **PII test vectors and docs consistency checks.** `tests/data/pii_vectors.py` with `python -m tools.pii_eval`
  (table on the Privacy page); `tests/test_docs_consistency.py` fails on a stale Getting Started label, known-wrong
  claims and broken wiki or README links.
- **Masked notification channels.** `notify.mask: [telegram, slack, …]` sends those channels the title and
  lines through the environment's masker; other channels and the UI link keep the real values.
- **Questions on the Recommendations page.** Unanswered questions from recent runs are listed at the top of
  Recommendations with an answer box, not only inside the report.
- **First-run checklist** on the dashboard (administrators): first check, AI-round schedule, notification channel,
  watch and masking, each linked to where it is set; it disappears when all are done.
- **Accessibility:** WCAG 2 A/AA violations found by axe fixed (contrast in the ATT&CK and heat cells, labels for
  selects and detector fields, underlined links in text). `tests/test_empty_states.py` renders every page of a
  nearly empty installation in English and Turkish.
- **Public demo mode.** `WDT_PUBLIC_DEMO=true` (only together with `WDT_DEMO=true`) lets every visitor in as a
  read-only viewer without a password and shows a banner; `deploy/demo/` has a Docker Compose + Cloudflare Tunnel
  setup and a Kubernetes overlay with a nightly reset, for demo.occultera.dev.
- **French user interface** (`APP_LANGUAGE=fr`): all 874 texts; the language switcher shows FR.
- **Weekly summary** (`notify.on_weekly`, `weekly_day`, `weekly_time`): alert volume against the week before, AI
  rounds by health, findings, recommendations waiting, and rule changes with their measured effect; “Send now” via
  `POST /api/e/<env>/weekly/send`.
- **Measured effect of rule changes.** For drafts deployed or promoted in the last 60 days, the level 7+ alerts of
  the rule family per day before and after the change are measured (`POST /api/e/<env>/effects`, also in the weekly
  summary) and shown on the knowledge-base card.
- **Environment strip** on the dashboard shows each environment's waiting and urgent recommendations.
- **Pinned dependencies.** `requirements.lock` (versions and hashes, generated with `tools/update-lock.sh`); the image
  installs it with `--require-hashes`; pip-audit and the SBOM use it.
- **Smoke test against a real indexer** in CI: OpenSearch with Wazuh's alerts template, synthetic alerts
  (`tools/smoke_seed.py`), `python -m app.check` and one full run (`tools/smoke_run.py`).
- **Signed releases.** The release workflow signs the image with cosign (keyless), attaches SLSA provenance and a
  BuildKit SBOM, and puts a Trivy CRITICAL/HIGH scan in the run summary.

### Fixed
- **E-mail addresses with non-ASCII letters** (`Mehmet.Öz@…`) and **phone numbers after `tel:`** are now masked.
- The masking settings no longer show `person_name` and `ip` as active when the YAML leaves them off; both are
  marked ⚙ (set in the YAML) and show the state in force.
- Percentages on the Noise map follow the UI language (`%12.5` in Turkish, `12.5 %` elsewhere).
- The model wrapper masks structured (non-string) message content too, instead of passing it through.
- The `propose_knowledge` audit entry records the environment and the request ID instead of empty values.
- **MCP clients now know the rule ID range.** `list_environments` returns `rule_id_range`, the MCP server
  instructions and the `validate_rule_xml` / `propose_knowledge` descriptions mention it, `validate_rule_xml`
  reports `allowed_id_range`, `id_errors` and a free `suggested_id`, and `propose_knowledge(kind=rule_draft)`
  refuses a draft whose new rule IDs are outside the range (with the range and a suggested ID), so the assistant
  renumbers it instead of leaving an undeployable proposal.
- **Wazuh API unreachable no longer reports "parent rule … does not exist".** When the `/rules` lookup fails, the
  draft analysis reports only that the API is unreachable and skips the parent, collision and load-order checks.

## [0.15.0] — 2026-11-16

### Changed
- **Kubernetes names follow the project name.** The Kustomize base and components now use `occultera` for the
  Deployment, Service, ServiceAccount, ClusterRole (`occultera-readonly`), the `app.kubernetes.io/name` and `part-of`
  labels and the generated `occultera-config` / `occultera-env` / `occultera-secret`; the example overlay deploys into
  the `occultera` namespace, and the Compose container is called `occultera`. Data does not move: the state stays in
  the `daily-triage-*` indices, and `WDT_*` variables, `wdt_*` metrics and the rule group written to Wazuh keep
  their names. An existing Kustomize overlay needs the new generator names and references (see the upgrade
  notes); Helm releases are not affected.

## [0.14.0] — 2026-11-16

### Added
- **The clusters' own Prometheus alerts** (Alertmanager rules such as KubePodCrashLooping, TargetDown,
  KubePersistentVolumeFillingUp, certificate expiry), read from `/api/v1/alerts` or, where that is missing, from the
  `ALERTS` / `ALERTS_FOR_STATE` series; grouped by alert name and severity, `Watchdog` left out.
  - **Cluster pulse:** a *firing alerts* tile and panel per cluster, and an **Explain with AI** button (run
    permission): the model reads the grouped alerts, checks them with a few PromQL queries on that cluster and writes
    what is happening, the likely cause, the priority and concrete checks, security first and noise named as such.
    The answer goes through the environment's masking and is kept for six hours.
  - **Daily review:** `cluster_alerts` in the collected summary; security-relevant alerts and outages that explain
    Wazuh activity become findings, the rest a short note in the summary.
  - **Watch:** new trigger `prom_alerts` (off by default; `prom_alert_severities`, default `critical`). A new alert
    is announced once per cluster, alert and severity; one already firing for more than two hours when first seen is
    recorded silently as *still firing*.
  - **Tool** `prom_alerts` for the AI and MCP clients (one cluster or all).

## [0.13.0] — 2026-11-16

### Added
- **Several clusters behind one Wazuh.** `sources.prometheus_extra` lists more Prometheus-compatible endpoints, each
  with a unique `name` (OpenShift Thanos Querier with a service-account bearer token works as is). The cluster pulse
  page gets a cluster selector; the watch's outbound-transfer trigger checks every cluster and names it in the event
  (`egress:<cluster>:<namespace>/<workload>`; with a single cluster the key stays as before), an unreachable cluster
  does not hide the others; the AI's `prom_query` / `prom_range` take a `cluster` argument and `list_environments`
  lists the names; the connection test checks each cluster. `sources.prometheus` takes an optional `name` too.
- Cluster pulse: the OpenShift router (`haproxy_backend_http_responses_total`, 4xx/5xx classes) as an ingress
  source.

### Changed
- `egress_exclude_namespaces` accepts `*` wildcards; `openshift-*` is now in the default list.

## [0.12.3] — 2026-11-16

### Fixed
- **Cluster pulse returned HTTP 500 when Prometheus could not be reached** (wrong address, a NetworkPolicy without
  an egress rule to it). Every panel failed and the page read values a failed panel does not have. A missing value
  now reads as empty: the page opens and each panel says that Prometheus did not answer.

## [0.12.2] — 2026-11-16

### Added
- **Watch: unusual outbound transfer (possible data leak).** A new trigger, `egress`, reads cAdvisor's
  `container_network_transmit_bytes_total` from the environment's Prometheus source, sums it per namespace and
  workload (pod name without its ReplicaSet/DaemonSet suffix) and fires when a workload sends at least
  `egress_min_mb` (default 500) in one interval and `egress_factor` (default 5) × its 7-day average. The event names
  the workload, the volume and the factor (`egress:<namespace>/<workload>`); a transfer the same workload already made
  at half the size or more in the last 7 days is kept silent as *recurring* (backups, sync jobs). Cluster plumbing
  namespaces are left out (`egress_exclude_namespaces`; `-` leaves out nothing). Volume only, never content. **Off by
  default**; the checkbox in Settings → Watch needs `sources.prometheus`.
- **Cluster pulse page** (`/e/<env>/pulse`, menu entry only where `sources.prometheus` is set): security-relevant
  signals from Prometheus for the last 24 h against the daily average of the six days before — outbound transfer per
  workload, ingress 401/403/404/5xx and the routes behind them (Kong, Traefik or ingress-nginx), Kubernetes API reads
  of secrets, DNS volume and NXDOMAIN share, CPU outliers against their own average, restarts and termination
  reasons, cert-manager certificates (days left, not ready) and scrape targets that are down. Every panel has a
  fixed-threshold status; a missing metric or a failing query only affects its own panel. Cached for a minute.
- The AI round may suggest `egress_factor`, `egress_min_mb` and `spike_min_level`; the prompt tells it to check what
  a workload normally sends before calling a transfer a leak.

### Changed
- About page: the name card says what inspired the name — *Astronomers cover the Sun to see its corona. Occultera
  covers the noise, so the threat stands out.*

## [0.12.1] — 2026-11-16

### Changed
- **The watch's sudden-increase trigger names what it saw and stops firing on scheduled scans.** It counted every
  alert, so a registry scan on one Windows desktop (rules 750–752, level 5), the vulnerability detector closing CVEs
  after an update (23502, level 3), an SCA run or rootcheck sent "2,109 alerts in 5 min — 12.5× the usual" without
  saying what it was. Now
  - only alerts at `spike_min_level` (default **7**) and above count, and the scan groups `syscheck`, `sca`,
    `vulnerability-detector`, `rootcheck`, `syscollector`, `ciscat`, `oscap` are left out
    (`spike_exclude_groups`; `-` leaves out nothing);
  - the window is compared with the **7-day** average of the same filter (was 24 h); `spike_min` defaults to 50
    (a stored 500 from an older version moves to 50 unless the new level was saved too);
  - the event names the rules that make up the burst (description, count, agents) and its key is the main rule,
    `spike:<rule id>`, so it can be muted (`rule:<id>`) or filed as baseline like any rule event;
  - a burst the same rules already produced in a window of the same length during the last 7 days is kept
    silent as **recurring** (still listed on the watch page and judged by the AI round).
- Settings → Watch: new fields *count alerts from level* and *leave out these groups*.

## [0.12.0] — 2026-11-16

The project is now called **Occultera** — *Find the signal in the dark.* No functional changes.

### Changed
- **Name and home.** The repository moved from `dururustem68/wazuh-daily-triage` to
  [`occultera/occultera`](https://github.com/occultera/occultera); GitHub redirects the old address. New images are
  published as `ghcr.io/occultera/occultera`; images up to 0.11.1 stay at `ghcr.io/dururustem68/wazuh-daily-triage`.
  The Helm chart is now called `occultera` (chart 0.4.0, `deploy/helm/occultera`) and is published at
  `https://occultera.github.io/occultera` (`helm repo add occultera …`).
- **Backup archives** use a new marker and format (`occultera-backup`), the file name
  `occultera-<env>-<time>.occbak` and the default S3 key prefix `occultera`. Archives written by 0.11.x cannot be
  imported; take a new backup after the upgrade.
- The masking-profile export carries `format: occultera-mask-profile`.
- **Logo and favicon.** A total eclipse with one bright flash at the rim, locked on by the watch
  (`app/static/icon.svg`, `app/static/logo.svg`, `docs/assets/`). The About page shows it with a link to the new wiki
  page *Name and logo*.
- **Visible name.** Page titles, footer, PDF reports, notification titles (`[Occultera] <env> — …`), the Discord
  user name, the MCP server name (`serverInfo.name: occultera`) and its `WWW-Authenticate` realm. Mail filters
  that match `[Wazuh Daily Triage]` in the subject must be updated. Environments that set `title:` in their
  configuration keep their own title.
- Python package name `occultera`; OCI image title `occultera`.

### Added
- About page: a MITRE ATT&CK row that opens each environment's matrix.

### Unchanged on purpose
- Environment variables (`WDT_*`), index names (`daily-triage-*`), metric names (`wdt_*`), the Kustomize
  resource names and the rule group written to Wazuh (`wazuh-daily-triage`). Existing Kustomize and Compose
  installations upgrade in place; no data moves.

## [0.11.1] — 2026-11-12

### Fixed
- **Rule deployment behind an SSO proxy returned HTTP 502** although the deployment went on: a deployment
  (manager restart, verification, logtest) takes about a minute, oauth2-proxy waits 30 s. Long operations now run
  as **background jobs** (`app/jobs.py`): rule deploy / remove, connection test, incident draft and *What would it
  do?* answer `202 {"job", "poll"}` and the page polls `GET /api/e/<env>/jobs/<id>`. The checks that can refuse a
  deployment still answer immediately (403 / 400 / 404 / 409). `?wait=true` keeps the synchronous answer for API
  clients. Double clicks reuse the running job.
- **Frequency and correlation rules always failed the logtest step** and were rolled back: one logtest event can
  only reach the parent rule. Samples of rules with `frequency`, `if_matched_sid` or `if_matched_group` are now
  replayed `frequency + 2` times (at least twice, at most 64) in one logtest session (token); the step shows the
  event the rule fired on. The manual commands say how many times to paste the sample.

### Added
- Live deployment progress: each step appears as it happens; elapsed time is shown.
- The deployment record is stored as *running* before anything is written; a restart in the middle marks it
  **interrupted** at start-up (critical log line) instead of leaving it stuck. A job that is cancelled at shutdown
  is audited as `interrupted`.
- Graceful shutdown waits for running jobs (`JOB_DRAIN_SECONDS`, default 400); `terminationGracePeriodSeconds: 420`
  in the base manifest and the chart (`terminationGracePeriodSeconds` value).
- The browser explains a gateway error page (502 / 503 / 504 without JSON) as a proxy time-out — the operation may
  still be running — instead of `HTTP 502`; job polling rides out short network or proxy interruptions.

### Changed
- `POST …/deploy`, `…/undeploy`, `…/check`, `…/f/<id>/incident` and `GET …/whatif` return `202` with a job.
  Chart 0.3.1.

## [0.11.0] — 2026-11-11

### Added
- **Dashboard.** The start page is a dashboard: per-environment tiles, key figures (alerts, high level, critical,
  agents, waiting recommendations, open questions) with trend lines and the change against the previous period,
  alert volume over time, severity bands, top rules / agents / source addresses and the ATT&CK tactic strip, for
  24 h, 7 or 30 days. Deterministic, cached for a minute. The work queue (inbox, questions, rule changes, open
  items) stays below.
- **MITRE ATT&CK page** (`/e/<env>/attack`): tactic × technique matrix with heat colours, change against the
  previous period, techniques seen for the first time in 30 days, techniques that disappeared, tactics without
  alerts. Cells link to attack.mitre.org.
- **ATT&CK on findings.** Findings get `mitre` (technique ids) from the rules' `<mitre>` blocks and from the model
  (new optional `mitre` field in `submit_report`, validated), plus `mitre_tactics`; shown as tags in the report and
  the inbox.
- **SSO roles from groups.** Behind an SSO proxy the group header (`X-authentik-groups`, `X-Forwarded-Groups`,
  `X-Auth-Request-Groups`, `Remote-Groups`; `GROUP_HEADER`) decides the role: `SSO_ADMIN_GROUPS` → administrator,
  `SSO_VIEWER_GROUPS` → read-only viewer, anyone else → `SSO_DEFAULT_ROLE` (`viewer`; `deny` when viewer groups are
  listed). The permission matrix and `ADMIN_ENVS` / `VIEWER_ENVS` now apply in SSO mode too; the audit trail
  records the role.
- Server-rendered SVG charts (`app/charts.py`): no JavaScript library, no change to the Content-Security-Policy.
- **MCP over stdio**: `python -m app.mcp_stdio` serves the same tools as `POST /mcp` in one process, one JSON-RPC
  message per line. With `WDT_DEMO=true` it needs nothing else (synthetic data, sample AI round), so any stdio MCP
  client can try the tools with `docker run -i --rm -e WDT_DEMO=true <image> python -m app.mcp_stdio`, and MCP
  directories can start the server to list its tools. Logs go to stderr.
- `glama.json` (maintainer entry for the Glama MCP directory).

### Changed
- **New interface:** sidebar navigation with the environments and the user's name and role, a cleaner layout,
  light and dark themes. The report's hourly bars are an area chart.
- **SSO users are no longer administrators by default.** Set `SSO_ADMIN_GROUPS` before upgrading, or
  `SSO_DEFAULT_ROLE=admin` for the previous behaviour. Startup warns when no administrator group is set.
- The demo alerts carry ATT&CK mappings.
- Helm chart 0.3.0.

### Documentation
- **Wiki restructured around tasks.** Twelve new pages (English and Turkish): *Getting started* (from the demo to
  a checked first report), *User guide*, *Rule lifecycle*, *Kubernetes*, *Security model* (with a data-flow
  table), *Security checklist*, *Troubleshooting*, *Upgrade*, *Compatibility* (tested / expected / not
  supported), *Development*, *Scenarios* and *FAQ and glossary*. The home page (English, Turkish, Spanish, French)
  says what the tool is and is not and has a documentation map; the sidebar is grouped by task.
- **README shortened** in all four languages: what it is, quick start, security in short, and links to the wiki
  instead of repeating it.
- Wiki for 0.11: the dashboard and the ATT&CK page in the *User guide* and *Features*, SSO roles in *SSO proxy
  authentication*, *Viewer mode* and *Configuration*, upgrade notes, new screenshots.
- Corrections: `docs/compatibility.md` and `docs/architecture.md` listed ServiceNow (the ticket integrations are
  Zammad and Jira) and Python 3.11–3.13 (CI covers 3.11–3.15); the Kustomize example pinned `v0.7.0`; the
  *Features* page said startup refuses a shared deploy account (it warns; it refuses an empty or example
  password).

## [0.10.1] — 2026-11-10

### Changed
- **Personal-data masking is on by default** (`privacy.mode: mask`, also for `PRIVACY_MODE` in single-environment
  mode). Until now an installation without a `privacy:` block sent personal data to the AI provider unmasked.
  Reports keep the real values; set `privacy.mode: off` explicitly to switch masking off. When `PRIVACY_SALT` and
  `APP_SECRET` are both empty, startup warns that pseudonyms change on every restart.


### Fixed
- **Demo with Docker Compose did not start** when `WDT_DEMO=true` was added to a copy of `.env.example`
  above its `WDT_DEMO=false` line (the last definition wins) — the container exited with
  "no config file and WAZUH_INDEXER_URL is not set". The demo now has its own `.env.demo`
  (`cp .env.demo .env`), `.env.example` no longer sets `WDT_DEMO`, and the startup error says what to do.
- **Audit trail with Docker Compose**: `./logs` was created by Docker as root, so the app user could not
  write the audit file. `docker-compose.yml` now uses the named volume `audit` (move an existing
  `./logs/audit.jsonl` into it if you want to keep it).

### Added
- **Demo sample data**: the demo starts with a finished report, the watch switched on with judged events
  (successful login after failed attempts, Active Response, lost agent, watched groups), tuning suggestions and
  a masking profile with a custom detector. `WDT_DEMO_SEED=false` starts it empty.

### Documentation
- Wiki home page: the project as an on-call companion (the watch first, the AI round second), with what
  leaves the installation (pseudonyms only) and the MCP server up front; the home page also in Spanish and French.
- Wiki updated for 0.10: new pages *Watch* and *Backup* (English and Turkish), and the watch, settings page,
  masking profile, per-environment pseudonyms, MCP rate limit and proxy checks on the existing pages.

## [0.10.0] — 2026-11-10

### Added
- **The watch** — rule-based alerts between AI rounds, without calling the model. Every few minutes local
  rules look for: alerts at a critical level, watched rules and groups, Active Response, a successful login
  after failed attempts from the same source, a sudden increase in volume and agents that stopped reporting.
  Events are sorted out (mute list, known noise from the knowledge base, repeat window), announced at once
  as "rule-based alert — not reviewed by AI" and kept in `<prefix>-events`. Off by default
  ([wiki: Watch](https://github.com/occultera/occultera/wiki/Watch)).
- **AI round**: the scheduled run receives all watch events in one call and returns a verdict per event
  (`event_verdicts`) plus tuning suggestions. A suggestion changes nothing until an administrator accepts it.
  The round times (one or two a day) can be set in the UI.
- **Settings page** (`/e/<env>/settings`, admin only): watch triggers and thresholds, notification channels
  (chosen among the configured ones — no address or key is entered in the UI), quiet hours, AI-round times,
  masking profile, backup. Stored in `<prefix>-settings`; every change is audited.
- **Masking profile**: the standard profile is fixed; a site adds its own detectors (`x_…`), exceptions and
  can switch off non-secret detectors (confirmation + audit). Preview, YAML import/export, and each run
  records the profile version. Custom patterns are compiled with RE2 when `google-re2` is installed,
  otherwise only a conservative subset is accepted and timed against repetitive input.
- **Backup** ([wiki: Backup](https://github.com/occultera/occultera/wiki/Backup)): encrypted export (scrypt + AES-256-GCM) as a download and
  optionally to S3; import with a preview and "add what is missing" / "overwrite"; automatic backups only
  with S3 and `BACKUP_PASSPHRASE`; reminder after 30 days. Imported rule drafts need approval again.
- **Storage safety**: a missing storage index is no longer recreated silently — the loss is recorded, raises
  a critical flag, a banner and a notification until acknowledged. The settings page reports a risky
  `storage_prefix` and any ISM policy that would delete the application's indices, with the date.

### Security
- **Pseudonyms are per environment**: a token created for one environment no longer resolves in another
  (MCP clients, shared installations).
- **Client address**: login throttling and audit use the real client behind `TRUSTED_PROXIES` instead of the
  proxy's address. **`/mcp` is rate limited** (`MCP_RATE_PER_MINUTE`, default 120) and locks an address out
  after repeated wrong tokens.
- **SSO mode verifies the proxy**: a request without a user header is refused (`SSO_REQUIRE_USER`, default
  on); `TRUSTED_PROXIES` restricts the peers and `PROXY_SECRET` requires a shared header. Production startup
  warns when neither is set. The Helm chart's NetworkPolicy is **on by default**.

### Upgrading
- New dependency: `cryptography` (already in the image).
- **SSO (`AUTH_DISABLED=true`)**: make sure your proxy forwards one of the `USER_HEADER` headers; otherwise
  every page answers 401 after the upgrade (`SSO_REQUIRE_USER=false` restores the old behaviour).
- **Helm**: `networkPolicy.enabled` is now `true`. Set `networkPolicy.ingressNamespace` to your ingress
  controller's namespace or the UI becomes unreachable.
- Two indices are created on first start: `<prefix>-events`, `<prefix>-settings`. The indexer user needs the
  same rights on them as on the existing `<prefix>-*` indices; reading ISM policies is optional.
- Nothing changes in behaviour until the watch is switched on in the settings page.

## [0.9.2] — 2026-11-10

Security hardening after a code review; no new features. **Read "Upgrading" before you roll it out.**

### Security
- **Pseudonym key**: personal-data pseudonyms were an HMAC with the built-in key `wdt-privacy` whenever
  `APP_SECRET` was unset (typical behind an SSO proxy), so a token could be checked against a guessed value.
  There is no built-in key any more: `PRIVACY_SALT`, else `APP_SECRET`, else a random key per process (with a
  startup warning). Tokens are 64 bit instead of 32 (`<email:3f9a1c2b7d4e9a10>`), which also removes
  collisions inside the token registry.
- **Cross-origin writes**: every state-changing request must come from the application's own origin
  (`Sec-Fetch-Site`, else `Origin`/`Referer` against `Host`/`X-Forwarded-Host`/`WDT_TRUSTED_ORIGINS`).
  Previously a page on a sibling sub-domain could trigger body-less POSTs (undeploy, promoted, liveness,
  check, notify-test) in SSO mode. Clients without browser headers (curl, scripts) and `/mcp` are unaffected.
- **Permissions fail closed**: a state-changing route without a permission mapping now needs `admin` instead
  of `read`; a test enumerates every route so a new one cannot be forgotten.
- **Error texts**: the model and MCP clients get an error category and a reference (`{"error", "kind",
  "ref"}`) instead of the exception text (endpoint URLs, index names, raw indexer/API responses). The full
  text and traceback are in the log under the same reference.
- **Lucene `query` argument**: fields named inside the free-text query pass the same allow-list as the
  structured filters (including `_exists_:`), field patterns and leading wildcards are refused, regular
  expressions and wildcards are bounded. `query.extra_fields` accepts sub-trees (`data.win.*`).
- **Indexer queries** carry a server-side `timeout` just below the client timeout; a partial (`timed_out`)
  answer is an error instead of a silent undercount.
- **SMTP**: in production `email.security: none` with a username is refused (password in clear text),
  without one it warns (`WDT_ALLOW_INSECURE_SMTP=1`); `verify_tls: false` is refused unless
  `WDT_ALLOW_INSECURE_TLS=1`. An unknown `security` value no longer silently means "no encryption".
- **Audit trail fails closed**: with `AUDIT_STRICT` (default on in production) state-changing requests and
  MCP `propose_knowledge` answer 503 while the audit file cannot be written. Outside strict mode every lost
  record is logged and counted (`wdt_audit_write_failures_total`) instead of one warning per process.
- **Credentials in logs**: `httpx` logged every request line at INFO, including the Telegram bot token and
  whole webhook URLs. Its loggers are now at WARNING, a filter on the log handler scrubs tokens in URLs and
  `Authorization` values, and notification errors (log, run record, "test notification" result) are scrubbed.

### Upgrading
- Set `PRIVACY_SALT` (or `APP_SECRET`) if masking is on and neither is set, otherwise pseudonyms change at
  every restart. Rotate the Telegram bot token / webhook URLs if your pod logs were shipped anywhere.
- Production with `email.verify_tls: false`, or `email.security: none` plus a username, **refuses to start**.
- Behind a proxy that rewrites `Host` without sending `X-Forwarded-Host`, old browsers without
  `Sec-Fetch-Site` need `WDT_TRUSTED_ORIGINS=https://your.public.host`.
- If the model used fields outside the allow-list in `query`, add them to `query.extra_fields`.

## [0.9.1] — 2026-11-06

### Fixed
- **`<srcip>`/`<dstip>` in rule drafts**: Wazuh accepts only an IP address or CIDR block there (optionally `!`),
  but drafts such as `<srcip type="pcre2">^192\.168\.68\.(52|53)$</srcip>` passed `validate_rule_xml` and only
  failed at `wazuh-analysisd -t`. The rule parser (approve/deploy, "What would it do?") now rejects them with a
  hint (`192.168.68.52/31`, or one element per address), `validate_rule_xml` warns, and the AI prompt explains it.
- **"What would it do?" with several `<srcip>`/`<dstip>`**: they are now combined with OR, as Wazuh does
  (previously AND, so such drafts looked like they matched nothing).
- **Inbox hid waiting rule drafts**: an `expected`/`measurement` finding that carries a rule draft now appears in
  the inbox and in the waiting-decision reminder; without a draft they stay out as before.
- **Inbox hid new findings after an unrelated decision**: a decision on one finding settled every later finding
  that shared a single rule id (e.g. 2501). Decisions now settle a finding only when the rule sets mostly
  coincide (Jaccard ≥ 0.5); grouping across runs stays as fuzzy as before.

### Added
- **`health_accept`** (`HEALTH_ACCEPT`): warning flags you already know about (e.g. `vuln_overdue`) are shown as
  "accepted" and no longer turn every run's health into "warn", so a real warning stands out again. Critical
  flags (SIEM silent, daemons down, red indexer, disk ≥ 90 %) are never downgraded.
- **`ignore_agents`** (`IGNORE_AGENTS`, fnmatch patterns): retired or personal machines left out of the
  "agents not active" flag; they stay in the collected data.

### Changed
- CI also tests on Python 3.15, the version of the Docker base image.

## [0.9.0] — 2026-11-02

### Added
- **"What would it do?" for rule drafts** — replays a child-rule draft (`if_sid`) against the last 14 days of real
  alerts before anything is deployed: estimated alerts per day it takes over, the new level, how many of them
  were at or above the high level (before → after), top agents / source IPs / log locations, matching examples
  and parent alerts it would *not* match. `<match>`/`<regex>` (OS_Match, OS_Regex, PCRE2), `<field>`, `<srcip>`,
  `<user>`, `<url>`, `<location>`, `<decoded_as>` … are evaluated on a random sample (exact when the parents had
  ≤ 2 000 alerts); CDB lists, time windows and frequency are listed as not evaluated. Button on every rule draft,
  `GET /api/e/{env}/k/{id}/whatif`, and the read-only tool **`simulate_rule`** — the AI is told to run it before
  proposing a draft and to put the numbers in the proposal (also available over MCP).
- **Noise map** (`/e/{env}/noise`, no AI): the busiest rules of the last 1/7/14/30 days with alerts per day,
  share of all alerts and of the high-level band, change against the previous period and the dominant agent /
  location; a 28-day daily chart of all vs high-level alerts; level-reduction candidates (high level and ≥ 5 %
  of the high band or ≥ 100 a day). Per rule: **Ask AI for a draft** (queues a request the next run answers with
  a measured child rule) or **Skeleton draft** (an editable child rule in the knowledge base, next free id).
- **Reminder for waiting decisions**: on weekdays after `notify.pending_time` (09:30) one message per environment
  lists the recommendations that have waited longer than `notify.pending_days` (7) — label, severity, age and how
  often they were seen. Teams cards get buttons that open the inbox and the three oldest items directly
  (`/e/{env}/inbox?key=…`); Slack gets the same links. Once a day, also across restarts and replicas.
  `NOTIFY_ON_PENDING`, `NOTIFY_PENDING_DAYS`, `NOTIFY_PENDING_TIME`. The inbox marks items older than 7 days.

### Security
- CodeQL `py/polynomial-redos` (3 alerts) in the knowledge TXT import: the `[kind] title`, `rules:` and `key:`
  lines are now parsed with plain string operations instead of regular expressions, so a crafted upload cannot
  make the parser backtrack. A regression test feeds 200 000-character hostile lines.

## [0.8.0] — 2026-10-28

### Added
- **Personal data protection (GDPR / KVKK)** — `privacy:` per environment, [docs/privacy.md](docs/privacy.md).
  - `mode: mask` pseudonymises personal data at the **LLM boundary**: system prompt, collected summary and tool
    results. E-mail, phone, Turkish/Belgian/French national IDs, IBAN, card numbers (validated by check digits)
    and, optionally, IP addresses (`ips: public|all`) become stable pseudonyms such as `<email:3f9a1c2b>`; secrets
    (passwords, tokens, JWTs, private keys, AWS keys) are removed irreversibly. Tool arguments and the model's
    answer are mapped back, so tools keep working and reports show real values to the reviewer. MCP output is
    masked the same way. `redact: true` still works and means `mode: mask`.
  - `detect: true` (default) scans a sample of every window's alerts (`detect_sample`, default 1000, spread over
    the busiest log locations) for personal data stored in clear text — including rules that copy it into
    `rule.description`. A `personal_data` flag and a report section name the source (rule × agent × location,
    masked example), and the model recommends masking at the source.
- `list_reports` / `get_report` (UI tools and MCP) include `status`, `error`/`ai_error`, model and steps, so a
  failed run can be diagnosed remotely.

- **Simple knowledge import**: download a template (TXT, Excel CSV or YAML) from the knowledge page, fill it in
  with Notepad or Excel and upload it. TXT is one `[kind] title` block per entry with an optional `rules:` line;
  kind names are accepted in the UI languages (`karar`, `gürültü`, `ders` …). `GET /api/kb/template?fmt=`.
- **About page** (`/about`): version, documentation links and, per environment, which features are on (schedule,
  model, rule deployment, privacy, extra sources, liveness, notifications, tickets, MCP), plus MCP setup for
  Claude Desktop. No secrets are shown.
- When rule deployment is off, the **Deploy** button is shown disabled with a link to the setup guide instead of
  being hidden.

### Changed
- **Navigation moved to a top toolbar**: dashboard and environments in the first row, the current environment's
  pages (inbox, reports, knowledge, audit) in the second; About, language and logout on the right. More room for
  wide tables; scrolls horizontally on phones.
- The recommendation inbox merges the same finding across runs even when the model rewords the title, changes the
  label between `real_incident`/`investigate`/`detection_gap` or adds a rule id (rule or agent overlap, or title
  similarity when there are no rule ids).
- With a YAML config, `APP_LANGUAGE` and `TZ` now apply when the file has no `app:` block (previously only in
  variable-only mode, so a deployment setting `APP_LANGUAGE=tr` still got English reports).

### Fixed
- A `seed_file` that is not a list of `{kind, title, body}` entries (e.g. a free-form YAML document) crashed the
  first run or was silently ignored; it is now skipped with a warning naming the file, and invalid entries are
  skipped individually.
- Redaction turned run ids into `env-<card?>abc123` (the 14-digit timestamp looked like a card number), which made
  `get_report` fail with an indexer 400. Card numbers now need a valid Luhn check **and** an issuer prefix, and
  digits glued to an identifier (`-`, `_`, `/`, `:`) are never masked.

### Fixed
- `.github/workflows/ci.yml` was invalid YAML — an unquoted colon in the `mypy` step name — so GitHub created the
  run under the file path with **no jobs**. The name is quoted now and `tests/test_ci.py` parses every workflow in
  `pytest`, before the push.
- The CodeQL workflow re-added in 0.7.0 collided with GitHub's default setup ("CodeQL analyses from advanced
  configurations cannot be processed when the default setup is enabled"). Removed again, so default setup keeps
  scanning python, actions and javascript-typescript.
- The container image refused to start with `WDT_DEMO=true` alone: the image sets `WDT_CONFIG` globally, so demo
  mode looked for `/app/config/environments.yaml` and failed with "no config file and WAZUH_INDEXER_URL is not
  set". `config_path()` now falls back to `config/demo.yaml` and logs the fallback once.
- `test_inbox_dedupe_and_act` could fail depending on the wall clock: demo alerts are generated once relative to
  "now" while the run window ends at the start of every run, so an hourly alert sitting exactly on the window
  start dropped out of the second run. The test now freezes the clock.

## [0.7.0] — 2026-10-27

### Added
- **Copy buttons** on every finding and question: one click copies title, classification, evidence, recommendation,
  agents, rules and the read-only commands as plain text (tickets, mail, terminal). The copied text now starts with
  the environment and report time, the button confirms through an `aria-live` region, and payloads are capped at
  12 000 characters so a large rule draft cannot bloat the page.
- **Run retention** (`run_retention_days`, default `0` = keep forever): old run documents are pruned once a day;
  the knowledge base (decisions, baselines, lessons) is never deleted.
- **README** in English, Turkish, German and Spanish, with a language switcher in each file.
- **`/readyz`** readiness endpoint next to `/healthz` (liveness). Readiness covers startup and configuration only —
  deliberately no Indexer call, so a Wazuh outage never removes the UI that explains it. Kubernetes and Helm probes
  use `/readyz` for readiness and `/healthz` for liveness.
- **Storage failures are visible**: a failed read on a page now logs the request id and renders a warning banner with
  the failing message instead of silently showing an empty list.
- **Coverage gate** at 80 % (`fail_under`) and a gradual, non-blocking `mypy` run in CI for the web layer and small
  modules.

### Changed
- **Web layer split** out of `main.py` into `app/web/` (`auth`, `pages`, `api`, `common`, `ui`); `EnvRuntime` lives in
  `app/services.py` and report normalisation in `app/reporting.py`. `main.py` now only builds the app, the lifespan and
  the liveness/readiness/metrics endpoints; existing imports keep working through re-exports.
- **Runtime split** into focused mixins: `runs`, `review`, `ruledeploy`, `incident_ops`, `diagnostics`,
  `knowledgeio` and `scheduler`; `runtime.py` keeps only the composition and the shared caches (~90 lines). Existing
  imports (`normalize_report`, `_compact`, `demo_enabled`, `build_sources`) are re-exported.
- **`ToolBox` mode** is typed as `Literal["triage", "tools", "mcp"]` and a failing tool call is logged with its
  traceback (the model still gets a short error and the run continues).

### Fixed
- **Timezone data is a declared dependency** (`tzdata`): `python:3.12-slim` has no system zoneinfo, so a clean
  install could fail at startup. The configured timezone is now validated when the config is loaded.
- **i18n parity is enforced** for all four catalogues at import time, not only English/Turkish.

### Removed
- **Chat feature** (page, API endpoints, store index and prompts). Findings and questions are now handled in the
  report, the recommendation inbox and the incident record instead.

## [0.6.4] — 2026-10-27

### Fixed
- The audit page now has a single **PDF** button (server-rendered); the second browser-print button produced a
  different layout and was removed.

## [0.6.3] — 2026-10-27

### Added
- Notification channels **Slack**, **Discord**, **generic JSON webhook** and **ntfy** (push), alongside
  e-mail, Telegram and Teams — configurable per channel via `notify:` or `SLACK_WEBHOOK_URL`,
  `DISCORD_WEBHOOK_URL`, `WEBHOOK_URL`/`WEBHOOK_TOKEN`, `NTFY_TOPIC`/`NTFY_TOKEN`.
- **Spanish** and **German** UI (`es`, `de`), selectable from the language menu; the report language follows.
- **Helm chart** in `deploy/helm/wazuh-daily-triage` (hardened deployment, optional read-only RBAC, ingress and
  network policy), linted and rendered in CI.
- **Jira ticketing** next to Zammad for incident record drafts (`incident.jira`, basic auth + ADF description).
- **PDF export** of the monthly audit report (`/api/e/{env}/audit.pdf`, reportlab, pure Python) with a bundled
  Unicode font so Turkish/Spanish/German render correctly.
- **Read-only viewer role** — an optional `VIEWER_PASSWORD` signs in to view everything but change nothing; the
  session cookie now carries the role and mutating requests are rejected for viewers.

### Changed
- CI runs a **dependency audit** (`pip-audit`, non-blocking) and releases attach an **SPDX SBOM** artifact;
  CodeQL comes from GitHub's **default setup** (the custom workflow was removed — advanced configurations cannot
  upload SARIF while default setup is enabled).
- The Helm chart is published to a GitHub Pages Helm repository (`helm repo add wazuh-daily-triage …`) by a
  self-contained `helm package` + `helm repo index` workflow.
- Added `ROADMAP.md`.

### Fixed
- `pypa/gh-action-pip-audit` was pinned to a non-existent tag (`v1.1.1`), which failed every `test` matrix job.
- The chart-release workflow failed at the `chart-releaser` step; replaced with an explicit publish script.
- The monthly audit PDF was redesigned (title band, KPI cards, zebra tables, page footer).

## [0.6.1] — 2026-10-27

### Security
- Rule XML is parsed with `defusedxml` (no DTDs / entity expansion — CodeQL "XML internal entity expansion").
- Rule-draft extraction uses plain string operations instead of backtracking regular expressions
  (CodeQL "polynomial regular expression"); input is capped at 200 KB.
- The language cookie is written from the server's own list of codes, never from request data.
- Dependency added: `defusedxml`.

## [0.6.0] — 2026-10-26

### Added
- **MCP server** on `POST /mcp` (Streamable HTTP, JSON): every read-only tool for every environment, plus
  `list_environments`, `inbox`, `audit_report`; `propose_knowledge` creates proposals only. Off unless
  `MCP_TOKEN` is set (bearer token). `tools/mcp_bridge.py`: stdio bridge for Claude Desktop (stdlib only).
- **Prometheus, Loki and Kubernetes tools** (`sources:`): PromQL instant/range, LogQL, Kubernetes pods / nodes /
  events / workloads / jobs / services / ingresses / PVCs and pod logs — read-only, never secrets/configmaps,
  optional namespace allow-list; shown in the connection test. `components/rbac-readonly` for in-cluster access.
- **Anomalies** (no AI): rule × agent spikes against the previous 14 days (z-score) and rules new on an agent;
  in the report and given to the AI first.
- **Incident record drafts** from any finding (report and inbox): the AI fills an incident template with
  evidence it queries itself; editable, downloadable, saved on the finding; optional internal **Zammad** ticket
  (`incident.zammad`). Custom template via `incident.template_file`.
- **Evaluation**: `python -m app.eval cases.yaml [--model …] [--repeat N] [--out …]` replays past windows and
  scores recall, noise reported as incidents, steps, tokens and time; nothing is stored.

## [0.5.0] — 2026-10-26

### Added
- **Live verification** of rule drafts: after every run (and with **Check live**) a deployed, approved or
  promoted draft is checked against real events since it was applied — "confirmed live N×" or "not seen for
  N days". The state is shown on the card and given to the AI.
- **Make permanent** (promotion package): rule block with provenance, a script for `host` or `kubernetes`
  (backup → append → `wazuh-analysisd -t` on the running manager → `kubectl apply -k` / restart → loaded?),
  and a draft § for an alert catalogue; refuses while the draft is still in `rule_deploy.file`. **Mark as
  promoted** records who/when/where. Configure with `promote:`.
- **Mail channel saturation** (`mail: {alert_level, max_per_hour}`): saturated hours, the flooding rule, and the
  other rules that may never have been mailed; `mail_saturated` flag.
- **Agent coverage**: agents by status, version (drift from the manager) and node; `inventory` /
  `inventory_file` → expected-but-missing and unexpected agents.
- **Vulnerability SLA** (`vuln_sla`, default Critical 15 / High 30 / Medium 90 days) from
  `vulnerability.detected_at`: overdue counts, agents, packages, oldest.
- **Monthly audit report** (`/e/{env}/audit`, Markdown export): alert volume per day, top high-level rules, runs,
  findings and decisions, rule changes, decisions/baselines changed, SIEM outages (liveness history), coverage,
  vulnerability SLA, open items. Printable (print CSS).
- Liveness keeps an outage history (problem start/end) for the audit report.
- **Copy details** on every knowledge entry: the entry, deploy result / errors and rule XML as plain text.
- **Edit** on a rule draft also edits its rule XML (e.g. move the ID into the allowed range).

### Fixed
- Rule deployment no longer rolls back drafts whose logtest sample cannot be replayed: children of
  manager-internal events (rootcheck, FIM/syscheck, SCA, vulnerability detection, agent status) skip logtest
  ("confirm on the next real event"), and a `match` sample that no rule matches at all is reported as
  inconclusive (`?`) instead of failed. A sample caught by another rule still fails and rolls back.
- Rule-draft tests accept the original `location`; the agent is told not to add logtest samples for internal events.
- **Edit** on a knowledge entry failed with "invalid status" (title/body changes were never saved).
- Draft analysis checks existing rules even when the ID is outside the allowed range, so an ID collision is
  reported together with the range error.

## [0.4.4] — 2026-10-26

### Added
- **"Discuss in chat"** on every knowledge base entry: opens a chat with the entry, its rule XML and — when the last
  deployment failed — the failed steps, so the draft can be corrected (`POST /api/e/{env}/k/{id}/chat`).

### Fixed
- Rule deployment: when Wazuh refuses the upload, nothing has been written — the run now stops with
  "nothing was changed" instead of attempting a rollback that fails the same way and reports
  "rollback FAILED — check the manager now". A permission error names the missing RBAC grant.

### Docs
- `rules:delete` on `rule:file:<file>` is needed for every deploy (overwrite), not only for the first rollback.

## [0.4.3] — 2026-10-26

### Added
- **Liveness check** every `liveness.interval_minutes` (default 10, no AI): indexer unreachable or red, API
  unreachable, required daemon down, SIEM silent, indexer disk ≥ 90 %, cluster not running. Notifies when a
  problem starts, reminds every `repeat_hours` and says when it recovered; status pill and problems on the watch
  board; `POST /api/e/{env}/liveness` runs it on demand. The daily run no longer repeats these health flags.

## [0.4.2] — 2026-10-26

### Changed
- **Watch board** is now a work list per environment: recommendations waiting for a decision (with detail and
  server checks), questions waiting for an answer (answer inline), rule changes (proposed / deployed / failed),
  requests and open items, other knowledge proposals — collected across recent runs, not per report.

### Added
- **Kubernetes components** (`deploy/kubernetes/components/`): `networkpolicy`, `ingress-nginx` (TLS via
  cert-manager, IP allow-list and oauth2-proxy options) and `ingress-traefik-authentik` (Traefik IngressRoute +
  Authentik forward auth). The example overlay now covers notifications, two runs a day and rule deployment;
  CI builds the overlay with every component. `base/networkpolicy.yaml` moved to the component.

## [0.4.1] — 2026-10-26

### Fixed
- **"The model did not submit a report" / empty findings:** a report cut off by the output limit (invalid JSON) or
  missing its summary used to be accepted as an empty report. `submit_report` now rejects it with instructions,
  the model resubmits a compact version; after the tool budget up to two extra calls force `submit_report`
  (`tool_choice`, skipped automatically where unsupported). If there is still no valid report, the run keeps
  the deterministic findings and says why.
- A failed login of the rule-deployment user is shown as a failed deployment ("nothing was changed").
- Rule deployment refuses drafts whose parent rule sits in a custom file that loads later (alphabetical
  `etc/rules` order) and suggests a file name.

### Added
- **Watch board:** per environment, the recommendations waiting for a decision (across recent runs, urgent
  first) and pending knowledge proposals — each links straight to the item. Critical health flags on top.
- Run summary notifications list the most important waiting items, not only this run's counts.
- Knowledge base: the environment context file is shown under "Context".

## [0.4.0] — 2026-10-26

### Changed
- **New interface:** sidebar navigation per environment, page headers, KPI row and section links on reports,
  severity-coloured findings (the colour bar was never shown before), detailed data tables collapsed by default,
  two-column recommendation inbox with progress and large decision buttons, cleaner knowledge base and chat.

### Added
- **Run summary notification** (`on_run_summary` / `NOTIFY_ON_RUN_SUMMARY`, off by default): one short message
  after every run — health, alert counts, findings by label, recommendations waiting. Critical items are still
  sent on their own and the summary is appended to them.
- **Rule deployment notification** (`on_rule_deploy`, on by default): deployed / failed (rolled back) / removed,
  with rule ids and who did it.
- **Knowledge base import / export** in the seed YAML format — "Import / export" on the knowledge page (paste or
  pick a file, preview first) and `python -m app.kb import|export` (stdin works, e.g. through `kubectl exec -i`).
  Re-importing is idempotent: entries match by `key` (or kind + title); `--update` refreshes changed ones.

### Fixed
- docs/rule-deployment.md: `rules:update` must be granted on `*:*:*` (Wazuh rejects a per-file resource with
  "Permission denied: Resource type: *:*").

## [0.3.0] — 2026-10-26

### Added
- **Rule drafts you can ship.** Every rule draft shows copy-paste commands for the manager (backup, append,
  `wazuh-analysisd -t` with automatic restore, restart, verify, roll back).
- **Approve and deploy** (opt-in per environment, `rule_deploy`): writes the draft to one dedicated rules file
  through the Wazuh API with a separate least-privilege user, validates the configuration, restarts the manager
  or cluster, verifies the rule IDs are loaded, runs the draft's two-way logtest events and rolls back on any
  failure. Drafts that silence or lower alerts (level 0, `overwrite`, `no_log`…, lower than the parent) need the
  rule IDs typed as a second confirmation. "Remove from Wazuh" undoes a deployed draft. Who/when/steps are kept
  on the knowledge entry (SSO user header when behind a proxy).
- `propose_knowledge` takes `xml` and `tests` for rule drafts; the demo proposes and deploys one.

### Changed
- The AI sees which drafts are deployed (to measure them), removed, or rejected (not to propose them again).

## [0.2.0] — 2026-10-26

### Added
- **Recommendation inbox:** unreviewed findings of recent runs, one at a time, de-duplicated across runs;
  one decision (acknowledged / false positive / known noise / closed) applies to every occurrence.
- **Manual checks:** findings can carry exact read-only commands to run on hosts the tool cannot reach.
- **"Investigate in chat":** opens a chat pre-filled with the finding and its commands; paste the output and the
  assistant interprets it and gives the next step.
- **Several runs per day:** `schedule.times: ["07:50", "19:50"]` (or `SCHEDULE_TIME=07:50,19:50`).
- **Notifications for critical situations** via e-mail (SMTP), Telegram and Microsoft Teams (Workflows
  webhook); critical health flags, real incidents, critical findings, optionally failed runs; the same item is
  not repeated within `repeat_hours`; "Test notifications" button.

### Changed
- The triage prompt no longer repeats findings the user closed, marked false positive or known noise.

### Fixed
- An empty environment variable (e.g. `SMTP_PORT=`) now falls back to its default instead of failing startup.

## [0.1.2] — 2026-10-26

### Fixed
- LLM calls are retried with backoff on overload / rate-limit / gateway errors (429, 5xx, 529), honouring
  `Retry-After` (`max_retries`, `LLM_MAX_RETRIES`, default 4).
- If the AI provider is still unavailable, the run is saved with the deterministic health flags and data
  instead of failing; open requests are kept for the next run.

## [0.1.1] — 2026-10-26

### Added
- Kubernetes manifests: hardened Kustomize base (single-replica Deployment, Service, optional NetworkPolicy)
  and an example overlay (`deploy/kubernetes`).

## [0.1.0] — 2026-10-25

### Added
- Scheduled and on-demand daily triage per Wazuh environment with deterministic health flags.
- AI diagnosis with read-only tools; Anthropic and OpenAI-compatible providers, per-environment override.
- Reports, knowledge base and chat stored in the environment's own Wazuh Indexer (`daily-triage-*`).
- Questions to the user, finding feedback, AI knowledge proposals with approval.
- Rule draft validation (XML, OS_Regex pitfalls, ID collisions) and logtest.
- Web UI in English and Turkish; connection test in the UI and `python -m app.check`.
- Single-environment configuration from environment variables; mutual TLS; redaction option.
- Demo mode with synthetic data.
- Provider guide for Claude, OpenAI, Gemini, DeepSeek, Azure and local models; `LLM_TEMPERATURE`,
  `LLM_TOKEN_PARAM`, `LLM_REASONING_EFFORT`, `LLM_EXTRA_BODY` variables.
