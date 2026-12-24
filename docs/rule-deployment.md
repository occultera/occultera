# Deploying approved rule drafts (optional)

The AI writes **rule drafts** (`kind: rule_draft` in the knowledge base). For every draft the UI offers:

| Button | What happens | Needs |
|---|---|---|
| **Commands** | A copy-paste shell block for the manager: back up the file, append the rule, `wazuh-analysisd -t` (restores the backup and stops if it fails), restart, verify, how to roll back. | nothing — always available |
| **Approve (do not deploy)** | Marks the draft accepted; the AI treats it as a decision from now on. | nothing |
| **Approve and deploy** | The application writes the rule to the manager itself, validates, restarts and verifies — rolling back automatically on any failure. | `rule_deploy.enabled: true` + a separate API user |
| **Remove from Wazuh** | Removes that draft's block from the file, validates, restarts. | same |

Deployment is **off by default**. With it off the application stays fully read-only towards Wazuh.

## What "Approve and deploy" does

1. **Checks the draft** — XML syntax, only `<group>`/`<rule>` elements, rule IDs inside `id_min`–`id_max`,
   no collision with a rule in another file, parent rules (`if_sid`, `if_matched_sid`) exist.
2. **Flags silencing** — `level="0"`, `overwrite="yes"`, `no_log`/`no_full_log`/`no_email_alert`/`no_ar`
   options, or a child rule with a *lower* level than its parent. These need a second confirmation: the user
   types the rule ID(s). A prompt-injected model therefore cannot blind the SIEM with one careless click.
3. **Writes one dedicated file** — `etc/rules/<file>` (default `wdt_rules.xml`) through
   `PUT /rules/files/{file}`. Each draft is a block between `<!-- wdt:begin <id> -->` and
   `<!-- wdt:end <id> -->`, so re-deploying an edited draft replaces its block and removal is exact.
   Your own rule files are never touched.
4. **Validates** — `GET /manager/configuration/validation` (or `/cluster/...`). If it fails, the previous
   file is restored and **no restart happens**.
5. **Restarts** — `PUT /manager/restart`, or `PUT /cluster/restart` when a cluster is running (rules are
   written on the master and synchronised to the workers). Event processing pauses for roughly 20–60 s.
6. **Verifies** — waits until `wazuh-analysisd` runs and the new rule IDs are loaded from the file.
7. **Logtest (fail closed)** — if the draft carries test events (the AI adds at least one that must match and one
   that must not), each is run through `PUT /logtest` and classified:
   * `passed` — the expected outcome was observed,
   * `failed` — a different rule matched (or none when one was expected): the change is rolled back,
   * `inconclusive` — no rule matched the sample at all, so it cannot be replayed through logtest. **This is not a
     pass:** the deployment is rolled back unless the environment sets `allow_inconclusive: true`,
   * `not_run` — manager-internal events (rootcheck, FIM, SCA, vulnerability) that logtest cannot replay; the rule
     is loaded and must be confirmed on the next real event.

   Stateful rules (`frequency`/`timeframe`, `if_matched_sid`, `if_matched_group`) cannot fire on a single event,
   so their samples are replayed `frequency + 2` times (at least 2, at most 64) in **one** logtest session (the
   `token` of `PUT /logtest`); the step records the event the rule fired on (`event 10/12`).

   With `require_tests: true` a draft without samples is refused before anything is written.

   Since 0.11.1 steps 2–8 run as a **background job**: the request is answered with `202` and the page polls
   `GET /api/e/<env>/jobs/<id>`, so a reverse proxy's time-out (oauth2-proxy: 30 s) cannot cut the deployment off.
   The record is stored as `running` first; a restart in the middle marks it `interrupted` at start-up.
8. **Records** who did it (the SSO user from `X-authentik-username`, `X-Forwarded-User`, `Remote-User` or
   `X-Auth-Request-User` when `AUTH_DISABLED=true` behind a proxy — configurable with `USER_HEADER`),
   when, every step with its state, the **rollback outcome** (not needed / done / **failed**) and keeps the last
   10 attempts on the knowledge entry. A failed rollback is logged as `CRITICAL`: the manager needs a human.
   Deployments are also written to the audit trail (`docs/permissions.md §5`).

The AI is told which drafts are deployed (to measure their effect), which were removed and which the user
rejected (so it does not propose them again).

## Configuration

`config/environments.yaml`, per environment:

```yaml
    rule_deploy:
      enabled: true
      username: ${PROD_DEPLOY_USER}
      password: ${PROD_DEPLOY_PASSWORD}
      file: wdt_rules.xml        # etc/rules/<file>; must be a plain *.xml name
      id_min: 100000             # drafts outside this range are refused
      id_max: 119999
      restart_timeout: 180       # seconds to wait for the manager to come back
      require_tests: true        # fail closed: refuse drafts without logtest samples
      allow_inconclusive: false  # true = deploy a sample that logtest cannot reproduce (documented exception)
```

Single environment without YAML: `RULE_DEPLOY_ENABLED=true`, `WAZUH_DEPLOY_USER`, `WAZUH_DEPLOY_PASSWORD`,
optionally `RULE_DEPLOY_FILE`, `RULE_DEPLOY_ID_MIN`, `RULE_DEPLOY_ID_MAX`, `RULE_DEPLOY_REQUIRE_TESTS`,
`RULE_DEPLOY_ALLOW_INCONCLUSIVE`.

## Test policy (fail closed)

| Draft | Default (`require_tests: false`) | Strict (`require_tests: true`) |
|---|---|---|
| no samples | deployed, no logtest step | **refused** before the file is written |
| samples pass | deployed | deployed |
| a sample matches the wrong rule | rolled back | rolled back |
| a sample matches nothing (`inconclusive`) | rolled back | rolled back |
| `inconclusive` + `allow_inconclusive: true` | deployed, recorded as `inconclusive` | deployed, recorded as `inconclusive` |
| manager-internal group (rootcheck/FIM/SCA/vulnerability) | deployed, logtest `not_run` | deployed, logtest `not_run` |

Why `inconclusive` blocks by default: "no rule matched" usually means the sample never reaches the decoder or the
parent rule, so the test proves nothing about the new rule. Treating it as a pass is how a silently broken rule
reaches production. Turn on `allow_inconclusive` only for environment-specific cases you have verified by hand,
and record the reason in [security-exceptions.md](security-exceptions.md).

`require_tests: true` is recommended for production environments where the AI writes the drafts: it forces the
model to add a matching **and** a non-matching sample, which is what makes the logtest step meaningful.

The API URL and TLS settings are taken from the environment's `api:` block; only the credentials differ.
Keep the read-only `daily-triage` user for everything else.

## Wazuh API user `daily-triage-deploy`

| Action | Resource | Used for |
|---|---|---|
| `rules:read` | `rule:file:*` | read the file, check IDs and parent rules |
| `rules:update` | `*:*:*` | upload the rules file (Wazuh only accepts `*:*:*` for this action) |
| `rules:delete` | `rule:file:<file>` (same name as `rule_deploy.file`) | **required for every deploy**: the upload uses `overwrite=true`, which Wazuh checks as a delete of the existing file; also removes the file again if the very first deploy is rolled back. A wrong file name here gives `Permission denied: Resource type: rule:file` |
| `manager:read` | `*:*:*` | status, configuration validation |
| `manager:restart` | `*:*:*` | restart a standalone manager |
| `cluster:status` | `*:*:*` | is a cluster running |
| `cluster:read` | `node:id:*` | cluster configuration validation |
| `cluster:restart` | `node:id:*` | restart a cluster |
| `logtest:run` | `*:*:*` | two-way test of the new rule |

```sh
API=https://wazuh-manager:55000
TOKEN=$(curl -sk -u 'wazuh-wui:PASSWORD' -X POST "$API/security/user/authenticate?raw=true")
H="Authorization: Bearer $TOKEN"; J='Content-Type: application/json'
F=wdt_rules.xml   # same as rule_deploy.file

pol() { curl -sk -H "$H" -H "$J" -X POST "$API/security/policies" -d "$1" | jq -r '.data.affected_items[0].id'; }
D1=$(pol '{"name":"wdt_deploy_rules_read","policy":{"actions":["rules:read"],"resources":["rule:file:*"],"effect":"allow"}}')
D2=$(pol "{\"name\":\"wdt_deploy_rules_delete\",\"policy\":{\"actions\":[\"rules:delete\"],\"resources\":[\"rule:file:$F\"],\"effect\":\"allow\"}}")
D3=$(pol '{"name":"wdt_deploy_manager","policy":{"actions":["rules:update","manager:read","manager:restart","cluster:status","logtest:run"],"resources":["*:*:*"],"effect":"allow"}}')
D4=$(pol '{"name":"wdt_deploy_cluster","policy":{"actions":["cluster:read","cluster:restart"],"resources":["node:id:*"],"effect":"allow"}}')

ROLE=$(curl -sk -H "$H" -H "$J" -X POST "$API/security/roles" -d '{"name":"wdt_rule_deploy"}' | jq -r '.data.affected_items[0].id')
curl -sk -H "$H" -X POST "$API/security/roles/$ROLE/policies?policy_ids=$D1,$D2,$D3,$D4"
USR=$(curl -sk -H "$H" -H "$J" -X POST "$API/security/users" \
  -d '{"username":"daily-triage-deploy","password":"An0ther.Str0ng!"}' | jq -r '.data.affected_items[0].id')
curl -sk -H "$H" -X POST "$API/security/users/$USR/roles?role_ids=$ROLE"
```

If an identical policy already exists under another name, Wazuh answers `4009`; reuse that policy's ID.

> **Limit of Wazuh RBAC:** `rules:update` cannot be scoped to one file — the API rejects `rule:file:<name>` with
> `Permission denied: Resource type: *:*`. So this user *could* overwrite any custom rules file through the API.
> The application itself only ever writes `rule_deploy.file`; keep the credentials in a secret and do not reuse
> the user elsewhere. Ruleset files shipped by Wazuh (`ruleset/rules`) are not writable through this endpoint.

## Load order

Wazuh loads `ruleset/rules` first, then `etc/rules` **alphabetically**. A draft whose `if_sid` points at a rule in
another custom file must be in a file that sorts *after* it — otherwise the parent is unknown when the draft loads.
The check refuses such drafts and suggests a name; if you keep level-lowering rules in files like
`zz_local_rules.xml`, use `file: zz_wdt_rules.xml` (and the same name in the deploy user's `rules:delete` policy).

## Deployment types

| Wazuh | Notes |
|---|---|
| All-in-one / OVA / single manager | Works as is (`/manager/restart`). |
| Multi-node cluster | Point `api.url` at the **master**. Rules are synchronised to workers; `/cluster/restart` is used. |
| wazuh-docker / wazuh-kubernetes | Same as above. `etc/rules` must be on a persistent volume (it is in the official manifests), otherwise a pod restart loses the file. If you manage rules through GitOps/ConfigMaps, keep deployment off and use **Commands** or copy the approved XML into your repo. |

## Safety notes

- Approving is a human decision about AI-written XML. Read the draft; the checks above catch syntax,
  ID and silencing problems, not wrong logic.
- A restart briefly pauses analysis. Deploying during an incident is your call.
- Everything the application wrote is in one file — `grep wdt:begin /var/ossec/etc/rules/wdt_rules.xml`
  lists it, and deleting the file plus a restart removes it all.

## Wazuh 5.x

On a Wazuh 5.x environment the same buttons work on **Sigma-style YAML** drafts, through the indexer's
**Content Manager** instead of a rules file on the manager. Tested against Wazuh 5.0.0-rc2; re-checked at 5.0 GA.
Technical details and the release-candidate pitfalls: [wazuh5-schema.md](wazuh5-schema.md#custom-rules-and-logtest-indexer-content-manager).

**What "Approve and deploy" does on 5.x**

0. **Nothing else pending** — if draft or test hold changes that are not this rule's (a draft a Dashboard user
   has not promoted yet, another Occultera environment on the same indexer), the deployment stops before writing
   anything: promote or discard those in the Dashboard first. Every promote then sends only this rule's own
   integration and rule ids, never the whole space.
1. **Checks the draft** — valid YAML, a title, a detection with a condition naming defined selections, a
   severity level (`informational` … `critical`), dotted tags only, Wazuh Common Schema field names (4.x names
   such as `data.srcip` are refused).
2. **Draft space** — creates the rule's own integration `occultera-custom-<draft id>` and the rule (or updates
   it when it was deployed before).
3. **Test space** — promotes, then checks that the rule really arrived (the Content Manager reports success
   even when its sync failed).
4. **Logtest** — replays the draft's test events in the test space: every "must match" event must match and
   every "must not match" event must not. The events are real documents the AI selected with a query when it
   proposed the draft. With `require_tests: true` a draft without test events is refused.
5. **Live** — promotes to the custom space and creates the rule's Security Analytics detector (every 2 minutes
   over `wazuh-events-v5-*`); findings go to `wazuh-findings-v5-*` like the standard ones.
6. **Rollback** — any failure before step 5 removes the new rule again (or restores the previous version of an
   updated one); a rollback is itself checked and reported as failed when it did not take.

**One deployment per target.** On 4.x and 5.x a deployment holds a lock document in the shared settings index
(`<storage_prefix>-settings`, created atomically), keyed by the target — the manager API URL on 4.x, the indexer
(Content Manager) URL on 5.x. A second replica, or another environment pointing at the same manager or indexer,
gets "another deployment to the same target is in progress" (HTTP 409) instead of deploying at the same time. A
lock left by a crashed process expires after 30 minutes. Environments with different `storage_prefix` values do
not share the lock.

**Noisy standard rules.** The standard ruleset cannot be changed from Occultera, and 5.0.0-rc2 has no supported
way to tune one standard rule: the user overrides of the standard space cover only whole integrations (on/off,
detector on/off) and filters, which drop the events before detection; removing a rule from the standard detector
through Security Analytics is undone by the next content rebuild. So on 5.x the AI (and "Propose a draft" on the
Noisy rules page) proposes **known noise** — a `baseline` knowledge entry with the rule's UUID, what is routine and what
would be abnormal — and a `request` describing the change the rule needs in Wazuh. Once a person approves the
baseline, reports treat the rule as known noise and the watch stops announcing it (critical findings are never
muted this way).

**Remove from Wazuh** deletes the detector, the rule and its integration from draft, test and custom, verified.
"Commands" lists the Content Manager calls with the rule, for doing it by hand. The what-if replay and the 4.x
promotion into a local rules file do not exist on 5.x.

**Configuration** is the same `rule_deploy` block; on 5.x `username`/`password` are an **indexer** user (the
manager API is not used for rules). `file`, `id_min`/`id_max` and `restart_timeout` are 4.x only.

**Indexer user.** The Content Manager in 5.0.0-rc2 runs part of its work with the caller's permissions, so the
user needs more than the REST actions — a dedicated role, for example `occultera_deploy`:

| Kind | Permissions |
|---|---|
| Cluster | `cluster:admin/content_manager/*`, `cluster:monitor/content_manager/*`, `cluster:admin/opensearch/securityanalytics/*`, `cluster:admin/wazuh/securityanalytics/*`, `cluster_composite_ops`, `indices:data/read/scroll`, `indices:data/read/scroll/clear` |
| `wazuh-threatintel-*`, `.opensearch-sap-*` | `read`, `crud`, `create_index`, `indices:admin/exists`, `indices:admin/get`, `indices:admin/mapping/put`, `indices:admin/refresh*`, `indices:admin/aliases/get` |
| `wazuh-events-v5-*` | `read`, `indices:admin/mappings/get`, `indices:admin/resolve/index` (Security Analytics refuses a detector whose user cannot read its sources) |

On 5.0.0 GA the detector step fails without `cluster:admin/wazuh/securityanalytics/*`, for example:

```
indexer authorization error 403 /_plugins/_security_analytics/detectors: no permissions for
[cluster:admin/wazuh/securityanalytics/logtype/write] and User [name=occultera-deploy, backend_roles=[], ...]
```

**Creating the user.** `python -m app.setup deploy-user --env <id>` creates (or updates) the role above, the
user from `rule_deploy.username`/`password` and the role mapping, then checks the result with
`_plugins/_security/authinfo`. The indexer admin comes from `OCCULTERA_INDEXER_ADMIN_USER` and
`OCCULTERA_INDEXER_ADMIN_PASSWORD`; no password is printed. The connection test (`python -m app.check`, and the
button in the UI) has a "rule deploy" line on 5.x environments with deployment enabled: it reports the user's
roles and names any missing permission when the role can be read.

With `crud` on `wazuh-threatintel-*` this user could also change the standard ruleset directly: keep its password
as safe as the indexer admin's and do not reuse it elsewhere.

## Exceptions on existing custom rules (Wazuh 5.x)

A noisy **custom** rule (one of your packages, or one Occultera deployed) is quieted by adding to it, not by a
second rule. **Rules → Add exception** (or **Add exception** on the Noisy rules page):

1. Occultera resolves the rule behind the finding — the Security Analytics id the finding carries, its Content
   Manager id, Sigma id, integration and (with `rule_deploy.package_dir`) its file — and lists the fields its
   findings of the last 14 days share. Values shared by all of them are pre-selected; narrow them down.
2. **What would it do?** shows how many findings the filter would have dropped, how many of them were high or
   critical, and warns when it covers more than one user, namespace or agent, or more than half of the rule.
3. **Create the proposal** stores a `rule_exception` with the new rule (`filter_<name>` plus
   `and not filter_<name>`; nothing else changes), two real events for the logtest and the numbers above.
4. **Approve and deploy** (type the filter name): the rule is updated in place in the draft space of its own
   integration, promoted to test, replayed through logtest (the routine event must no longer match, the other
   must), promoted to custom; then the live copy must carry the filter and an enabled detector must run the
   rule — the detector is only checked, never rewritten, because it runs the integration's other rules too.
   On failure the version before is put back. A rule that was changed by someone else since the proposal is
   refused: propose again from the current rule.
5. **Verify**: no new finding for the routine since the deployment, the rule's other findings go on.
   **Remove from Wazuh** puts the version before back.

Standard rules stay read-only: for those use a baseline, a quieter copy (`replaces`), or a manual event filter
request.

## Drift (Wazuh 5.x)

The **Rules** page shows, per custom rule, a content hash in draft, test and custom, and the changes waiting for
a promote in draft and test. With `rule_deploy.package_dir` set to a directory with your Sigma YAML (mounted
read-only), it also lists rules whose file differs from the live rule (with the selections only in the file or
only live), rules in the files that are not live and live rules that are in no file.

```yaml
rule_deploy:
  enabled: true
  username: occultera-deploy
  password: ${OCCULTERA_DEPLOY_PASSWORD}
  package_dir: /rules        # optional: your Sigma packages, mounted read-only
```

## When a deployment fails and its rollback fails too

The draft shows **Deploy failed — content left behind**. **Clean up leftovers** removes this draft's rules (all
that its integration lists) and integration from draft, test and custom, and checks every space; the commands
view lists the same calls for doing it by hand. A clean-up leaves the draft open, so it can be fixed and
deployed again. For an exception, the clean-up puts the rule's version before back.
