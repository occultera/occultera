# Upgrade and rollback

**For:** operators. The steps below are the **recommended operating procedure**. The application has no
built-in upgrade or downgrade command: an upgrade is a new image with the same configuration and the same data.

## What an upgrade touches

| | Where it lives | Changed by an upgrade? |
|---|---|---|
| The application | the container image | yes: that is the upgrade |
| Configuration | `.env`, `config/environments.yaml`, or Helm values | only if the release notes say a key changed |
| Reports, knowledge base, watch events, settings | `<storage_prefix>-*` indices in your Wazuh Indexer | no migration step; a new version may add an index |
| Audit trail | the `audit` volume or your log shipping | no |

Because the state is in the Indexer, replacing the container loses nothing. The risk in an upgrade is a changed
default or a new requirement, which is why the release notes come first.

## Before you upgrade

1. Read [CHANGELOG.md](https://github.com/occultera/occultera/blob/main/CHANGELOG.md) from your
   version to the target, including the version notes below.
2. Note the running version (the **About** page) and the image tag or digest in use.
3. Take a backup: **Settings → Backup → Create and download**, and store the passphrase where you will find it.
   The backup is your way back if a new version writes something an old one cannot read. See [Backup](Backup).
4. Make sure no run is active.

## Upgrade

Pin versions. With `:latest` you cannot say what you are running or go back to it.

```sh
# Docker Compose: set the image tag in docker-compose.yml, then
docker compose pull
docker compose up -d
docker compose exec occultera python -m app.check
```

```sh
# Helm
helm upgrade occultera occultera/occultera \
  --namespace occultera --version <chart version> -f my-values.yaml
```

For Kustomize, change the `?ref=` of the remote base and the image tag in your overlay, then `kubectl apply -k .`.

## After the upgrade

- The container log shows the environments and the schedule, and no new security warning.
- `python -m app.check` passes.
- **Settings → Storage safety** is OK.
- Start one run and open the report.
- The older reports and the knowledge base are still there.

## Rollback

Deploy the previous image tag or digest with the previous configuration:

```sh
# Helm
helm -n occultera history occultera
helm -n occultera rollback occultera <revision>
```

With Compose, set the previous tag and run `docker compose up -d`.

**Limits of a rollback.** The project does not test downgrades. Documents written by the newer version stay in
the indices, and an older version may ignore fields it does not know. Settings that exist only in the newer
version have no effect after a rollback. If the older version misbehaves on the newer data, import the backup
you took before the upgrade.

## Version notes

### 1.4.4 (from 1.4.3)

- **No configuration change.** Replace the image (`?ref=v1.4.4`, Helm chart 0.16.4).
- The update check also runs right after the start and when an administrator signs in; a failed check is tried again after
  15 minutes and is visible on the About page.

### 1.4.3 (from 1.4.2)

- **No configuration change.** Replace the image (`?ref=v1.4.3`, Helm chart 0.16.3).
- **Wazuh 5.x:** the watch now reports logins after failed attempts and password attacks, which it missed before. Expect
  new messages if a server is open to the internet. High vulnerabilities are no longer announced one by one.
- The SCA line of the audit report needs read access to `wazuh-states-*` (part of the documented 5.x role).

### 1.4.2 (from 1.4.1)

- **No configuration change.** Replace the image (`?ref=v1.4.2`, Helm chart 0.16.2).
- New for administrators: **Check for updates** on the About page. The demo now shows every integration.

### 1.4.1 (from 1.4.0)

- **No configuration change.** Replace the image (`?ref=v1.4.1`, Helm chart 0.16.1).
- Vulnerability figures can drop: records of a Windows build that is no longer installed are not counted any more. The
  next DefectDojo export closes them there.

### 1.4.0 (from 1.3.0)

- **No configuration change.** Replace the image (Kustomize `newTag` / `?ref=v1.4.0`, Helm chart 0.16.0).
- New page **Administration → Connections**: what comes in, what goes out, and the state of each connection
  ([User guide](User-Guide#connections)).
- Optional: `llm.fallback`, a second model for outages ([Configuration](Configuration)). New: **Detection test**
  ([User guide](User-Guide#detection-test)).
- With DefectDojo configured, **Analysis → Vulnerabilities** shows its open findings. Optional: `defectdojo.ui_url` for links.
- **Today** now lists all open work on one page; the *Work list* tab is gone. The audit report is under **Reports**.
- The Analysis tabs have clearer names: Overview → Alert summary, ATT&CK → Attack techniques, Noise map → Noisy rules,
  Cluster pulse → Cluster status, Impact → Occultera's impact. Addresses are unchanged.

### 1.3.0 (from 1.2.0)

- **No configuration change.** Replace the image (Kustomize `newTag` / `?ref=v1.3.0`, Helm chart 0.15.0).
- **New, on by default:** a daily check for a newer version, shown to administrators with the release notes
  ([Telemetry](Telemetry)). `UPDATE_CHECK=off` switches it off; `TELEMETRY=off` does too.
- A slow indexer or a wrong model address no longer ends the daily round. To hear about a round that could not be
  stored at all, set `notify.on_run_error: true` (`NOTIFY_ON_RUN_ERROR=true`).

### 1.2.0 (from 1.1.0)

- **No configuration change.** Replace the image (Kustomize `newTag` / `?ref=v1.2.0`, Helm chart 0.14.0).
- **New, off by default:** open vulnerabilities to DefectDojo
  ([docs/defectdojo.md](https://github.com/occultera/occultera/blob/main/docs/defectdojo.md)). Start with the dry run,
  `python -m app.dojo --env <id>`. With the NetworkPolicy enabled, allow egress from the pod to DefectDojo.

### 1.1.0 (from 1.0.x)

- **No configuration change.** Replace the image (Kustomize `newTag` / `?ref=v1.1.0`, Helm chart 0.13.0).
- **Wazuh 5.x with rule deployment:** the deploy role needs `cluster:admin/wazuh/securityanalytics/*` on 5.0.0 GA.
  Run `python -m app.setup deploy-user --env <id>` once (indexer admin in `OCCULTERA_INDEXER_ADMIN_USER` /
  `OCCULTERA_INDEXER_ADMIN_PASSWORD`), or add the permission by hand; the connection test names what is missing.
- **New:** exceptions on custom 5.x rules and the **Rules** page. Optional `rule_deploy.package_dir` (your Sigma
  packages, mounted read-only) adds the comparison with the files.

### 1.0.2 (from 0.21.x, 1.0.0 or 1.0.1)

- **No configuration change for Wazuh 4.x environments.** Replace the image (Kustomize `newTag` / `?ref=v1.0.2`,
  Helm chart 0.12.2). Use 1.0.2 rather than 1.0.0 or 1.0.1: it fixes the first use of an MCP token after a host
  start not being recorded and restores the "Wazuh 5.x" tag in the top bar.
- **Wazuh 5.x is no longer a preview.** Existing 5.x environments keep working as they are. New ones: one entry with
  `wazuh_version: auto` ([setup](https://github.com/occultera/occultera/blob/main/docs/wazuh5-setup.md)).
- **Own decoders and rules on 5.x:** content packages (`python -m app.wazuh.v5.package`). On Wazuh 5.0.0 GA the
  custom space has no detectors of its own; `promote … test --live` (from 1.0.1) creates them. If you promoted
  custom rules with 1.0.0 or by hand, run `python -m app.wazuh.v5.package detectors <package>` once.
- **Sigma drafts:** a draft with `|re` on a numeric field is now refused before deployment; anchored regexps get a
  warning. Drafts already live are not touched.

### 0.21.1

- **The start page is now Today**; the former overview is under **Analysis → Alert summary** (`/overview`). Bookmarks of
  `/?env=…&period=…` still open (Today ignores the period); links to `/overview?…` keep the period.
- The left sidebar is replaced by a two-row top bar. Nothing to configure: replace the image (Kustomize `newTag` /
  `?ref=v0.21.1`, Helm chart 0.11.0). The theme choice (light / dark / system) is kept per browser.

### 0.20.0

- **Check the indexer role.** If reports fail to save with 403, add the cluster permission
  `indices:data/write/bulk` to Occultera's indexer role ([permissions](https://github.com/occultera/occultera/blob/main/docs/permissions.md)).
- Otherwise no configuration change: replace the image (Kustomize `newTag` / `?ref=v0.21.1`, Helm chart 0.10.0).
  Indexer health thresholds can now be set per environment under `indexer_health`; the defaults keep 0.19 behaviour.

### 0.19.0

- **Indexer role:** if the connection test shows "Results indices writable" as failed (403), add the cluster
  permission `indices:data/write/bulk` to Occultera's indexer role — the role in earlier versions of
  `docs/permissions.md` lacked it. On Wazuh 5.x the role also needs read on `wazuh-findings-v5-*`,
  `wazuh-events-v5-*`, `wazuh-states-*` and `.ds-wazuh-*` (see the updated guide).
- **No configuration change is required for Wazuh 4.x.** Replace the image (Kustomize `newTag` / `?ref=v0.21.1`,
  Helm chart 0.9.0). 4.x behaves as before; the golden report is unchanged.
- **Wazuh 5.x in test mode (preview).** `wazuh_version: auto` (the default) detects 5.x per environment; `5` pins
  it. Tested against Wazuh 5.0.0-rc2 — use it on test systems; it is re-checked when Wazuh 5.0 is generally
  available. Rule deployment on 5.x needs an **indexer** user with the Content Manager role
  ([rule deployment](https://github.com/occultera/occultera/blob/main/docs/rule-deployment.md)).
- **Field policy** (settings → personal data masking) is new and **off** by default.
- **Personal MCP tokens are on by default:** `/mcp` now answers `401` instead of `404` when no `MCP_TOKEN` is set,
  and every signed-in user can create a token on **MCP access**. Set `MCP_USER_TOKENS=false` to keep MCP off as
  before. If an SSO proxy protects the UI, let `POST /mcp` past it (see [MCP](MCP)).
- **Demo:** `WDT_DEMO=true` now opens two sources (Wazuh 4.x and 5.0); `WDT_PUBLIC_DEMO=full` makes every visitor
  of a public demo an admin (`true` stays read-only).

### 0.18.1

- **No configuration change is required.** Replace the image (Kustomize `newTag` / `?ref=v0.18.1`, Helm chart 0.8.3).
- **Telemetry installation id is now stable** when neither `PRIVACY_SALT` nor `APP_SECRET` is set: a random id is
  kept in the settings index instead of being derived from a per-process salt. Each installation is counted once,
  not once per restart. `TELEMETRY_ID` still overrides it.
- **An indexer outage no longer raises an error in the liveness check;** the probe reports the outage and the state
  is read again once the indexer is back.

### 0.18.0

- **No configuration change is required.** Replace the image (Kustomize `newTag` / `?ref=v0.18.0`, Helm chart 0.8.2).
- **Error reports and usage data are on by default** (structured only — see [Telemetry](Telemetry)). Set
  `TELEMETRY=off` (or `errors`) before the upgrade if your policy needs it; outbound HTTPS to
  `telemetry.occultera.dev` is optional — a blocked egress only means nothing is sent.
- **New, optional:** `LLM_PROVIDER=none` with the AI round in an MCP client or another assistant
  ([MCP](MCP#ai-round-without-an-api-key)); `compliance:` for the Annex A table ([Features](Features)).
- **MCP:** `start_review`, `submit_review` and the `daily_review` prompt are new; like `propose_knowledge` they are
  writes and are recorded in the audit trail.

### 0.17.0

- **The container and the Compose service are now `occultera`** (were `triage`). Compose: run
  `docker compose up -d --remove-orphans` once so the old `triage` service is removed. Kubernetes with Kustomize:
  `kubectl apply -k` replaces the container. With `kubectl set image` use `occultera=ghcr.io/occultera/occultera:0.17.0`
  only after the manifest is applied; until then the container is still called `triage`.
- **No configuration change is required.** Same indices, same variables, same reports; replace the image
  (Kustomize `newTag` / `?ref=v0.17.0`, Helm chart 0.8.1). The release prepares Wazuh 5.x support inside; Wazuh 4.x
  behaves exactly as in 0.16.0.

### 0.16.0

- **No configuration change is required.** Same indices, same variables; replace the image (Kustomize `newTag` /
  `?ref=v0.16.0`, Helm chart 0.8.0).
- **The image installs pinned, hashed dependencies** (`requirements.lock`). A custom image built on top of ours that
  runs `pip install` keeps working; a fork that edits `requirements.txt` must regenerate the lock with
  `tools/update-lock.sh`.
- **Behind a reverse proxy** the connection test now shows a failed *Reverse proxy* row when `X-Forwarded-For`
  arrives from a peer that is not trusted. Set `FORWARDED_ALLOW_IPS` (the ingress controller's pod CIDR) or
  `TRUSTED_PROXIES`; in SSO mode also `PROXY_SECRET`. Until then every user shares one rate limit.
- **Optional:** `notify.mask` for chat channels, `MCP_TOKENS` for named MCP clients, `notify.on_weekly` for the
  weekly summary, `APP_LANGUAGE=fr`.

### 0.15.0

- **Kustomize: the resources are now called `occultera`** (Deployment, Service, ServiceAccount, ClusterRole
  `occultera-readonly`, labels) and the example overlay uses the `occultera` namespace. In your overlay rename the
  generators to `occultera-config`, `occultera-env`, `occultera-secret`; point your own resources at the new names
  (ingress backend `occultera`, oauth2-proxy upstream `http://occultera:8080`, NetworkPolicy selectors
  `app.kubernetes.io/name: occultera`). To move to the new namespace as well, set `namespace: occultera`, apply,
  check, then remove the old one:
  ```sh
  kubectl apply -k .
  kubectl -n occultera rollout status deploy/occultera
  kubectl -n occultera exec deploy/occultera -- python -m app.check
  kubectl delete namespace wazuh-daily-triage
  ```
  Nothing is lost: the state lives in the `daily-triage-*` indices of your Wazuh Indexer. If you keep the old
  namespace, delete the old Deployment and Service instead
  (`kubectl -n wazuh-daily-triage delete deploy/wazuh-daily-triage svc/wazuh-daily-triage`).
- Docker Compose: the container is now called `occultera` (`docker compose up -d` replaces it).
- Helm: nothing changes.

### 0.14.0

- Cluster alerts: a panel and **Explain with AI** on the cluster pulse, `cluster_alerts` in the daily review, the
  `prom_alerts` watch trigger (off until you turn it on) and tool. Nothing to configure beyond the Prometheus
  sources you already have. See [Cluster pulse](Cluster-Pulse#firing-alerts).

### 0.13.0

- **Several clusters per environment** with `sources.prometheus_extra` (names required). Nothing changes for an
  environment with one Prometheus. See [Features](Features#several-clusters-behind-one-wazuh).
- `openshift-*` namespaces are left out of the outbound-transfer panels and trigger by default.

### 0.12.3

- Fix: the cluster pulse page no longer fails with HTTP 500 when Prometheus cannot be reached. Nothing to change.

### 0.12.2

- **New watch trigger: unusual outbound transfer** (possible data leak). Off by default; needs a Prometheus
  source. Nothing changes until you turn it on in Settings → Watch. See [Watch](Watch#unusual-outbound-transfer).
- **New page: cluster pulse** (Prometheus). Outbound transfer, ingress 401/403/5xx, secret reads, DNS, CPU
  outliers, restarts, certificates and scrape targets that are down. Shown only where `sources.prometheus` is set.
  See [Cluster pulse](Cluster-Pulse).
- About page: a short story line about the name and the logo.

### 0.12.1

- **Sudden increase** counts only alerts at level 7 and above, leaves out the scan groups, compares with the 7-day
  average and names the rules behind a burst. A recurring burst stays silent. The default minimum is now 50;
  a saved 500 from an older version moves to 50. See [Watch](Watch#why-the-sudden-increase-works-this-way).

### 0.12.0

- **The project is now called Occultera.** Nothing else changes: no new settings, no data migration.
- **New image address:** `ghcr.io/occultera/occultera:0.12.0`. Change `image:` (Compose), `images.newName`
  (Kustomize) or `image.repository` (Helm values) when you upgrade. Older tags stay at
  `ghcr.io/dururustem68/wazuh-daily-triage`.
- **Kustomize remote bases:** `https://github.com/occultera/occultera//deploy/kubernetes/base?ref=v0.12.0`. The old
  address still redirects.
- **Helm:** the chart is now called `occultera` (chart 0.4.0) and lives at
  `https://occultera.github.io/occultera` (`helm repo add occultera …`, `helm install occultera occultera/occultera`).
  Resource names follow the release name. A release of the old `wazuh-daily-triage` chart does not upgrade into the
  new one: install the new chart as a new release, then remove the old one.
- **Backup archives** are now `occultera-<env>-<time>.occbak` with a new format marker; archives written by 0.11.x
  cannot be imported. The default S3 key prefix is `occultera`. Take a new backup after the upgrade.
- **Masking profile export** carries `format: occultera-mask-profile`.
- **Notifications** now start with `[Occultera]`. Update mail rules that match the old subject.
- If your configuration sets `title: Wazuh Daily Triage`, change it or remove the line to show the new name.

### 0.11.1

- **Long operations run in the background.** Rule deploy and remove, the connection test, incident drafts and
  *What would it do?* answer `202` with a job; the page polls `GET /api/e/<env>/jobs/<id>` and shows deployment
  steps live. No proxy time-out (oauth2-proxy's 30 s) can cut them off any more. Scripts that called these routes
  and expected the result in the response add `?wait=true`.
- **Stateful rules are logtested correctly.** Frequency / `if_matched_*` rules used to fail the logtest step and
  roll back every time (one event only reaches the parent). Samples are now replayed in one logtest session.
- **Interrupted deployments are visible.** A restart in the middle of a deployment leaves *Interrupted — check
  the manager* instead of a record stuck in *Deploying*.
- **Kubernetes:** `terminationGracePeriodSeconds: 420` (base manifest and chart value) so a running deployment
  can finish during a rollout; `JOB_DRAIN_SECONDS` (default 400) is how long the application waits.

### 0.11.0

- **SSO roles (action needed behind an SSO proxy).** Before 0.11 every SSO user was an administrator. Now the
  role comes from the proxy's group header: set `SSO_ADMIN_GROUPS` (and optionally `SSO_VIEWER_GROUPS`) and make
  the proxy forward the groups (`X-authentik-groups`, `X-Auth-Request-Groups`). Without it every SSO user is a
  read-only viewer. `SSO_DEFAULT_ROLE=admin` keeps the old behaviour for a transition; startup warns about it.
  Details: [SSO proxy authentication](SSO-Proxy-Auth).
- **New interface.** Sidebar navigation, a dashboard with charts and an ATT&CK page. No configuration needed;
  bookmarks keep working. The dashboard takes `?env=` and `?period=24h|7d|30d`.
- **ATT&CK tags on findings.** New runs store `mitre` and `mitre_tactics` on findings; older reports simply show
  no tags.
- Two more aggregation queries per environment when the dashboard is opened (cached for a minute). The Indexer
  role needs no new permission.

### 0.10.1

- **Personal-data masking is on by default.** An installation without a `privacy:` block now masks. To keep the
  earlier behaviour set `privacy.mode: off` explicitly.
- Docker Compose: the audit trail is in the named volume `audit` (before: `./logs`). Move an existing
  `./logs/audit.jsonl` into the volume if you want to keep it.
- The demo has its own `.env.demo`; `.env.example` no longer sets `WDT_DEMO`.

### 0.10.0

- Two new indices are created at the first start: `<prefix>-events` and `<prefix>-settings`. An Indexer role on
  `<prefix>-*` covers them; a role that names `-runs` and `-knowledge` does not.
- Behaviour does not change until the watch is switched on in **Settings**.
- SSO mode (`AUTH_DISABLED=true`): requests without a user header are answered with `401`. The proxy must
  forward one of the `USER_HEADER` headers.
- Helm: `networkPolicy.enabled` is now `true`; set `networkPolicy.ingressNamespace`.
- A missing storage index is no longer recreated silently; see [Backup](Backup).
- Take a first backup; the reminder counts from the upgrade.

### 0.9.2

- Buttons answer `403` "cross-origin request refused" when the browser's origin is not the host the application
  sees: set `WDT_TRUSTED_ORIGINS`.
- In production mode, state-changing requests answer `503` while the audit trail cannot be written.

Older versions: the changelog.

See also: [Backup](Backup) · [Compatibility](Compatibility) · [Troubleshooting](Troubleshooting)

*Applies to 0.11.1 · reviewed 2026-11-12*

---

[English](Upgrade) · [Türkçe](Upgrade-TR)
