# Error reports and usage data

**For:** anyone running Occultera who wants to know what leaves the installation. *(0.18)*

Occultera sends **crash reports** and, once a week, **which versions and features are in use**. It is on by default
and you switch it off with one setting. The reason: to fix crashes we never hear about, and to see how fast
installations move to Wazuh 5.x.

## Levels

| `TELEMETRY` | What is sent |
|---|---|
| `errors+usage` (default) | crash reports and a weekly usage ping |
| `errors` | crash reports only |
| `off` | nothing |

The public demo (`WDT_PUBLIC_DEMO`) never sends anything. If outbound HTTPS is blocked, sending fails silently;
nothing else is affected. **Settings → About → Error reports and usage data** shows the level and exactly what an
event looks like.

## How to switch it off or change it

`TELEMETRY` is **not** a setting in the UI; it is an environment variable of the installation. The value applies
after the pod or container restarts. **Settings → About** shows the current value.

| Install | What to do |
|---|---|
| Docker Compose | add `TELEMETRY=off` to the `.env` file next to `docker-compose.yml`, then `docker compose up -d` |
| Kubernetes | Kustomize: in the overlay's env file (`configMapGenerator` or `secret.env`) add `TELEMETRY=off`, `kubectl apply -k .` |
| Helm | `--set env.TELEMETRY=off` or in values `env: {TELEMETRY: "off"}`, `helm upgrade` |

## What a crash report contains

| Field | Example |
|---|---|
| exception class | `KeyError` |
| error category | `internal`, `timeout`, `auth` … (the same categories MCP clients see) |
| frames inside the application | `app.collector.core:collect`, `app.agent.tools:call` — module and function only |
| message (1.0.3+) | only for `AttributeError` and `TypeError`, whose messages name types and attributes from the code: `'list' object has no attribute 'get'`. A quoted part that is not a code name becomes `'…'`; a message with anything else (paths, digits, `@`, non-ASCII) is not sent |
| fingerprint | hash of the class and the last five frames, used to group repeats |
| versions | Occultera, Python, how it was installed (`helm`, `kustomize`, `compose`) |
| installation id | 16 hex characters derived from your secret salt (`PRIVACY_SALT` or `APP_SECRET`) — not reversible; without a salt a random id kept in the settings index, so it survives restarts; `TELEMETRY_ID` changes it |

**Never sent:** the message of any other exception, log lines, alert or report content, IP addresses, host, agent or user names,
file paths, URLs, model names, keys or tokens. The event is checked against a fixed list of keys before it is sent;
an event with any other key is dropped. The same crash is sent at most once a day, at most 20 reports a day.

## What the weekly usage ping contains

Occultera version, Wazuh versions of the environments (from the Wazuh API), number of environments, LLM provider
*type* (`anthropic`, `openai`, `none` … — never the model or endpoint), installation type and yes/no flags: MCP,
Prometheus, Loki, Kubernetes, masking, rule deployment, SSO.

## Where it goes

`https://telemetry.occultera.dev/v1/events` — a Cloudflare Worker with a D1 database. It accepts only these two
event shapes, stores no IP address or request header, deletes rows after 90 days and groups repeats of the same crash. The maintainer reviews
them weekly ([docs/telemetry-review.md](https://github.com/occultera/occultera/blob/main/docs/telemetry-review.md)) and opens a GitHub issue (label `crash`) by hand for the ones worth fixing; nothing opens issues automatically. Its source is public (`occultera/telemetry`).
Point `TELEMETRY_URL` elsewhere to run your own collector.

## Report a problem yourself

**Settings → About → Report a problem yourself** opens a GitHub issue form (`crash`). Paste masked log lines only.

## Update check

Separate from telemetry: right after the start, once a day and when an administrator signs in or opens **Today** or
**About** (at most every 10 minutes) Occultera downloads `https://occultera.dev/releases.json`, a public file with the
latest versions and their release notes, and compares it with its own version. The request carries no installation id,
version or other data; like any web request it shows the server your outbound IP address. When there is a newer version,
administrators see it in the top bar, on **Today** and under **About**, and the notification channels get one message per version
(`notify.on_update`). Nothing is downloaded or installed. A failed check is tried again after 15 minutes, then less often;
**About** shows when the last check ran and why it failed. *(1.4.4)*

`UPDATE_CHECK=off` switches it off. With `TELEMETRY=off` it is off too, unless you set `UPDATE_CHECK=on`. *(1.3)*
