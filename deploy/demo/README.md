# Public demo (demo.occultera.dev)

An Occultera with synthetic data that anyone can open without a password, with two sources: "Demo Wazuh"
(4.x) and "Demo Wazuh 5.0 (preview)" — the same story in the 5.0 shape (findings, events and state indices, rule
UUIDs, severities), read through the real 5.x adapter. The 5.x source adds a stock rule that fires every hour on
the anacron cron line (known noise) and `sudo cat /etc/shadow` that no rule reports: the AI drafts a Sigma-style
rule for it, and "Approve and deploy" takes it through an in-memory Content Manager (draft → test → logtest →
live); the live rule finds the event. Two sources and `WDT_PUBLIC_DEMO=full` need 0.19.0 or later; read-only
(`WDT_PUBLIC_DEMO=true`) works from 0.16.0.

What makes it safe to publish:

- `WDT_DEMO=true`: synthetic alerts and vulnerabilities in memory, no Wazuh, no indexer, `LLM_PROVIDER=mock` (no model,
  no API key). Nothing is stored; a restart resets everything.
- `WDT_PUBLIC_DEMO=full`: every visitor is an **admin** — AI rounds (mock model), decisions, settings, rule
  deployment into the in-memory stand-ins. Nothing reaches outside: notification channels, LLM keys, backup
  targets and integrations are only ever read from the environment, and they stay empty. Visitors share one state;
  the nightly restart resets it. `WDT_PUBLIC_DEMO=true` makes every visitor a read-only **viewer** instead. The
  switch is ignored unless `WDT_DEMO=true`, so it cannot open a real installation.
- `APP_PASSWORD` is a long random value nobody needs; `MCP_TOKEN` and every notification channel stay empty.
- The container runs non-root, with a read-only root filesystem and no capabilities.

## Option A — any Docker host + Cloudflare Tunnel (no open port)

1. Cloudflare dashboard → Zero Trust → Networks → Tunnels → *Create a tunnel* (cloudflared), name `occultera-demo`.
   Public hostname: `demo.occultera.dev` → service `http://occultera-demo:8080`. Copy the tunnel token.
2. On the host:

   ```sh
   cd deploy/demo
   printf 'TUNNEL_TOKEN=%s\nAPP_PASSWORD=%s\nAPP_SECRET=%s\n' "<tunnel token>" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env
   docker compose up -d
   ```

3. Reset the data every night (optional; a restart is the reset):

   ```sh
   (crontab -l 2>/dev/null; echo '17 3 * * * cd /path/to/deploy/demo && docker compose restart occultera-demo') | crontab -
   ```

## Option B — Kubernetes

```sh
kubectl create namespace occultera-demo
kubectl -n occultera-demo create secret generic occultera-secret \
  --from-literal=APP_PASSWORD="$(openssl rand -hex 32)" --from-literal=APP_SECRET="$(openssl rand -hex 32)"
kubectl apply -k deploy/demo/kubernetes
```

Expose the `occultera` Service in the `occultera-demo` namespace on `demo.occultera.dev` with your ingress (or a Cloudflare Tunnel in the
cluster). The CronJob in the overlay restarts the `occultera` Deployment at 03:17 UTC to reset the data.

## In front of it (Cloudflare)

- A rate-limiting rule for `demo.occultera.dev`, e.g. 120 requests per minute per IP.
- Caching off for the host (the pages are per visitor).
- After it is live, build the website with `DEMO_URL=https://demo.occultera.dev/ python3 src/build.py` so the
  “Live demo” buttons appear.
