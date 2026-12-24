# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Connection test used by the UI button and `python -m app.check`."""
from __future__ import annotations

from .store import now_iso
from .wazuh.resolve import is_auto, resolve
from .wazuh.schema import S, bind
from .wazuh.v5.adapt import adapt, raw_api, raw_indexer


class DiagnosticsMixin:
    async def check(self, env_id: str, with_llm: bool = True) -> list[dict]:
        """Checks every dependency of one environment; used by the UI button and `python -m app.check`."""
        rt = self.get(env_id)
        env = rt.env
        out: list[dict] = []
        found = None
        if is_auto(env):   # wazuh_version: auto follows the server, so the steps below query the right schema
            try:
                found = await resolve(env, raw_api(rt.api), raw_indexer(rt.ix))
            except Exception:  # noqa: BLE001 - the "wazuh" step reports why
                pass
            bind(env)
            adapt(rt)

        async def step(key, coro):
            try:
                detail = await coro
                out.append({"key": key, "ok": True, "detail": detail})
            except Exception as e:  # noqa: BLE001
                out.append({"key": key, "ok": False, "detail": f"{type(e).__name__}: {e}"})

        async def indexer():
            h = await rt.ix.cluster_health()
            return f"{env.indexer.url} — cluster {h.get('cluster_name', '?')} status {h.get('status')}"

        async def alerts():
            n = await rt.ix.count(env.alerts_index, {"range": {S.TS: {"gte": "now-24h"}}})
            if n == 0:
                raise RuntimeError(f"0 alerts in `{env.alerts_index}` — wrong index pattern or no read permission?")
            return f"{n:,} in `{env.alerts_index}`"

        async def vulns():
            n = await rt.ix.count(env.vuln_index, {"match_all": {}})
            return f"{n:,} documents in `{env.vuln_index}`" + (" (empty or not readable — optional)" if n == 0 else "")

        async def storage():
            await rt.store.ensure()
            probe = f"_probe_{env.id}"
            await rt.store.put("knowledge", probe, {"id": probe, "env": "__meta__", "kind": "probe",
                                                    "status": "closed", "title": "probe", "created_at": now_iso(),
                                                    "updated_at": now_iso()})
            await rt.store.delete("knowledge", probe)
            return f"`{env.storage_prefix}-*`"

        async def api():
            if not rt.api:
                return "not configured (optional: agent/manager health and logtest disabled)"
            info = await rt.api.info()
            return f"{env.api.url} — Wazuh {info.get('api_version')}"

        async def wazuh():
            from .wazuh.detect import detect, verdict
            d = found or await detect(rt.api, rt.ix, env.alerts_index)
            ok, detail = verdict(env.wazuh_version, d)
            if not ok:
                raise RuntimeError(detail)
            return detail

        async def llm():
            cfg = self.llm_cfg(env)
            if cfg.provider == "none":
                return "none — AI round through an MCP client (daily_review) or another assistant (brief download)"
            r = await self.llm_for(env, only=cfg).complete("Reply with the single word OK.",
                                                 [{"role": "user", "content": "ping"}], [])
            return f"{cfg.provider} {cfg.model or ''} → {r.text[:40]!r}"

        await step("indexer", indexer())
        await step("alerts", alerts())
        await step("vulns", vulns())
        await step("storage", storage())
        await step("api", api())
        await step("wazuh", wazuh())
        if S.version == 5:
            async def schema():
                from .wazuh import drift
                found = await drift.check(rt.ix, env)
                ref = drift.reference()
                n = sum(len(ref.get(k, [])) for k in ("findings", "vulnerabilities"))
                if any(x["severity"] == "critical" for x in found):
                    raise RuntimeError(f"fields Occultera needs are no longer mapped: {drift.summary(found)}")
                if found:
                    return f"{len(found)} of {n} fields missing (optional): {drift.summary(found)}"
                return f"{n} fields as in Wazuh {drift.REFERENCE_RELEASE()}"
            await step("schema", schema())
            if env.rule_deploy.enabled:
                async def deploy_user():
                    from .wazuh.indexer import Indexer
                    from .wazuh.v5 import deployuser
                    cfg = env.rule_deploy
                    ix = Indexer(env.indexer.model_copy(update={"username": cfg.username, "password": cfg.password}))
                    try:
                        return await deployuser.check(ix)
                    finally:
                        await ix.close()
                if not getattr(self, "demo", False):
                    await step("rule deploy", deploy_user())
        src = rt.sources
        from .services import clusters_of
        many = len(clusters_of(src)) > 1
        for cname, p in clusters_of(src).items():
            async def prom(p=p):
                r = await p.query("count(up == 1)")
                return f"{p.c.base_url} — {r['series'][0]['value'] if r['series'] else 0} targets up"
            await step(f"prometheus[{cname}]" if many else "prometheus", prom())
        if src.get("loki"):
            async def loki():
                return f"{src['loki'].c.base_url} — {len(await src['loki'].labels())} labels"
            await step("loki", loki())
        if env.sources.kubernetes.enabled:
            async def k8s():
                if not src.get("kubernetes"):
                    raise RuntimeError("Kubernetes source could not start (see the log)")
                r = await src["kubernetes"].get("nodes", limit=50)
                return f"{r['count']} nodes, " + f"{sum(1 for n in r['items'] if n.get('ready') == 'True')} ready"
            await step("kubernetes", k8s())
        if env.defectdojo.url and env.defectdojo.token and env.defectdojo.product_type:
            async def defectdojo():
                from .dojo import Dojo
                d = Dojo(env.defectdojo, self.notify_transport)
                try:
                    return await d.preflight()
                finally:
                    await d.close()
            await step("defectdojo", defectdojo())
        async def second():
            f = self.llm_cfg(env).fallback
            r = await self.llm_for(env, only=f).complete("Reply with the single word OK.", [{"role": "user", "content": "ping"}], [])
            return f"{f.provider} {f.model} → {r.text[:40]!r}"

        if with_llm:
            await step("llm", llm())
            if self.llm_cfg(env).fallback:
                await step("llm_fallback", second())
        return out
