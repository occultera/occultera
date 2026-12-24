# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Server-rendered pages."""
from __future__ import annotations

import re
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import worklist
from ..rules import extract_xml
from ..wazuh.schema import schema_for
from .common import ctx as _ctx
from .common import env as _env
from .common import runtime as _rt
from .common import safe as _safe
from .common import ui_lang
from .common import visible as _visible
from .ui import tpl

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def today(request: Request, env: str | None = None):
    """Landing page: everything that waits for a person in one environment (app/worklist.py)."""
    rt = _rt(request)
    vis = _visible(request)
    lid = env or request.cookies.get("occ_env")
    er = next((x for x in vis if x.env.id == lid), vis[0] if vis else None)
    if er is None:
        return tpl.TemplateResponse(request, "today.html", _ctx(request, t=None, sel=None))

    async def read(coro, default):
        return await _safe(coro, default, request=request)
    t = await worklist.build(rt, er, read)
    return tpl.TemplateResponse(request, "today.html", _ctx(request, t=t, sel=er.env))


@router.get("/overview", response_class=HTMLResponse)
async def dashboard(request: Request, env: str | None = None, period: str = "24h"):
    import asyncio

    from ..dash import PERIODS, overview
    rt = _rt(request)
    lang = ui_lang(request)
    period = period if period in PERIODS else "24h"
    vis = _visible(request)
    sel = next((er for er in vis if er.env.id == env), vis[0] if vis else None)
    overviews = await asyncio.gather(*[_safe(overview(er.env, er.ix, period), None, request=request) for er in vis])
    tiles = []
    for er, ov in zip(vis, overviews, strict=True):
        runs = await _safe(er.repo.list_runs(3, light=True), [], request=request)
        last = next((r for r in runs if r.get("status") == "done"), None)
        live = await _safe(rt.liveness_state(er.env.id), None, request=request) if er.env.liveness.enabled else None
        waiting = await _safe(rt.inbox(er.env.id), [], request=request) if len(vis) > 1 else []
        urgent_n = sum(1 for it in waiting if worklist.is_urgent(it["finding"]))
        tiles.append({"env": er.env, "ov": ov, "last": last, "live": live, "on": sel is er,
                      "waiting": len(waiting), "urgent": urgent_n})
    cards = []
    for er in [sel] if sel else []:
        runs = await _safe(er.repo.list_runs(8, light=True), [], request=request)
        last = next((r for r in runs if r.get("status") == "done"), None)
        props = await _safe(er.repo.list_knowledge(status="proposed"), [], request=request)
        inbox = await _safe(rt.inbox(er.env.id), [], request=request)
        urgent = sum(1 for it in inbox if worklist.is_urgent(it["finding"]))
        live = await _safe(rt.liveness_state(er.env.id), None, request=request) if er.env.liveness.enabled else None
        st = await _safe(rt.env_settings(er), None, request=request)
        setup = [   # first-run checklist on the dashboard: shown until every step is done
            ("first_report", bool(last), f"/e/{er.env.id}"),
            ("schedule", bool(st and st.schedule(er.env.schedule).enabled), f"/e/{er.env.id}/settings#ai"),
            ("channel", bool(rt.settings.notify_for(er.env).channels), wiki_url(lang, "Configuration")),
            ("watch", bool(st and st.watch.enabled), f"/e/{er.env.id}/settings#watch"),
            ("privacy", getattr(er.env.privacy, "mode", "off") == "mask", wiki_url(lang, "Privacy")),
        ]
        cards.append({"env": er.env, "last": last, "setup": [] if all(d for _, d, _ in setup) else setup, "running": er.current_run, "next": rt.next_run(er.env, lang), "live": live,
                      "proposals": len(props), "inbox": len(inbox), "urgent": urgent,
                      "questions": worklist.open_questions(runs)})
    ov = next((t["ov"] for t in tiles if t["on"]), None)
    return tpl.TemplateResponse(request, "dashboard.html", _ctx(request, cards=cards, tiles=tiles, ov=ov,
                                                                period=period, periods=list(PERIODS),
                                                                sel=sel.env if sel else None))


@router.get("/e/{env_id}/attack", response_class=HTMLResponse)
async def attack_page(request: Request, env_id: str, days: int = 7, tactic: str = ""):
    from ..mitre import matrix
    er = _env(request, env_id)
    days = days if days in (1, 7, 14, 30) else 7
    m = await _safe(matrix(er.env, er.ix, days=days), None, request=request)
    return tpl.TemplateResponse(request, "attack.html", _ctx(request, er=er, env=er.env, m=m, days=days,
                                                             tactic=tactic))


@router.get("/e/{env_id}/pulse", response_class=HTMLResponse)
async def pulse_page(request: Request, env_id: str, c: str = ""):
    from ..pulse import pulse
    from ..services import clusters_of
    from ..settingsdoc import EGRESS_EXCLUDE
    er = _env(request, env_id)
    clusters = clusters_of(er.sources)
    if not clusters and _rt(request).demo:
        from ..demo_pulse import DemoPrometheus
        clusters = {"demo": DemoPrometheus()}
    if not clusters:
        raise HTTPException(404, "no Prometheus source for this environment")
    name = c if c in clusters else next(iter(clusters))
    st = await _safe(_rt(request).env_settings(er), None, request=request)
    exclude = st.watch.egress_excluded() if st else list(EGRESS_EXCLUDE)
    from ..pulse_ai import cached
    p = await _safe(pulse(f"{er.env.id}:{name}", clusters[name], exclude), None, request=request)
    return tpl.TemplateResponse(request, "pulse.html", _ctx(request, er=er, env=er.env, p=p, cluster=name,
                                                            clusters=list(clusters),
                                                            explained=cached(er.env.id, name)))


@router.get("/e/{env_id}", response_class=HTMLResponse)
async def env_page(request: Request, env_id: str):
    er = _env(request, env_id)
    runs = await _safe(er.repo.list_runs(60, light=True), [], request=request)
    await _safe(_rt(request).env_settings(er), None, request=request)       # the AI-round times set in the UI
    return tpl.TemplateResponse(request, "env.html", _ctx(request, er=er, env=er.env, runs=runs,
                                                          schedule=_rt(request).schedule_for(er),
                                                          next=_rt(request).next_run(er.env, ui_lang(request))))


@router.get("/e/{env_id}/r/{run_id}", response_class=HTMLResponse)
async def report_page(request: Request, env_id: str, run_id: str):
    er = _env(request, env_id)
    run = await er.repo.get_run(run_id)
    if not run:
        raise HTTPException(404)
    c = run.get("collected") or {}
    hourly = (c.get("volume") or {}).get("hourly") or []
    mx = max([h["n"] for h in hourly] or [1]) or 1
    props = []
    for pid in run.get("proposals") or []:
        d = await er.store.get("knowledge", pid)
        if d:
            props.append(d)
    return tpl.TemplateResponse(request, "report.html", _ctx(request, er=er, env=er.env, run=run, c=c,
                                                             hourly=hourly, hmax=mx, proposals=props))


@router.get("/e/{env_id}/inbox", response_class=HTMLResponse)
async def inbox_page(request: Request, env_id: str, i: int = 0, key: str | None = None):
    er = _env(request, env_id)
    items = await _safe(_rt(request).inbox(env_id), [], request=request)
    runs = await _safe(er.repo.list_runs(8, light=True), [], request=request)
    questions = worklist.open_questions(runs)[:10]
    if key:   # deep link from a notification: the item may have moved since the message was sent
        i = next((n for n, g in enumerate(items) if g["key"] == key), i)
    i = max(0, min(i, len(items) - 1)) if items else 0
    return tpl.TemplateResponse(request, "inbox.html", _ctx(request, er=er, env=er.env, items=items, i=i,
                                                            item=items[i] if items else None, questions=questions))


@router.get("/e/{env_id}/k", response_class=HTMLResponse)
async def knowledge_page(request: Request, env_id: str, kind: str | None = None, status: str | None = None):
    er = _env(request, env_id)
    await _safe(_rt(request).ensure_seed(er), 0, request=request)
    rows = await _safe(er.repo.list_knowledge(kinds=[kind] if kind else None, status=status or None, size=500), [],
                       request=request)
    order = {"proposed": 0, "active": 1, "closed": 2, "rejected": 3}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["kind"]))
    for r in rows:
        if r.get("kind") == "rule_draft":
            r["_xml"] = r.get("rule") or extract_xml(r)     # Wazuh 5.x drafts carry Sigma-style YAML
            r["_fmt"] = "yaml" if r.get("rule") else "xml"
    ctx_md = er.env.context_text(_rt(request).settings.base_dir) if kind in (None, "context") and not status else ""
    return tpl.TemplateResponse(request, "knowledge.html", _ctx(request, er=er, env=er.env, rows=rows,
                                                                kind=kind, status=status, ctx_md=ctx_md,
                                                                deploy_on=_rt(request).deploy_ready(er.env),
                                                                whatif_on=schema_for(er.env).can("rule_simulate"),
                                                                deploy_doc=wiki_url(ui_lang(request), "Features")))


@router.get("/e/{env_id}/audit", response_class=HTMLResponse)
async def audit_page(request: Request, env_id: str, month: str | None = None):
    er = _env(request, env_id)
    if month and not re.fullmatch(r"\d{4}-\d{2}", month):
        raise HTTPException(400, "month must be YYYY-MM")
    d = await _rt(request).audit(env_id, month)
    now = datetime.now(UTC)
    months = []
    y, m = now.year, now.month
    for _ in range(12):
        months.append(f"{y:04d}-{m:02d}")
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    return tpl.TemplateResponse(request, "audit.html", _ctx(request, er=er, env=er.env, a=d, months=months))


def wiki_url(lang: str, page: str = "Home") -> str:
    from .ui import SOURCE_URL
    return f"{SOURCE_URL}/wiki/{page}{'-TR' if lang == 'tr' else ''}"


@router.get("/about", response_class=HTMLResponse)
async def about_page(request: Request):
    """Version, documentation links and what is switched on in each environment (no secrets)."""
    from .. import authz
    from ..mcp import enabled as mcp_enabled
    rt = _rt(request)
    lang = ui_lang(request)
    mcp_on = mcp_enabled()
    mcp_ids = authz.mcp_envs(list(rt.envs))
    rows = []
    for er in _visible(request):
        e = er.env
        llm = rt.llm_cfg(e)
        rows.append({
            "env": e,
            "schedule": ", ".join(rt.schedule_for(er).all_times) if e.schedule.enabled else "",
            "model": f"{llm.provider} · {llm.model}",
            "deploy": rt.deploy_ready(e),
            "privacy": e.privacy.mode,
            "detect": e.privacy.detect and e.privacy.detect_sample > 0,
            "sources": sorted(k for k in er.sources if k != "clusters"),
            "liveness": e.liveness.enabled,
            "notify": rt.settings.notify_for(e).channels,
            "incident": [n for n, c in (("Zammad", e.incident.zammad), ("Jira", e.incident.jira)) if c],
            "mcp": mcp_on and e.id in mcp_ids,
        })
    base = str(request.base_url).rstrip("/")
    links = {k: wiki_url(lang, p) for k, p in (("home", "Home"), ("install", "Installation"), ("features", "Features"),
                                                ("privacy", "Privacy"), ("mcp", "MCP"), ("viewer", "Viewer-Mode"),
                                                ("sso", "SSO-Proxy-Auth"), ("config", "Configuration"),
                                                ("guide", "User-Guide"), ("name", "Name-and-Logo"),
                                                ("telemetry", "Telemetry"), ("upgrade", "Upgrade"))}
    import json as _json

    from ..telemetry import preview
    tel = preview(rt)
    tel_json = _json.dumps({"error": tel["error_example"], "usage": tel["usage"]}, indent=1, ensure_ascii=False)
    mcp_help = None
    if mcp_on:   # the same guide the MCP `help` tool returns (app/mcp_guide.py)
        from ..mcp import EXTRA
        from ..mcp_guide import guide
        mcp_help = guide(rt, sorted(mcp_ids), EXTRA, lang)
    return tpl.TemplateResponse(request, "about.html", _ctx(request, rows=rows, mcp_on=mcp_on, mcp_url=f"{base}/mcp",
                                                            links=links, tel_level=tel["level"], tel_json=tel_json,
                                                            mcp_help=mcp_help))


@router.get("/e/{env_id}/noise", response_class=HTMLResponse)
async def noise_page(request: Request, env_id: str, days: int = 7):
    from ..noise import noise_map
    er = _env(request, env_id)
    days = days if days in (1, 7, 14, 30) else 7
    nm = await _safe(noise_map(er.env, er.ix, days=days), None, request=request)
    peak = max((s["total"] for s in (nm or {}).get("series", [])), default=0)
    return tpl.TemplateResponse(request, "noise.html", _ctx(request, er=er, env=er.env, nm=nm, days=days, peak=peak,
                                                            xml_rules=schema_for(er.env).can("rule_simulate")))


@router.get("/e/{env_id}/rules", response_class=HTMLResponse)
async def rules_page(request: Request, env_id: str, rule: str = ""):
    """Wazuh 5.x custom rules: one table with all their ids, drift between spaces and package files, and the
    "Add exception" flow."""
    er = _env(request, env_id)
    v5 = schema_for(er.env).version == 5
    dr = await _safe(_rt(request).drift_overview(env_id), None, request=request) if v5 else None
    return tpl.TemplateResponse(request, "rules.html", _ctx(request, er=er, env=er.env, v5=v5, dr=dr, pick=rule))


@router.get("/e/{env_id}/impact", response_class=HTMLResponse)
async def impact_page(request: Request, env_id: str, days: int = 30):
    from .. import value
    er = _env(request, env_id)
    days = days if days in value.PERIODS else 30
    v = await _safe(value.build(_rt(request), env_id, days), None, request=request)
    return tpl.TemplateResponse(request, "impact.html", _ctx(request, er=er, env=er.env, v=v, days=days,
                                                             periods=value.PERIODS))


@router.get("/e/{env_id}/vulnerabilities", response_class=HTMLResponse)
async def vulnerabilities_page(request: Request, env_id: str, severity: str = "", product: str = "", page: int = 0):
    """Open findings from DefectDojo (app/dojo_view.py)."""
    from .. import dojo_view
    from ..dojo import DojoError
    er = _env(request, env_id)
    cfg = er.env.defectdojo
    if not dojo_view.ready(cfg):
        raise HTTPException(404, "DefectDojo is not configured for this environment")
    pid, v, err = int(product) if product.isdecimal() else 0, None, ""
    try:
        v = await dojo_view.load(env_id, cfg, severity, pid, max(0, min(page, 2000)), _rt(request).notify_transport)
    except DojoError as e:
        err = str(e)
    return tpl.TemplateResponse(request, "vulnerabilities.html", _ctx(
        request, er=er, env=er.env, v=v, err=err, severity=severity if severity in dojo_view.SEVERITIES else "",
        product=pid, base=dojo_view.link_base(cfg)))


@router.get("/e/{env_id}/connections", response_class=HTMLResponse)
async def connections_page(request: Request, env_id: str):
    from .. import connections
    er = _env(request, env_id)
    c = await _safe(connections.build(_rt(request), env_id), None, request=request)
    links = {k: wiki_url(ui_lang(request), p) for k, p in connections.WIKI.items()}
    return tpl.TemplateResponse(request, "connections.html", _ctx(request, er=er, env=er.env, c=c, links=links))


@router.get("/e/{env_id}/k/noise-pack", response_class=HTMLResponse)
async def noise_pack_page(request: Request, env_id: str):
    from .. import noisepack
    er = _env(request, env_id)
    np = await _safe(noisepack.overview(er, ui_lang(request)), None, request=request)
    return tpl.TemplateResponse(request, "noise_pack.html", _ctx(request, er=er, env=er.env, np=np))
