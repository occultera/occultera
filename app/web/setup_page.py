# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Settings → Add an environment: test a Wazuh connection and get the configuration to paste (app/setup_wizard.py).
Admin only (``/settings`` routes); off in the public demo, where it would connect to addresses visitors type."""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .. import auditlog, setup_wizard
from ..i18n import t
from ..observability import REQUEST_ID
from .common import actor, public_demo_enabled, role, ui_lang
from .common import ctx as _ctx
from .ui import tpl

router = APIRouter()
_one_at_a_time = asyncio.Semaphore(1)
STEPS = ("indexer", "account", "version", "alerts", "vulns", "storage", "api", "schema")


class ProbeReq(BaseModel):
    id: str
    name: str
    indexer_url: str
    indexer_user: str = ""
    indexer_password: str = ""
    verify_tls: bool = True
    ca_file: str = ""
    ca_pem: str = ""
    api_url: str = ""
    api_user: str = ""
    api_password: str = ""
    storage_prefix: str = "daily-triage"


@router.get("/settings/new-environment", response_class=HTMLResponse)
async def page(request: Request):
    return tpl.TemplateResponse(request, "setup.html", _ctx(request, off=public_demo_enabled(),
                                                            taken=[e.id for e in request.app.state.rt.settings.environments]))


@router.post("/api/settings/environment-probe")
async def environment_probe(request: Request, body: ProbeReq):
    if public_demo_enabled():
        raise HTTPException(403, "not available in the public demo")
    lang = ui_lang(request)
    target = setup_wizard.Target(**body.model_dump())
    try:
        setup_wizard.validate(target)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if _one_at_a_time.locked():
        raise HTTPException(429, "a connection test is already running")
    async with _one_at_a_time:
        await asyncio.wait_for(setup_wizard.probe(target), timeout=90)
    auditlog.record("settings.environment_probe", actor=actor(request), role=role(request) or "", target=target.id,
                    result="ok", request_id=REQUEST_ID.get(), method="POST", path_=request.url.path,
                    detail={"indexer": urlsplit(target.indexer_url).hostname, "api": bool(target.api_url),
                            "steps": {s["key"]: s["status"] for s in target.steps if not s["key"].startswith("_")}})
    steps = []
    for s in target.steps:
        if s["key"].startswith("_"):
            continue
        steps.append({"key": s["key"], "status": s["status"], "label": t(lang, f"wiz.step.{s['key']}"),
                      "detail": s["detail"], "advice": t(lang, s["advice"], **s["args"]) if s["advice"] else ""})
    det = next((s for s in target.steps if s["key"] == "_detected"), {})
    taken = target.id in {e.id for e in request.app.state.rt.settings.environments}
    return {"steps": steps, "config": setup_wizard.config(target), "major": det.get("major"),
            "id_taken": taken, "ok": all(s["status"] != "fail" for s in steps)}
