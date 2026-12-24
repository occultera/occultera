# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Detection test: page and actions (app/detect.py)."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .. import detect
from ..i18n import t
from .common import actor, ui_lang
from .common import ctx as _ctx
from .common import env as _env
from .common import safe as _safe
from .ui import tpl

router = APIRouter()


class StartReq(BaseModel):
    test: str = Field(max_length=40)
    host: str = Field("", max_length=200)
    title: str = Field("", max_length=300)
    marker: str = Field("", max_length=200)


async def _do(request: Request, call):
    try:
        return await call
    except detect.DetectError as e:
        raise HTTPException(400, t(ui_lang(request), str(e))) from e


@router.get("/e/{env_id}/detect", response_class=HTMLResponse)
async def detect_page(request: Request, env_id: str, host: str = ""):
    er = _env(request, env_id)
    d = await _safe(detect.overview(er), None, request=request)
    return tpl.TemplateResponse(request, "detect.html", _ctx(request, er=er, env=er.env, d=d, host=host[:200]))


@router.post("/api/e/{env_id}/detect")
async def api_detect_start(request: Request, env_id: str, body: StartReq):
    er = _env(request, env_id)
    return await _do(request, detect.start(er, body.test, body.host, actor(request), body.title, body.marker))


@router.post("/api/e/{env_id}/detect/{rid}/check")
async def api_detect_check(request: Request, env_id: str, rid: str):
    return await _do(request, detect.check(_env(request, env_id), rid))


@router.post("/api/e/{env_id}/detect/{rid}/remove")
async def api_detect_remove(request: Request, env_id: str, rid: str):
    await detect.remove(_env(request, env_id), rid)
    return {"ok": True}


@router.post("/api/e/{env_id}/detect/{rid}/request")
async def api_detect_request(request: Request, env_id: str, rid: str):
    er, lang = _env(request, env_id), ui_lang(request)
    run = next((r for r in (await detect.overview(er))["runs"] if r["id"] == rid), None)
    name = (run["title"] or t(lang, f"dt.t.{run['test']}")) if run else ""
    return await _do(request, detect.ask_for_rule(er, rid, t(lang, "dt.req_title", name=name), actor(request)))
