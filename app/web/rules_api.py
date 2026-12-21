# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x custom rules: exceptions (suggest / what-if / proposal) and drift."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import auditlog
from ..wazuh.schema import schema_for
from .common import actor
from .common import env as _env
from .common import role as _role
from .common import runtime as _rt

router = APIRouter()


class ExceptionReq(BaseModel):
    rule_id: str
    name: str = ""
    selection: dict = {}
    where: dict | None = None
    body: str = ""


def _v5_only(er) -> None:
    if schema_for(er.env).version != 5:
        raise HTTPException(409, "rule exceptions and rule drift are for Wazuh 5.x environments")


async def _x(call):
    from ..wazuh.v5.exceptions import ExceptionError
    try:
        return await call
    except ExceptionError as e:
        raise HTTPException(400, str(e)) from e
    except RuntimeError as e:
        raise HTTPException(502, str(e)) from e


@router.post("/api/e/{env_id}/k/exception/suggest")
async def api_exception_suggest(request: Request, env_id: str, body: ExceptionReq):
    """The custom rule behind a finding's rule id and the fields its findings have in common."""
    er = _env(request, env_id)
    _v5_only(er)
    return await _x(_rt(request).exception_suggest(env_id, body.rule_id, body.where))


@router.post("/api/e/{env_id}/k/exception/whatif")
async def api_exception_whatif(request: Request, env_id: str, body: ExceptionReq):
    er = _env(request, env_id)
    _v5_only(er)
    return await _x(_rt(request).exception_whatif(env_id, body.rule_id, body.selection))


@router.post("/api/e/{env_id}/k/exception/new")
async def api_exception_new(request: Request, env_id: str, body: ExceptionReq):
    er = _env(request, env_id)
    _v5_only(er)
    doc = await _x(_rt(request).exception_propose(env_id, body.rule_id, body.name, body.selection,
                                                  actor(request), body=body.body))
    auditlog.record("knowledge.exception.propose", actor=actor(request), role=_role(request), env=env_id,
                    target=doc["id"], detail={"rule_id": body.rule_id, "filter": doc.get("filter_name")})
    return doc


@router.get("/api/e/{env_id}/rules/drift")
async def api_rules_drift(request: Request, env_id: str):
    er = _env(request, env_id)
    _v5_only(er)
    return await _x(_rt(request).drift_overview(env_id))
