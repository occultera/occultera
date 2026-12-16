# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The "MCP access" page: every signed-in user creates, sees and revokes their own MCP tokens (app/mcp_tokens.py)
and copies a ready configuration for their MCP client. Admins also see and revoke everyone's tokens."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from .. import auditlog, authz, mcp_tokens
from ..observability import REQUEST_ID
from .common import actor, role
from .common import ctx as _ctx
from .common import runtime as _rt
from .ui import APP_DIR, tpl

router = APIRouter()
BRIDGE = APP_DIR.parent / "tools" / "mcp_bridge.py"


class TokenReq(BaseModel):
    name: str
    scope: str = "read"
    days: int = 90


def _who(request: Request) -> tuple[str, str, bool]:
    r = role(request) or authz.ADMIN
    return mcp_tokens.owner_key(actor(request), r), r, r == authz.ADMIN


def _envs_for(request: Request, r: str) -> list[str]:
    rt = _rt(request)
    scope = authz.env_scope(r)
    return sorted(e for e in authz.mcp_envs(rt.envs) if scope is None or e in scope)


def mcp_url(request: Request) -> str:
    ui = (getattr(_rt(request).settings.notify, "ui_url", "") or "").rstrip("/")
    return (ui or str(request.base_url).rstrip("/")) + "/mcp"


def snippets(url: str, token: str, bridge_url: str) -> dict[str, str]:
    """Copy-paste configuration per client. ``token`` may be a placeholder for the page before creation."""
    auth = f"Bearer {token}"
    return {
        "claude_code": f'claude mcp add --transport http occultera {url} --header "Authorization: {auth}"',
        "json": json.dumps({"mcpServers": {"occultera": {"type": "http", "url": url,
                                                          "headers": {"Authorization": auth}}}}, indent=2),
        "vscode": json.dumps({"servers": {"occultera": {"type": "http", "url": url,
                                                         "headers": {"Authorization": auth}}}}, indent=2),
        "desktop": json.dumps({"mcpServers": {"occultera": {
            "command": "python3", "args": ["/path/to/occultera-mcp.py", url],
            "env": {"WDT_MCP_TOKEN": token}}}}, indent=2),
        "bridge": f"curl -fsSL -o occultera-mcp.py {bridge_url}   # or download it from this page",
        "test": (f"curl -s {url} -H 'Authorization: {auth}' -H 'Content-Type: application/json' "
                 "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}' | head -c 300"),
    }


@router.get("/mcp-access", response_class=HTMLResponse)
async def mcp_access_page(request: Request):
    from ..mcp import token as operator_token
    owner, r, admin = _who(request)
    on = mcp_tokens.enabled()
    toks = await mcp_tokens.list_for(_rt(request), owner, admin) if on else []
    url = mcp_url(request)
    base = url[: -len("/mcp")]
    return tpl.TemplateResponse(request, "mcp_access.html", _ctx(
        request, tokens=toks, on=on, operator=bool(operator_token()), url=url, owner=owner, is_admin=admin,
        token_envs=_envs_for(request, r), expiry=mcp_tokens.EXPIRY_DAYS, max_per_owner=mcp_tokens.MAX_PER_OWNER,
        bridge_url=f"{base}/mcp-access/occultera-mcp.py"))


@router.get("/api/mcp/tokens")
async def api_tokens(request: Request):
    if not mcp_tokens.enabled():
        raise HTTPException(404, "personal MCP tokens are off")
    owner, _, admin = _who(request)
    return await mcp_tokens.list_for(_rt(request), owner, admin)


@router.post("/api/mcp/tokens")
async def api_token_create(request: Request, body: TokenReq):
    if not mcp_tokens.enabled():
        raise HTTPException(404, "personal MCP tokens are off")
    owner, r, _ = _who(request)
    try:
        tok, rec = await mcp_tokens.create(_rt(request), name=body.name, owner=owner, role=r, scope=body.scope,
                                           days=body.days, envs=_envs_for(request, r))
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    auditlog.record("mcp.token.create", actor=actor(request), role=r, target=rec["id"], result="ok",
                    request_id=REQUEST_ID.get(), method="POST", path_=request.url.path,
                    detail={"name": rec["name"], "scope": rec["scope"], "envs": rec["envs"], "expires": rec["expires_at"]})
    url = mcp_url(request)
    bridge_url = url[: -len("/mcp")] + "/mcp-access/occultera-mcp.py"
    return {"token": tok, "record": rec, "url": url, "snippets": snippets(url, tok, bridge_url)}


@router.post("/api/mcp/tokens/{tid}/revoke")
async def api_token_revoke(request: Request, tid: str):
    owner, r, admin = _who(request)
    try:
        rec = await mcp_tokens.revoke(_rt(request), tid, owner, admin)
    except KeyError as e:
        raise HTTPException(404, "no such token") from e
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    auditlog.record("mcp.token.revoke", actor=actor(request), role=r, target=tid, result="ok",
                    request_id=REQUEST_ID.get(), method="POST", path_=request.url.path,
                    detail={"name": rec["name"], "owner": rec["owner"]})
    return rec


@router.get("/mcp-access/occultera-mcp.md")
async def guide_markdown(request: Request):
    """Connection snippets for every client, usage rules for the AI and this installation's tool guide, as one
    Markdown file (no token in it: a placeholder the user replaces)."""
    from ..mcp import EXTRA
    from ..mcp import enabled as mcp_enabled
    from ..mcp_guide import TOKEN_PLACEHOLDER, guide, markdown, setup_markdown
    from .common import ui_lang
    _, r, _ = _who(request)
    url = mcp_url(request)
    snips = snippets(url, TOKEN_PLACEHOLDER, url[: -len("/mcp")] + "/mcp-access/occultera-mcp.py")
    lang = ui_lang(request)
    envs = _envs_for(request, r)
    g = markdown(guide(_rt(request), envs, EXTRA, lang), lang) if mcp_enabled() and envs else None
    return PlainTextResponse(setup_markdown(url, snips, g), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="occultera-mcp.md"'})


@router.get("/mcp-access/occultera-mcp.py")
async def bridge_script():
    """The stdio bridge (standard-library Python) for clients that only start local servers."""
    p = Path(BRIDGE)
    if not p.is_file():
        raise HTTPException(404, "bridge script not shipped with this build")
    return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="text/x-python",
                             headers={"Content-Disposition": 'attachment; filename="occultera-mcp.py"'})
