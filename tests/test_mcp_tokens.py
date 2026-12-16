# SPDX-License-Identifier: AGPL-3.0-only
"""Personal MCP tokens (app/mcp_tokens.py, app/web/mcp_access.py): created from the UI, scoped by role, revocable."""
import os
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

ROOT = os.path.dirname(os.path.dirname(__file__))
os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s", WDT_SCHEDULER="false",
                  WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml"))

from app import mcp, mcp_tokens  # noqa: E402
from app.main import app  # noqa: E402
from app.web import common  # noqa: E402


def _rpc(c, tok, method, params=None, mid=1):
    return c.post("/mcp", headers={"Authorization": f"Bearer {tok}"},
                  json={"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})


def _login(c, pw):
    c.cookies.clear()
    assert c.post("/login", data={"password": pw}, follow_redirects=False).status_code == 303


@pytest.fixture()
def c(monkeypatch):
    monkeypatch.delenv("MCP_TOKEN", raising=False)
    monkeypatch.delenv("MCP_USER_TOKENS", raising=False)
    monkeypatch.setattr(mcp, "MCP_AUTH_FAILS", common.Throttle(limit=0, window=300))
    monkeypatch.setattr(mcp, "MCP_REQUESTS", common.Throttle(limit=0, window=60))
    mcp_tokens.reset_cache()
    with TestClient(app) as client:
        yield client
    mcp_tokens.reset_cache()


def test_admin_creates_a_read_token_and_connects(c):
    _login(c, "pw")
    page = c.get("/mcp-access")
    assert page.status_code == 200 and "data-mcp-new" in page.text and 'value="write"' in page.text
    r = c.post("/api/mcp/tokens", json={"name": "laptop", "scope": "read", "days": 30})
    assert r.status_code == 200, r.text
    d = r.json()
    tok = d["token"]
    assert tok.startswith("occ_") and len(tok) > 40 and d["url"].endswith("/mcp")
    assert tok in d["snippets"]["claude_code"] and "--transport http" in d["snippets"]["claude_code"]
    assert set(d["record"]["envs"]) == {"demo", "demo5"} and "sha256" not in d["record"]
    listed = c.get("/api/mcp/tokens").json()
    assert [x["name"] for x in listed] == ["laptop"] and tok not in str(listed)     # the token is shown once

    c.cookies.clear()                                                    # the MCP client has no UI session
    tools = {t["name"] for t in _rpc(c, tok, "tools/list").json()["result"]["tools"]}
    assert "search_alerts" in tools and not tools & mcp.WRITES          # read-only: no writes listed
    res = _rpc(c, tok, "tools/call", {"name": "start_review", "arguments": {"env": "demo"}}).json()["result"]
    assert res["isError"] and "read-only" in res["content"][0]["text"]
    envs = _rpc(c, tok, "tools/call", {"name": "list_environments", "arguments": {}}).json()["result"]
    assert "demo5" in envs["content"][0]["text"]
    prompts = {p["name"] for p in _rpc(c, tok, "prompts/list").json()["result"]["prompts"]}
    assert prompts == {"help"}                                           # the daily review writes


def test_write_token_lists_the_writes_and_revoke_stops_it(c):
    _login(c, "pw")
    d = c.post("/api/mcp/tokens", json={"name": "ci", "scope": "write", "days": 0}).json()
    tok, tid = d["token"], d["record"]["id"]
    assert d["record"]["expires_at"] is None
    c.cookies.clear()
    tools = {t["name"] for t in _rpc(c, tok, "tools/list").json()["result"]["tools"]}
    assert mcp.WRITES <= tools
    _login(c, "pw")
    assert c.post(f"/api/mcp/tokens/{tid}/revoke").status_code == 200
    c.cookies.clear()
    assert _rpc(c, tok, "ping").status_code == 401


def test_viewer_gets_read_only_and_cannot_touch_others(c):
    _login(c, "pw")
    admin_tid = c.post("/api/mcp/tokens", json={"name": "admin-tok", "scope": "read", "days": 90}).json()["record"]["id"]
    _login(c, "vwpw")
    page = c.get("/mcp-access").text
    assert 'value="write"' not in page and "admin-tok" not in page      # own tokens only, no write option
    assert c.post("/api/mcp/tokens", json={"name": "v", "scope": "write", "days": 90}).status_code == 403
    assert c.post("/api/mcp/tokens", json={"name": "v", "scope": "read", "days": 90}).status_code == 200
    assert c.post(f"/api/mcp/tokens/{admin_tid}/revoke").status_code == 403
    assert [x["name"] for x in c.get("/api/mcp/tokens").json()] == ["v"]


def test_bad_input_and_limits(c):
    _login(c, "pw")
    assert c.post("/api/mcp/tokens", json={"name": "", "scope": "read", "days": 90}).status_code == 400
    assert c.post("/api/mcp/tokens", json={"name": "x", "scope": "read", "days": 7}).status_code == 400
    assert c.post("/api/mcp/tokens", json={"name": "<b>", "scope": "read", "days": 90}).status_code == 400
    for i in range(mcp_tokens.MAX_PER_OWNER):
        assert c.post("/api/mcp/tokens", json={"name": f"t{i}", "scope": "read", "days": 90}).status_code == 200
    assert c.post("/api/mcp/tokens", json={"name": "one-more", "scope": "read", "days": 90}).status_code == 400


async def test_expired_token_is_refused(c):
    rt = c.app.state.rt
    tok, rec = await mcp_tokens.create(rt, name="old", owner="ui · admin", role="admin", scope="read", days=30,
                                       envs=["demo"])
    assert await mcp_tokens.lookup(rt, tok)
    toks = await mcp_tokens._load(rt, fresh=True)
    toks[-1]["expires_at"] = (datetime.now(UTC) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    await mcp_tokens._save(rt, toks)
    assert await mcp_tokens.lookup(rt, tok) is None
    assert await mcp_tokens.lookup(rt, tok[:-1] + ("A" if tok[-1] != "A" else "B")) is None


async def test_token_only_reaches_its_environments(c):
    rt = c.app.state.rt
    tok, _ = await mcp_tokens.create(rt, name="only5", owner="ui · admin", role="admin", scope="read", days=30,
                                     envs=["demo5"])
    r = _rpc(c, tok, "tools/call", {"name": "search_alerts", "arguments": {"env": "demo", "size": 1}}).json()["result"]
    assert "not permitted" in r["content"][0]["text"]
    tools = _rpc(c, tok, "tools/list").json()["result"]["tools"]
    search = next(t for t in tools if t["name"] == "search_alerts")
    assert search["inputSchema"]["properties"]["env"]["enum"] == ["demo5"]


def test_switch_off_and_public_demo(c, monkeypatch):
    monkeypatch.setenv("MCP_USER_TOKENS", "false")
    _login(c, "pw")
    assert "data-mcp-new" not in c.get("/mcp-access").text
    assert c.post("/api/mcp/tokens", json={"name": "x", "scope": "read", "days": 90}).status_code == 404
    assert c.post("/mcp", json={}).status_code == 404                  # no operator token either
    monkeypatch.setenv("MCP_TOKEN", "operator-token-123456")
    assert _rpc(c, "operator-token-123456", "ping").status_code == 200  # the operator token still works
    assert not mcp_tokens.enabled({"WDT_DEMO": "true", "WDT_PUBLIC_DEMO": "full"})


def test_bridge_script_download(c):
    _login(c, "pw")
    r = c.get("/mcp-access/occultera-mcp.py")
    assert r.status_code == 200 and "WDT_MCP_TOKEN" in r.text and "attachment" in r.headers["content-disposition"]


def test_guide_markdown_download(c):
    _login(c, "pw")
    page = c.get("/mcp-access").text
    assert "/mcp-access/occultera-mcp.md" in page
    r = c.get("/mcp-access/occultera-mcp.md")
    assert r.status_code == 200 and 'filename="occultera-mcp.md"' in r.headers["content-disposition"]
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "PASTE_YOUR_TOKEN_HERE" in body and "claude mcp add" in body and "Lucene regexp" in body
    assert "Bearer wdt_" not in body                                  # never a real token
