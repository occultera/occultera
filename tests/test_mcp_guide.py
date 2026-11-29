# SPDX-License-Identifier: AGPL-3.0-only
"""MCP guide: the `help` tool and prompt, the first-contact instruction, and the same guide in the About page."""
import os
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(__file__))


def _rpc(c, h, mid, method, params=None):
    return c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": mid, "method": method,
                                           "params": params or {}}).json()


def test_help_over_mcp_and_in_the_about_page(monkeypatch):
    from fastapi.testclient import TestClient
    os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", APP_SECRET="s", WDT_SCHEDULER="false",
                      WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml"))
    from app.main import app
    monkeypatch.setenv("MCP_TOKEN", "s3cret-token-for-the-guide")
    h = {"Authorization": "Bearer s3cret-token-for-the-guide"}
    with TestClient(app) as c:
        init = _rpc(c, h, 1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "t", "version": "1"}})["result"]
        assert "help" in init["instructions"] and "what they can do" in init["instructions"]

        tools = {t["name"]: t for t in _rpc(c, h, 2, "tools/list")["result"]["tools"]}
        assert "help" in tools and "env" not in tools["help"]["inputSchema"].get("properties", {})

        text = _rpc(c, h, 3, "tools/call", {"name": "help", "arguments": {}})["result"]["content"][0]["text"]
        assert text.startswith("# ") and "`search_alerts`" in text and "`start_review`" in text
        assert "`validate_rule_xml`" in text                      # the demo environment is Wazuh 4.x
        assert "`demo`" in text and "Wazuh 4.x" in text
        assert "submit_report" not in text                        # internal to the built-in AI round

        prompts = {p["name"] for p in _rpc(c, h, 4, "prompts/list")["result"]["prompts"]}
        assert {"help", "daily_review"} <= prompts
        msg = _rpc(c, h, 5, "prompts/get", {"name": "help"})["result"]["messages"][0]["content"]["text"]
        assert "help tool" in msg

        assert c.post("/login", data={"password": "pw"}, follow_redirects=False).status_code == 303
        page = c.get("/about").text
        assert "mcp-guide" in page and "search_alerts" in page


def test_guide_follows_each_environment():
    """Tools come from what each environment really offers; 5.x has no XML rule tools."""
    from app.config.core import Environment
    from app.i18n import t
    from app.mcp import EXTRA
    from app.mcp_guide import guide, markdown

    def er(eid, version):
        env = Environment(id=eid, name=eid, indexer={"url": "https://i:9200"}, wazuh_version=version)
        return SimpleNamespace(env=env, ix=object(), api=None, repo=None, sources={})

    rt = SimpleNamespace(envs={"old": er("old", "4"), "new": er("new", "5")})
    g = guide(rt, ["old", "new"], EXTRA, "tr")
    tools = {e["id"]: set(e["tools"]) for e in g["envs"]}
    assert "validate_rule_xml" in tools["old"] and "validate_rule_xml" not in tools["new"]
    assert {e["id"]: e["version"] for e in g["envs"]} == {"old": 4, "new": 5}
    xml = next(tl for grp in g["groups"] for tl in grp["tools"] if tl["name"] == "validate_rule_xml")
    assert xml["envs"] == ["old"]                                  # shown as available in "old" only
    assert g["groups"][0]["title"] == t("tr", "mg.grp.start")
    md = markdown(g, "tr")
    assert t("tr", "mg.rules.v5") in md and "_(old)_" in md and t("tr", "mg.safe.approve") in md
