# SPDX-License-Identifier: AGPL-3.0-only
"""5.x has no XML rules, logtest or /rules: the UI, the API and the AI tools do not offer them; 4.x keeps all."""
import os
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = os.path.dirname(os.path.dirname(__file__))
os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s",
                  WDT_SCHEDULER="false", WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml"))

from app.main import app  # noqa: E402
from app.wazuh import schema as W  # noqa: E402

XML_TOOLS = {"validate_rule_xml", "simulate_rule"}
API_RULE_TOOLS = {"rule_info", "logtest"}


def _toolbox(version):
    from app.agent.tools import ToolBox
    from app.config.core import Environment
    env = Environment(id=f"t{version}", name="t", indexer={"url": "https://i:9200"}, wazuh_version=version)
    return set(ToolBox(env, object(), object(), None, mode="tools")._handlers)


def test_ai_tools_follow_the_capabilities():
    four, five = _toolbox("4"), _toolbox("5")
    assert XML_TOOLS | API_RULE_TOOLS | {"agent_info"} <= four
    assert not (XML_TOOLS | API_RULE_TOOLS) & five and "agent_info" in five
    assert four - five == XML_TOOLS | API_RULE_TOOLS


def test_deploy_needs_the_capability():
    from app.config.core import Environment
    from app.ruledeploy import RuleDeployMixin
    rd = {"enabled": True, "username": "deploy", "password": "x"}
    api = {"url": "https://m:55000"}
    mk = SimpleNamespace(demo=False)
    four = Environment(id="d4", name="d", indexer={"url": "https://i:9200"}, api=api, rule_deploy=rd)
    five = Environment(id="d5", name="d", indexer={"url": "https://i:9200"}, api=api, rule_deploy=rd, wazuh_version="5")
    assert RuleDeployMixin.deploy_ready(mk, four) and not RuleDeployMixin.deploy_ready(mk, five)


@pytest.fixture(scope="module")
def c():
    with TestClient(app) as client:
        assert client.post("/login", data={"password": "pw"}, follow_redirects=False).status_code == 303
        yield client


def test_whatif_and_deploy_are_hidden_on_5x(c):
    k = c.post("/api/e/demo/k/noise-draft", json={"rule_id": "31101", "mode": "skeleton"}).json()
    assert "data-whatif" in c.get("/e/demo/k?kind=rule_draft").text                 # 4.x: offered
    env = app.state.rt.envs["demo"].env
    before = env.wazuh_version
    env.wazuh_version = "5"
    try:
        page = c.get("/e/demo/k?kind=rule_draft").text
        assert "data-whatif" not in page and "data-deploy" not in page
        assert c.get(f"/api/e/demo/k/{k['id']}/whatif").status_code == 409
    finally:
        env.wazuh_version = before
    assert W.schema_for(env) is W.V4
