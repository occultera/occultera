# SPDX-License-Identifier: AGPL-3.0-only
"""5.x has no XML rules, logtest or /rules: the UI, the API and the AI tools do not offer them; 4.x keeps all."""
import os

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


def test_deploy_ready_per_version():
    """4.x deploys XML through a write-enabled API user; 5.x through the indexer Content Manager (no API needed)."""
    from app.config.core import Environment
    from app.ruledeploy import RuleDeployMixin
    rd = {"enabled": True, "username": "deploy", "password": "x"}
    api = {"url": "https://m:55000"}
    mk = type("Rt", (RuleDeployMixin,), {"demo": False})()
    four = Environment(id="d4", name="d", indexer={"url": "https://i:9200"}, api=api, rule_deploy=rd)
    four_noapi = Environment(id="d4n", name="d", indexer={"url": "https://i:9200"}, rule_deploy=rd)
    five = Environment(id="d5", name="d", indexer={"url": "https://i:9200"}, rule_deploy=rd, wazuh_version="5")
    off = Environment(id="d5o", name="d", indexer={"url": "https://i:9200"}, wazuh_version="5")
    assert mk.deploy_ready(four) and not mk.deploy_ready(four_noapi)
    assert mk.deploy_ready(five) and not mk.deploy_ready(off)


@pytest.fixture(scope="module")
def c():
    with TestClient(app) as client:
        assert client.post("/login", data={"password": "pw"}, follow_redirects=False).status_code == 303
        yield client


def test_whatif_and_deploy_are_hidden_on_5x(c):
    k = c.post("/api/e/demo/k/noise-draft", json={"rule_id": "31101", "mode": "skeleton"}).json()
    assert "data-whatif" in c.get("/e/demo/k?kind=rule_draft").text                 # 4.x: offered
    assert 'data-noise-mode="skeleton"' in c.get("/e/demo/noise").text
    env = app.state.rt.envs["demo"].env
    before = env.wazuh_version
    env.wazuh_version = "5"
    try:
        page = c.get("/e/demo/k?kind=rule_draft").text
        assert "data-whatif" not in page              # XML replay is 4.x only; deployment is offered on 5.x too
        assert c.get(f"/api/e/demo/k/{k['id']}/whatif").status_code == 409
        assert 'data-noise-mode="skeleton"' not in c.get("/e/demo/noise").text
        assert c.post("/api/e/demo/k/noise-draft", json={"rule_id": "31101", "mode": "skeleton"}).status_code == 409
    finally:
        env.wazuh_version = before
    assert W.schema_for(env) is W.V4


def _env(version):
    from app.config.core import Environment
    return Environment(id=f"p{version}", name="p", indexer={"url": "https://i:9200"}, wazuh_version=version)


def test_prompt_rule_section_follows_the_version():
    from app.agent.prompts import METHOD, system_prompt
    four = system_prompt(_env("4"), "", [], "UTC")
    five = system_prompt(_env("5"), "", [], "UTC")
    lo, hi = _env("4").rule_deploy.id_min, _env("4").rule_deploy.id_max
    assert METHOD.replace("{id_range}", f"{lo}-{hi}") in four                     # 4.x: the method as before
    assert "## Rule drafts" not in five and "<if_sid>" not in five and "validate_rule_xml" not in five
    assert "Wazuh 5.x" in five and 'kind="request"' in five
    assert "## Work only a human can do" in five and "## Labels" in five


async def test_rule_drafts_are_refused_on_5x():
    from app.agent.tools import ToolBox
    tb = ToolBox(_env("5"), object(), None, None, mode="tools")
    r = await tb.propose_knowledge({"kind": "rule_draft", "title": "x", "body": "y", "xml": "<group/>"})
    assert "not available on Wazuh 5.x" in r["error"]
