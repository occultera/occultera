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
    assert not XML_TOOLS & five and "logtest" not in five and "agent_info" in five
    assert four - five == XML_TOOLS | {"logtest"}
    # 5.x counterparts: Sigma check with live fields, the live custom rule (rule_info), an exception's effect
    assert {"validate_rule", "rule_info", "simulate_exception"} <= five and not {"validate_rule", "simulate_exception"} & four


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
    assert "## Rule drafts (Wazuh 5.x)" in five
    assert "<if_sid>" not in five and "validate_rule_xml" not in five and "simulate_rule" not in five
    assert "process.command_line" in five and 'kind="request"' in five             # 5.x fields; noise → request
    assert 'kind="baseline"' in five and "event filter" in five     # standard-rule noise: known noise, no filter
    assert "## Work only a human can do" in five and "## Labels" in five


GOOD = """title: Sudo reading a credential file
logsource: {category: authentication}
detection:
  selection: {event.action: sudo, process.command_line|contains: /etc/shadow}
  condition: selection
level: high
tags: [attack.t1552.001]
"""


class EventsIx:
    """Answers the test queries over wazuh-events-v5-*: one event for 'shadow', none otherwise."""

    def __init__(self):
        self.queries = []

    async def search(self, index, body):
        q = body["query"]["bool"]["filter"][1]["query_string"]["query"]
        self.queries.append((index, q))
        hit = [{"_source": {"event": {"action": "sudo"}, "process": {"command_line": "/usr/bin/cat /etc/shadow"}}}]
        return {"hits": {"hits": hit if "shadow" in q else []}}


async def test_5x_rule_drafts_store_the_rule_and_the_real_test_events():
    from app.agent.tools import ToolBox
    from app.store import MemoryStore, Repo
    env = _env("5")
    ix = EventsIx()
    tb = ToolBox(env, ix, None, Repo(MemoryStore(), env.id), mode="tools")
    bad = await tb.propose_knowledge({"kind": "rule_draft", "title": "x", "rule": GOOD.replace("level: high", "level: 9")})
    assert "rule draft refused" in bad["error"] and "level" in bad["error"]
    miss = await tb.propose_knowledge({"kind": "rule_draft", "title": "x", "rule": GOOD,
                                       "tests": [{"query": 'process.command_line:"nothing"', "expect": "match"}]})
    assert "no event" in miss["error"]
    ok = await tb.propose_knowledge({"kind": "rule_draft", "title": "x", "rule": GOOD,
                                     "tests": [{"query": 'process.command_line:"/usr/bin/cat /etc/shadow"',
                                                "expect": "match"}]})
    assert ok["ok"] and ix.queries[-1][0] == "wazuh-events-v5-*"
    d = await tb.repo.s.get("knowledge", ok["id"])
    assert d["rule"] == GOOD and d["tests"][0]["event"]["process"]["command_line"] == "/usr/bin/cat /etc/shadow"
    assert "xml" not in d


def test_tool_specs_and_mcp_follow_the_versions():
    from app.agent.specs import PROPOSE_V5, SPECS, mixed_spec
    from app.agent.tools import ToolBox
    five = {s["name"]: s for s in ToolBox(_env("5"), object(), None, None, mode="tools").specs()}
    four = {s["name"]: s for s in ToolBox(_env("4"), object(), None, None, mode="tools").specs()}
    assert five["propose_knowledge"] is PROPOSE_V5 and four["propose_knowledge"] is SPECS["propose_knowledge"]
    m = mixed_spec(SPECS["propose_knowledge"], PROPOSE_V5)
    props = m["parameters"]["properties"]
    assert {"xml", "rule"} <= set(props) and {"event", "query"} <= set(props["tests"]["items"]["properties"])
    assert m["parameters"]["required"] == ["kind", "title"]
    assert mixed_spec(PROPOSE_V5, PROPOSE_V5) is PROPOSE_V5


def test_noise_request_on_5x_asks_for_baseline_not_a_child_rule(c, monkeypatch):
    """5.x: a standard rule cannot be changed from Occultera, so the noise map asks for known noise + a request."""
    import app.noise as noise
    uid = "1e38e42c-0000-4000-8000-000000000001"
    row = {"id": uid, "desc": "Sudo command targeting a persistence path", "level": 12, "per_day": 24.0,
           "share": 0.4, "high_share": 0.9, "top_agent": "host-a", "top_agent_share": 1.0,
           "top_location": "journald", "top_location_share": 1.0}

    async def fake_map(env, ix, days=7):
        return {"high_level": 7, "rules": [row]}
    monkeypatch.setattr(noise, "noise_map", fake_map)
    env = app.state.rt.envs["demo"].env
    before = env.wazuh_version
    env.wazuh_version = "5"
    try:
        q = c.post("/api/e/demo/k/noise-draft", json={"rule_id": uid, "mode": "request"}).json()
    finally:
        env.wazuh_version = before
    assert q["kind"] == "request" and q["rule_ids"] == [uid]
    assert "baseline" in q["body"] and "simulate_rule" not in q["body"] and "child rule" not in q["title"]
    q4 = c.post("/api/e/demo/k/noise-draft", json={"rule_id": uid, "mode": "request"}).json()
    assert "simulate_rule" in q4["body"]                                          # 4.x: unchanged
