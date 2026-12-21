# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.x: a quieter copy of a read-only standard rule (rule_draft + replaces) and the prompt that offers it."""
import pytest

RULE = ("title: t\nlogsource: {category: process_creation}\ndetection:\n  sel: {event.action: sudo-command}\n"
        "  routine: {process.command_line|startswith: /usr/bin/docker}\n  condition: sel and not routine\n"
        "level: low\n")
HIT = {"query": 'process.command_line:"/usr/bin/cat /etc/shadow"', "expect": "match"}
MISS = {"query": 'process.command_line:"/usr/bin/docker ps -q"', "expect": "no_match"}


@pytest.fixture
def v5():
    from app.wazuh import schema as W
    W.bind(type("E", (), {"wazuh_version": "5"})())
    yield
    W.bind(type("E", (), {"wazuh_version": "4"})())


async def test_replaces_is_stored_with_both_tests(v5):
    from app.demo5 import FakeV5Indexer
    from app.wazuh.v5.drafts import proposal
    ok, err = await proposal(FakeV5Indexer(), {"rule": RULE, "replaces": ["abc-123", "abc-123"], "tests": [HIT, MISS]})
    assert err is None and ok["replaces"] == ["abc-123"]


@pytest.mark.parametrize("args,word", [
    ({"replaces": ["abc"], "tests": [HIT]}, "must NOT match"),
    ({"replaces": ["bad id;"], "tests": [HIT, MISS]}, "not a rule id"),
    ({"replaces": [str(i) for i in range(6)], "tests": [HIT, MISS]}, "at most"),
])
async def test_replaces_is_refused(v5, args, word):
    from app.demo5 import FakeV5Indexer
    from app.wazuh.v5.drafts import proposal
    _, err = await proposal(FakeV5Indexer(), {"rule": RULE, **args})
    assert err and word in err["error"], err


def test_manual_steps_name_the_rule():
    from app.wazuh.v5.drafts import manual_steps
    assert manual_steps([]) == ""
    assert "untick abc-123" in manual_steps(["abc-123"]) and "MANUAL STEP" in manual_steps(["abc-123"])


def test_spec_and_prompt():
    from app.agent.prompts import RULES_V5
    from app.agent.specs import PROPOSE_V5
    assert "replaces" in PROPOSE_V5["parameters"]["properties"]
    assert "READ-ONLY" in RULES_V5 and "Event filter (manual)" in RULES_V5 and "child rule" in RULES_V5
