# SPDX-License-Identifier: AGPL-3.0-only
"""What the AI may query on Wazuh 5.x: the 4.x vocabulary plus the 5.x investigation fields; no bare words."""
import pytest

from app.query_guard import QueryError, bare_terms, field, query_string
from app.wazuh import schema as W
from app.wazuh.v5.schema import EVENT_EXTRA, QUERY_FIELDS, V5


@pytest.mark.parametrize("q,bare", [
    ("shadow", True), ("a:b shadow", True), ('"exact phrase"', True),
    ('a:b AND c:"x y"', False), ("NOT (a:b OR c:[1 TO 5])", False), ("rule.level:>=10", False),
    ("a:(x OR y) AND -b:z", False),
])
def test_bare_terms(q, bare):
    assert bare_terms(q) is bare


def test_5x_fields_are_allowed_on_5x_only():
    with W.using(V5):
        assert field("process.command_line") == "process.command_line"
        assert field("event.action") == "event.action"           # its 4.x name (data.action) is not allow-listed
        assert field("data.srcip") == "source.ip"                # the 4.x vocabulary still works
        with pytest.raises(QueryError, match="process.command_line"):
            field("process.env")                                 # not in the 5.x list either: refused, with a hint
    with W.using(W.V4):
        for f in ("process.command_line", "user.effective.name"):
            with pytest.raises(QueryError):
                field(f)
    assert {"process.command_line", "user.effective.name", "event.action"} <= QUERY_FIELDS
    assert set(EVENT_EXTRA) <= QUERY_FIELDS


def test_bare_words_are_refused_on_5x_and_kept_on_4x():
    with W.using(V5):
        with pytest.raises(QueryError, match="not full-text indexed"):
            query_string("shadow")
        assert query_string('process.command_line:"/usr/bin/cat /etc/shadow" AND agent.name:web') == \
            'process.command_line:"/usr/bin/cat /etc/shadow" AND wazuh.agent.name:web'
    with W.using(W.V4):
        assert query_string("shadow") == "shadow"                # 4.x full_log is full-text: unchanged


def test_compact_events_carry_the_5x_fields():
    from app.agent.events import _compact_event, event_fields
    with W.using(W.V4):
        assert not set(EVENT_EXTRA) & set(event_fields())
    with W.using(V5):
        ev = _compact_event({"wazuh": {"agent": {"name": "host-01"}},
                             "process": {"command_line": "/usr/bin/cat /etc/shadow"},
                             "user": {"name": "alice", "effective": {"name": "root"}}})
    assert ev["agent.name"] == "host-01" and ev["process.command_line"] == "/usr/bin/cat /etc/shadow"
    assert ev["user.effective.name"] == "root" and ev["data.srcuser"] == "alice"


def test_prompt_explains_5x_queries():
    from app.agent.prompts import system_prompt
    from app.config.core import Environment
    mk = lambda v: Environment(id=f"q{v}", name="q", indexer={"url": "https://i:9200"}, wazuh_version=v)  # noqa: E731
    five, four = system_prompt(mk("5"), "", [], "UTC"), system_prompt(mk("4"), "", [], "UTC")
    assert "## Queries (Wazuh 5.x)" in five and "not full-text indexed" in five
    assert "## Queries (Wazuh 5.x)" not in four
