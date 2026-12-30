# SPDX-License-Identifier: AGPL-3.0-only
"""Field policy for what the AI reads: allow / anonymize / never per field, off by default."""
import json
from types import SimpleNamespace

import pytest

from app import privacy_fields as F
from app.privacy import Masker, masker_for
from app.settingsdoc import MaskProfile

ENV = "pf-test"


@pytest.fixture(autouse=True)
def _clean():
    for d in (F.POLICIES, F.KNOWN, F._RX):
        d.pop(ENV, None)
    yield
    for d in (F.POLICIES, F.KNOWN, F._RX):
        d.pop(ENV, None)


def _env():
    return SimpleNamespace(id=ENV, privacy=SimpleNamespace(mode="mask", kinds=[], ips="keep", allow=[]))


# ------------------------------------------------------------------ the table
def test_catalogue_and_defaults():
    rows = {r["field"]: r for r in F.catalogue()}
    assert len(rows) > 150 and set(F.SENT) <= set(rows)
    assert rows["agent.name"]["default"] == "anonymize" and rows["agent.name"]["kind"] == "host"
    assert rows["data.srcip"]["default"] == "anonymize" and rows["data.srcip"]["kind"] == "ip"
    assert rows["data.srcuser"]["default"] == "anonymize" and rows["data.srcuser"]["kind"] == "user"
    assert rows["rule.description"]["default"] == "allow" and rows["full_log"]["default"] == "allow"
    assert rows["process.command_line"]["default"] == "allow"            # Occultera's choice: detections need it
    assert rows["source.ip"]["alias"] == "data.srcip" and rows["source.ip"]["sent"]
    assert not rows["package.vendor"]["sent"] and rows["package.vendor"]["alias"] == ""
    assert not any(r["default"] == "never" for r in rows.values())


def test_overrides_and_5x_names_govern_their_4x_name():
    pol = F.effective({"rule.description": "never", "source.ip": "allow"})
    assert pol["rule.description"][0] == "never"
    assert pol["source.ip"][0] == "allow" and pol["data.srcip"][0] == "allow"   # via the 5.x name
    pol = F.effective({"source.ip": "allow", "data.srcip": "never"})
    assert pol["data.srcip"][0] == "never"                                     # its own setting wins


def test_profile_validation_keeps_only_differences():
    p = MaskProfile(fields_on=True, fields={"agent.name": "anonymize", "rule.description": "never"})
    assert p.fields == {"rule.description": "never"}
    assert "fields" in p.content() and p.content()["fields_on"] is True        # versioned / exported with the rest
    with pytest.raises(ValueError, match="unknown field"):
        MaskProfile(fields={"no.such.field": "never"})
    with pytest.raises(ValueError, match="actions are"):
        MaskProfile(fields={"agent.name": "hide"})


# ------------------------------------------------------------------ applying it
EVENTS = {"total": 2, "events": [
    {"timestamp": "2026-11-29T18:13:45Z", "agent.name": "web-prod-01", "rule.description": "sudo to root",
     "data.srcuser": "alice", "data.srcip": "203.0.113.7",
     "full_log": "Nov 29 18:13:45 web-prod-01 sudo: alice : COMMAND=/usr/bin/cat /home/alice/notes"}]}
COLLECTED = {"env": {"id": ENV}, "top_rules": [{"id": "5402", "agents": {"web-prod-01": 3},
                                               "desc": "Successful user authentication - carol"}],
             "high_level": [{"sample": {"full_log": "sudo: carol : root", "data": {"srcuser": "carol",
                                                                                   "dstuser": "root"}},
                             "agents": [{"name": "db-02", "n": 1}]}],
             "srcips": [{"ip": "198.51.100.9", "count": 4}]}


def _off_text():
    return json.dumps(EVENTS)


def test_off_changes_nothing():
    F.set_policy(ENV, MaskProfile(), privacy_on=True)                 # fields_on is False
    assert F.apply(ENV, EVENTS) == EVENTS
    m = masker_for(_env(), MaskProfile())
    assert "web-prod-01" in m.mask(_off_text()) and "alice" in m.mask(_off_text())


def test_anonymized_identities_are_masked_everywhere_and_map_back():
    prof = MaskProfile(fields_on=True, fields={"rule.description": "never"})
    F.set_policy(ENV, prof)
    m = masker_for(_env(), prof)
    text = m.mask(json.dumps(F.apply(ENV, EVENTS)))
    ev = json.loads(text)["events"][0]
    assert "rule.description" not in ev                                          # never: not sent
    assert ev["agent.name"].startswith("<host:") and ev["data.srcuser"].startswith("<user:")
    assert ev["data.srcip"].startswith("<ip:")
    assert "web-prod-01" not in text and "alice" not in text                   # also in the log line and the path
    assert ev["full_log"].count("<host:") == 1 and "/home/<user:" in ev["full_log"]
    assert Masker.unmask(ev["agent.name"], ENV) == "web-prod-01"               # tool calls get the real value


def test_own_structures_and_aggregations_are_covered():
    prof = MaskProfile(fields_on=True)
    F.set_policy(ENV, prof)
    m = masker_for(_env(), prof)
    text = m.mask(json.dumps(F.apply(ENV, COLLECTED)))
    assert "web-prod-01" not in text and "db-02" not in text and "198.51.100.9" not in text
    assert "carol" not in text and text.count("<user:") >= 3                # nested sample field, desc, log line
    assert "root" in text                                                   # a system account stays readable
    agg = {"field": "agent.name", "buckets": [{"key": "app-07", "count": 9}]}
    assert "app-07" not in m.mask(json.dumps(F.apply(ENV, agg)))


def test_privacy_off_or_short_values_are_left_alone():
    prof = MaskProfile(fields_on=True)
    F.set_policy(ENV, prof, privacy_on=False)                          # privacy.mode: off wins
    assert ENV not in F.POLICIES and F.apply(ENV, EVENTS) == EVENTS
    F.set_policy(ENV, prof)
    F.apply(ENV, {"data.srcuser": "ab"})                               # too short to scrub from free text
    assert "ab" not in F.KNOWN.get(ENV, {})


def test_settings_page_save_and_mcp_output(monkeypatch):
    """End to end in the demo app: the table is on the settings page, saving turns the policy on, and an MCP tool
    result no longer carries the agent names; turning it off restores the previous output."""
    import os

    from fastapi.testclient import TestClient
    root = os.path.dirname(os.path.dirname(__file__))
    os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", APP_SECRET="s", WDT_SCHEDULER="false",
                      WDT_CONFIG=os.path.join(root, "config/demo.yaml"))
    from app.main import app
    monkeypatch.setenv("MCP_TOKEN", "s3cret-token-for-field-policy")
    h = {"Authorization": "Bearer s3cret-token-for-field-policy"}

    def search(c):
        r = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
            "name": "search_alerts", "arguments": {"env": "demo", "size": 5}}}).json()
        text = r["result"]["content"][0]["text"]
        assert text.startswith('<untrusted_data id="')               # the JSON sits inside the boundary
        return json.loads(text.split("\n", 1)[1].rsplit("\n", 1)[0])

    with TestClient(app) as c:
        assert c.post("/login", data={"password": "pw"}, follow_redirects=False).status_code == 303
        page = c.get("/e/demo/settings").text
        assert 'data-fields-on' in page and 'data-field="agent.name"' in page and 'data-field="source.ip"' in page
        before = search(c)
        names = {e["agent.name"] for e in before["events"] if e.get("agent.name")}
        assert names and all(not n.startswith("<") for n in names)
        cur = c.get("/api/e/demo/settings").json()["mask"]
        try:
            r = c.post("/api/e/demo/settings", json={"mask": {**cur, "fields_on": True,
                                                             "fields": {"rule.description": "never"}}})
            assert r.status_code == 200, r.text
            after = search(c)
            text = json.dumps(after)
            assert not any(n in text for n in names)
            assert all(e["agent.name"].startswith("<host:") for e in after["events"] if e.get("agent.name"))
            assert all("rule.description" not in e for e in after["events"])
        finally:
            assert c.post("/api/e/demo/settings", json={"mask": {**cur, "fields_on": False, "fields": {}}}).status_code == 200
        assert {e["agent.name"] for e in search(c)["events"] if e.get("agent.name")} == names


def test_runs_record_the_field_policy():
    from app.privacy import profile_info
    prof = MaskProfile(fields_on=True, fields={"rule.description": "never"}, version=3)
    info = profile_info(_env(), prof)
    assert info["fields_on"] is True and info["fields"] == {"rule.description": "never"}
    assert info["profile_version"] == 3
    assert "fields_on" not in profile_info(_env(), MaskProfile())     # off: the record is as before
