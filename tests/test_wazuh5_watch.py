# SPDX-License-Identifier: AGPL-3.0-only
"""The watch on Wazuh 5.x: logins, scans and severities as the 5.0.0 ruleset writes them (no 4.x rule groups)."""
from datetime import UTC, datetime, timedelta

import pytest

from app import watch as W
from app.config.core import Environment
from app.demo5 import FakeV5Indexer
from app.settingsdoc import WatchSettings
from app.wazuh import schema as sch
from app.wazuh.v5.indexer import V5Indexer
from app.wazuh.v5.schema import LEVEL, V5

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
ATTACKER, ADMIN = "203.0.113.9", "198.51.100.7"


@pytest.fixture(autouse=True)
def _unbind():
    tok = sch._CUR.set(sch.V4)
    yield
    sch._CUR.reset(tok)


def _f(minutes, rid, sev, tags, action, ip=None, user=None, category=("authentication",), outcome=None):
    """A finding with the fields a 5.0.0 GA installation fills."""
    d = {"@timestamp": (NOW - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
         "wazuh": {"rule": {"id": rid, "level": sev, "title": rid, "tags": [sev, *tags]},
                   "agent": {"id": "001", "name": "web01"}},
         LEVEL: V5.level_of(sev),                                  # derived by the indexer at query time
         "event": {"action": action, "category": list(category), "original": "x"}}
    if outcome:
        d["event"]["outcome"] = outcome
    if ip:
        d["source"] = {"ip": ip}
    if user:
        d["user"] = {"name": user}
    return d


def _failed(minutes, ip=ATTACKER):
    return _f(minutes, "failed", "low", ["normalized-authentication", "attack.credential-access", "attack.t1110"],
              "authentication-failure", ip, "root", outcome="failure")


def _login(minutes, ip=ATTACKER, user="root"):
    return _f(minutes, "login", "informational", ["normalized-authentication", "attack.t1078"], "logged-in", ip, user,
              outcome="success")


def _vuln(minutes, sev):
    return _f(minutes, "vuln-" + sev, sev, ["wazuh-vd", "attack.t1190"], "vulnerability-detected",
              category=("vulnerability",))


def _scanner(docs, env=None, **cfg):
    env = env or Environment(id="s5", name="s", indexer={"url": "https://i:9200"}, wazuh_version="5")
    sch.bind(env)
    return W.Scanner(env, V5Indexer(FakeV5Indexer(findings=docs, events=[])), None, WatchSettings(enabled=True, **cfg))


def _at(m):
    return NOW - timedelta(minutes=m)


async def test_failed_logins_then_a_success():
    sc = _scanner([_failed(20 - i) for i in range(12)] + [_login(2), _login(2, ADMIN, "deploy")])
    evs = await sc.brute_force(_at(5), NOW)
    assert [(e["key"], e["count"], e["users"], e["severity"]) for e in evs] == \
        [(f"brute_force:{ATTACKER}", 12, ["root"], "critical")]
    assert await _scanner([_failed(20 - i) for i in range(12)]).brute_force(_at(5), NOW) == []     # nobody got in
    assert await _scanner([_login(18)] + [_failed(10 - i * 0.5) for i in range(12)]).brute_force(_at(20), NOW) == []


async def test_a_password_attack_without_success_is_a_sudden_increase():
    evs = await _scanner([_failed(0.5 + i * 0.01) for i in range(200)]).spike(_at(5), NOW)
    assert len(evs) == 1 and evs[0]["rule_ids"] == ["failed"] and evs[0]["count"] == 200
    assert "level 6+" in evs[0]["title"]
    local = [_failed(0.5 + i * 0.01, ip=None) for i in range(200)]             # sudo / polkit: no source address
    assert await _scanner(local).spike(_at(5), NOW) == []


@pytest.mark.parametrize("tag", ["wazuh-vd", "wazuh-rootcheck", "wazuh-fim", "wazuh-sca"])
async def test_scan_batches_are_not_a_sudden_increase(tag):
    docs = [_f(0.5 + i * 0.01, "scan", "medium", [tag], "x", category=("host",)) for i in range(200)]
    assert await _scanner(docs).spike(_at(5), NOW) == []
    assert len(await _scanner(docs, spike_exclude_groups=["-"]).spike(_at(5), NOW)) == 1


async def test_only_critical_vulnerabilities_are_announced_at_once():
    other = _f(1, "rootkit", "high", ["wazuh-rootcheck"], "malware-detected", category=("malware",))
    evs = await _scanner([_vuln(1, "high"), _vuln(1, "critical"), other]).alerts(_at(5), NOW)
    assert {e["rule_ids"][0]: e["severity"] for e in evs} == {"vuln-critical": "critical", "rootkit": "high"}


async def test_4x_group_names_in_the_settings_still_work():
    sc = _scanner([_vuln(1, "high")], groups=["vulnerability-detector"])
    assert [e["trigger"] for e in await sc.alerts(_at(5), NOW)] == ["groups"]
    assert V5.tags_for(["sshd", "authentication_failed", "authentication_failures"]) == \
        ["sshd", "authentication_failed", "attack.t1110", "authentication_failures"]


def test_4x_queries_are_unchanged():
    v4 = sch.V4
    assert v4.login_failed() == {"terms": {"rule.groups": ["authentication_failed", "authentication_failures"]}}
    assert v4.login_ok() == {"terms": {"rule.groups": ["authentication_success"]}}
    assert v4.urgent(12) == v4.spike_floor(12) == v4.level_gte(12) and v4.login_user() == "data.dstuser"
    assert v4.tags_for(["sca"]) == ["sca"] and not v4.routine_scan({"vulnerability-detector"}, 12)


async def test_configuration_assessment_summary():
    from app.controls import _a8_9
    from app.wazuh.indexer import IndexerError
    from app.wazuh.v5.sca import sca_summary

    class Ix:
        async def search(self, index, body):
            assert index == "wazuh-states-sca*"
            return {"hits": {"total": {"value": 279}}, "aggregations": {"a": {"value": 2}, "r": {"buckets": [
                {"key": "Passed", "doc_count": 121}, {"key": "Failed", "doc_count": 116},
                {"key": "Not applicable", "doc_count": 42}]}}}

    class Denied:
        async def search(self, index, body):
            raise IndexerError("indexer authorization error 403")

    s = await sca_summary(Ix())
    assert s == {"total": 279, "agents": 2, "passed": 121, "failed": 116, "other": 42}
    assert _a8_9({"sca": s}, None)[:2] == ("evidence", "au.c.sca_ok") and _a8_9({}, None)[0] == "no_data"
    assert await sca_summary(Denied()) is None


def test_a_field_not_filled_yet_is_not_reported_as_renamed():
    from app.wazuh import drift
    present = set(drift.reference()["findings"]) - {"user.target.name"}
    found = drift.compare("findings", present | {"package.name", "user.group.name", "policy.name"})
    assert found == [{"severity": "warn", "kind": "findings", "field": "user.target.name", "hint": None}]


def test_sudo_working_directory_is_not_a_password():
    from app.privacy import DETECTORS
    rx = next(d.rx for d in DETECTORS if d.kind == "password")
    assert not rx.search("sudo: alice : TTY=pts/1 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/ls")
    for s in ("pwd=/Secret1", "PWD=hunter22", "PWD=/Secret1 host=db", "password: /abc ; USER=x"):
        assert rx.search(s), s
