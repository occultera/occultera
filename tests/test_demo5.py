# SPDX-License-Identifier: AGPL-3.0-only
"""The Wazuh 5.x demo (config/demo5.yaml, app/demo5.py): 5.0-shaped synthetic data next to the 4.x demo."""
import json
import os
import re
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.demo5 import ANACRON, PERSIST_ID, generate_v5, rule_uuid, vulns_v5
from app.wazuh.v5.schema import LEVEL, V5

ROOT = os.path.dirname(os.path.dirname(__file__))
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def test_documents_have_the_5x_shape():
    now = datetime.now(UTC)
    findings, events = generate_v5(now)
    assert len(findings) > 5000 and len(events) > len(findings)
    for d in findings:
        r = d["wazuh"]["rule"]
        assert UUID.match(r["id"]) and r["level"] in V5.levels() and d[LEVEL] == V5.level_of(r["level"])
        assert r["tags"][0] == r["level"] and d["wazuh"]["space"]["name"] in ("standard", "custom")
        assert not {"rule", "agent", "data", "full_log", "timestamp", "decoder"} & set(d)   # no 4.x keys
        assert d["@timestamp"].endswith("Z") and d["wazuh"]["agent"]["name"]
    assert not any(LEVEL in e for e in events)                     # events carry no rule level
    assert {d["wazuh"]["rule"]["id"] for d in findings} >= {PERSIST_ID, rule_uuid("100213")}
    assert rule_uuid("100213") == "bb7a306d-8d77-5b85-83a4-f93b754339b3"    # config/demo5.yaml watch_rules
    shadow = [e for e in events if (e.get("process") or {}).get("command_line") == "/usr/bin/cat /etc/shadow"]
    assert shadow and "rule" not in shadow[0]["wazuh"]             # the detection gap: an event, no finding
    assert any(ANACRON in (d.get("process") or {}).get("command_line", "") for d in findings)
    v = vulns_v5()
    assert v and all(x["vulnerability"]["id"].startswith("CVE-") and x["wazuh"]["agent"]["name"] for x in v)


@pytest.fixture(scope="module")
def c5():
    keep = {k: os.environ.get(k) for k in ("WDT_CONFIG", "WDT_DEMO_SEED")}
    os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", APP_SECRET="s", WDT_SCHEDULER="false",
                      WDT_CONFIG=os.path.join(ROOT, "config/demo5.yaml"), WDT_DEMO_SEED="true")
    from app.main import app
    try:
        with TestClient(app) as client:
            assert client.post("/login", data={"password": "pw"}, follow_redirects=False).status_code == 303
            yield client
    finally:
        for k, v in keep.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_both_versions_side_by_side(c5):
    rt = c5.app.state.rt
    assert set(rt.envs) == {"demo", "demo5"}
    from app.wazuh.schema import schema_for
    assert schema_for(rt.envs["demo"].env).version == 4 and schema_for(rt.envs["demo5"].env).version == 5
    for env in ("demo", "demo5"):
        for page in ("", "/attack", "/audit", "/inbox", "/k", "/noise", "/pulse", "/settings", "/watch"):
            r = c5.get(f"/e/{env}{page}")
            assert r.status_code == 200, (env, page, r.status_code)
    noise = c5.get("/e/demo5/noise").text
    assert "Sudo command targeting a persistence path" in noise and 'data-noise-mode="skeleton"' not in noise


async def test_seeded_ai_round_on_5x(c5):
    er = c5.app.state.rt.envs["demo5"]
    run = (await er.repo.list_runs(1))[0]
    assert run["status"] == "done" and run["findings"]
    text = json.dumps(run, default=str)
    assert "occultera_level" not in text and '"wazuh.rule.' not in text       # 4.x names in what the AI saw
    ks = {k["kind"]: k for k in await er.repo.list_knowledge(status="proposed", size=50)}
    draft, noise = ks["rule_draft"], ks["baseline"]
    assert "process.command_line|contains" in draft["rule"]
    assert {t["expect"] for t in draft["tests"]} == {"match", "no_match"}
    assert all(t["event"]["process"]["command_line"] for t in draft["tests"])  # the real events were stored
    assert noise["rule_ids"] == [PERSIST_ID]
    events = await er.repo.list_events(50)
    anacron = [e for e in events if e["title"].startswith("Sudo command targeting a persistence path")]
    assert anacron and all(e.get("verdict") == "noise" for e in anacron if e.get("verdict"))


async def test_watch_mutes_the_anacron_rule_once_the_baseline_is_approved(c5):
    rt = c5.app.state.rt
    er = rt.envs["demo5"]
    k = next(x for x in await er.repo.list_knowledge(kinds=["baseline"], status="proposed") if x["rule_ids"] == [PERSIST_ID])
    await er.repo.update_knowledge(k["id"], status="active")
    st = await rt.env_settings(er)
    shift = timedelta(hours=st.watch.repeat_hours + 1)              # past the repeat window of the seeded events
    now = datetime.now(UTC)
    raw = er.ix.raw
    recent = [d for d in raw.findings if d["wazuh"]["rule"]["id"] == PERSIST_ID
              and d["@timestamp"] >= (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")]
    for d in recent:                                                # the next hour's cron runs
        t = datetime.fromisoformat(d["@timestamp"][:19]).replace(tzinfo=UTC) + shift
        raw.findings.append(dict(d, **{"@timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000Z")}))
    now += shift
    await er.repo.put_state("watch", {"cursor": (now - timedelta(hours=1)).isoformat()})
    res = await rt.watch_scan("demo5", now=now)
    assert "error" not in res, res
    fresh = [e for e in await er.repo.list_events(300) if e.get("rule_ids") == [PERSIST_ID] and e.get("why_silent")]
    assert fresh and all(e["why_silent"] == "baseline" for e in fresh)
