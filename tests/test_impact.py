"""Impact page: measured numbers only (app/value.py)."""
import os
from datetime import UTC, datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(__file__))


def _iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%S.000Z")


async def _rt():
    os.environ.setdefault("WDT_DEMO", "true")
    from app import demo_seed
    from app.config import load_settings
    from app.runtime import Runtime
    rt = Runtime(load_settings(os.path.join(ROOT, "config/demo.yaml")), demo=True)
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    await demo_seed.seed_demo(rt)
    return rt


async def test_impact_counts_what_was_measured():
    from app import value
    rt = await _rt()
    v = await value.build(rt, "demo", 30)
    assert v["rounds"]["done"] >= 1 and v["rounds"]["reviewed"] > 0
    assert v["alerts"]["total"] > 0 and v["decisions"]["needed"] > 0 and v["decisions"]["decided"] == 0
    assert v["decisions"]["median_hours"] is None                      # nothing decided yet
    assert v["watch"]["events"] > 0 and v["watch"]["median_minutes"] is not None
    assert v["watch"]["median_minutes"] <= 5                          # demo: announced at the next scan
    # a decision through the inbox is timed from the report
    er = rt.envs["demo"]
    item = (await rt.inbox("demo"))[0]
    await rt.inbox_act("demo", item["refs"], "acknowledged", None)
    v = await value.build(rt, "demo", 30)
    assert v["decisions"]["decided"] >= 1 and v["decisions"]["timed"] >= 1
    assert v["decisions"]["median_hours"] is not None and v["decisions"]["median_hours"] >= 0
    # a measured rule change shows up with its effect
    k = (await er.repo.list_knowledge(kinds=["baseline"], size=5))[0]
    await er.repo.update_knowledge(k["id"], kind="rule_draft", effect={
        "since": _iso(datetime.now(UTC) - timedelta(days=3)), "days": 3, "level": 7, "high_before": 40.0,
        "high_after": 10.0})
    v = await value.build(rt, "demo", 30)
    assert v["noise"]["fewer_per_day"] == 30.0 and v["noise"]["effects"][0]["change"] == -75


def test_change_and_periods():
    from app import value
    assert value.change(0, 5) is None and value.change(200, 100) == -50 and value.change(100, 130) == 30
    assert 30 in value.PERIODS


def test_impact_page_renders_on_both_demo_sources(monkeypatch):
    from fastapi.testclient import TestClient
    for k, v in dict(WDT_DEMO="true", APP_PASSWORD="pw", APP_SECRET="s", WDT_SCHEDULER="false",
                     WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml")).items():
        monkeypatch.setenv(k, os.environ.get(k) or v)

    from app.main import app
    with TestClient(app) as c:
        c.post("/login", data={"password": os.environ.get("APP_PASSWORD", "pw")})
        for env in ("demo", "demo5"):
            r = c.get(f"/e/{env}/impact?days=7")
            assert r.status_code == 200 and 'href="/e/' + env + '/impact"' in r.text
