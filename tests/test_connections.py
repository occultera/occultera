"""Connections page: what comes in, what goes out, and the state of each connection (app/connections.py)."""
import os

ROOT = os.path.dirname(os.path.dirname(__file__))
# before the first import of app.web: it reads the passwords once (the same values as in test_web.py)
os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s", WDT_SCHEDULER="false",
                  WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml"))

from app import connections  # noqa: E402

from .test_impact import _rt  # noqa: E402


def _row(c, key):
    return next(r for r in c["receives"] + c["sends"] if r["key"] == key)


async def test_states_follow_the_last_test():
    rt = await _rt()
    er = rt.envs["demo"]
    er.sources, er.env.defectdojo = {}, type(er.env.defectdojo)()          # an installation without them
    await er.repo.put_state(connections.STATE, {})                         # the seeded demo starts with a finished test
    c = await connections.build(rt, "demo")
    assert c["stale"] and c["at"] is None and _row(c, "wazuh")["state"] == "unknown"
    ok = [{"key": k, "ok": True, "detail": "d"} for k in ("indexer", "alerts", "vulns", "llm")]
    await connections.remember(er, ok)
    c = await connections.build(rt, "demo")
    assert not c["stale"] and c["bad"] == 0 and _row(c, "wazuh")["state"] == "ok"
    # one failed step is enough; a quick test keeps the earlier AI result
    await connections.remember(er, [{"key": "indexer", "ok": True}, {"key": "alerts", "ok": False, "detail": "0 alerts"}])
    c = await connections.build(rt, "demo")
    assert _row(c, "wazuh")["state"] == "bad" and "0 alerts" in _row(c, "wazuh")["detail"] and c["bad"] == 1
    assert (await er.repo.get_state(connections.STATE))["checks"]["llm"]["ok"]
    assert "loki" in c["missing"] and "defectdojo" in c["missing"]


def test_ai_state_is_the_newer_of_test_and_round():
    test = {"llm": {"ok": True, "detail": "x", "at": "2026-12-01T10:00:00Z"}}
    failed = {"status": "done", "ai_error": "402", "finished_at": "2026-12-02T10:00:00Z"}
    assert connections._ai(test, [failed])["state"] == "bad"
    assert connections._ai(test, [failed | {"finished_at": "2026-11-30T10:00:00Z"}])["state"] == "ok"
    assert connections._ai({}, [])["state"] == "unknown"


async def test_failed_export_is_shown_until_the_next_send():
    from app.dojo import STATE
    rt = await _rt()
    er = rt.envs["demo"]
    er.env.defectdojo.enabled = True
    try:
        await er.repo.put_state(STATE, {"count": 18, "sent_at": "2026-12-24T03:30:00Z"})
        await rt._dojo_failed("demo", RuntimeError("DefectDojo 403"))
        r = _row(await connections.build(rt, "demo"), "defectdojo")
        assert r["state"] == "bad" and r["detail"] == "DefectDojo 403" and r["count"] == 18
    finally:
        er.env.defectdojo.enabled = False


def test_page_renders_in_every_language():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        c.post("/login", data={"password": "pw"})
        for lang in ("en", "tr", "es", "fr", "de"):
            c.cookies.set("lang", lang)
            r = c.get("/e/demo/connections")
            assert r.status_code == 200 and 'id="connections"' in r.text and ">cn." not in r.text
        assert c.post("/api/e/demo/check?quick=true").status_code in (200, 202)
