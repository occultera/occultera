# SPDX-License-Identifier: AGPL-3.0-only
"""The update notice: a plain GET, untrusted input, one message per version."""
import os

import httpx
import pytest

# read when app.web.common is imported: set before anything here imports it
os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s", WDT_SCHEDULER="false",
                  WDT_CONFIG="config/demo.yaml")

from app import updates
from app.config import load_settings
from app.notify import NotifyCfg
from app.runtime import Runtime
from app.updates import UpdateCheck, enabled, newer

DATA = {"schema": 1, "releases": [
    {"version": "99.0.0", "date": "2030-01-01", "summary": "Big one.", "notes": "- **New** <script>x</script>"},
    {"version": "98.10.0", "date": "x", "summary": "", "notes": ""},
    {"version": "98.9.0", "date": "2029-01-01"}, {"version": "0.1.0"}, {"version": "99.0.0-rc1"}, "junk", {"version": 5}]}


def test_only_newer_releases_newest_first():
    got = newer(DATA, "1.2.0")
    assert [r["version"] for r in got] == ["99.0.0", "98.10.0", "98.9.0"] and got[1]["date"] == ""
    assert newer(DATA, "99.0.0") == [] and newer([], "1.0.0") == [] and newer({"releases": "x"}, "1.0.0") == []


@pytest.mark.parametrize("env,want", [
    ({}, True), ({"UPDATE_CHECK": "off"}, False), ({"TELEMETRY": "off"}, False), ({"TELEMETRY": "errors"}, True),
    ({"TELEMETRY": "off", "UPDATE_CHECK": "on"}, True),
    ({"WDT_DEMO": "true", "WDT_PUBLIC_DEMO": "true", "UPDATE_CHECK": "on"}, False)])
def test_switch(env, want):
    assert enabled(env) is want


async def test_check_sends_nothing_and_notifies_once(monkeypatch):
    seen, msgs = [], []

    def server(req):
        seen.append(req)
        return httpx.Response(200, json=DATA)

    async def notify(cfg, msg, transport=None):
        msgs.append(msg)
        return {}
    monkeypatch.setattr(updates, "notify_send", notify)
    rt = Runtime(load_settings("config/demo.yaml"), demo=True)
    for e in rt.envs.values():
        e.env.notify = NotifyCfg(enabled=True, ui_url="https://occ.test", ntfy={"topic": "https://n.test/x"})
    for _ in range(2):                                   # the second is a restart
        u = UpdateCheck(rt, transport=httpx.MockTransport(server))
        assert (await u.check())[0]["version"] == "99.0.0"
    assert len(msgs) == 1 and "99.0.0" in msgs[0]["title"] and "Big one." in msgs[0]["text"]
    assert msgs[0]["link"] == "https://occ.test/about#update"
    r = seen[0]
    assert r.method == "GET" and str(r.url) == updates.URL and not r.content
    assert r.headers["user-agent"] == "occultera" and "cookie" not in r.headers


async def test_oversized_and_broken_answers_change_nothing():
    rt = Runtime(load_settings("config/demo.yaml"), demo=True)
    for answer in (httpx.Response(200, content=b"x" * (updates.MAX_BYTES + 1)), httpx.Response(200, text="<html>"),
                   httpx.Response(404)):
        u = UpdateCheck(rt, transport=httpx.MockTransport(lambda req, a=answer: a))
        with pytest.raises((ValueError, httpx.HTTPError)):
            await u.check()
        assert u.releases == []



def test_check_now(monkeypatch):
    """The About page's button: finds a release, says when there is none, and when the file cannot be read."""
    import os

    import httpx

    os.environ.update(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s", WDT_SCHEDULER="false",
                      WDT_CONFIG="config/demo.yaml")
    from fastapi.testclient import TestClient

    from app.main import app
    monkeypatch.setenv("UPDATE_CHECK", "on")
    answer = {"v": "99.0.0", "status": 200}
    with TestClient(app) as c:
        c.post("/login", data={"password": "pw"})
        app.state.rt.updates.transport = httpx.MockTransport(lambda r: httpx.Response(
            answer["status"], json={"releases": [{"version": answer["v"], "date": "2027-01-01"}]}))
        assert c.post("/api/settings/update-check").json()["newer"] == ["99.0.0"]
        assert "99.0.0" in c.get("/about").text
        answer["v"] = "0.0.1"
        assert c.post("/api/settings/update-check").json()["newer"] == []
        answer["status"] = 503
        assert c.post("/api/settings/update-check").status_code == 502
        c.post("/login", data={"password": "vwpw"})
        assert c.post("/api/settings/update-check").status_code == 403


def _live(monkeypatch, server):
    monkeypatch.setenv("UPDATE_CHECK", "on")
    rt = Runtime(load_settings("config/demo.yaml"), demo=True)
    rt.demo = False
    return UpdateCheck(rt, transport=httpx.MockTransport(server))


async def test_checks_right_after_the_start_and_soon_again_after_a_failure(monkeypatch):
    import asyncio
    calls, naps, real = [], [], asyncio.sleep

    def server(req):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else httpx.Response(200, json=DATA)

    async def nap(s):
        naps.append(s)
        if len(naps) > 3:
            raise asyncio.CancelledError
        await real(0)
    u = _live(monkeypatch, server)
    monkeypatch.setattr(updates.asyncio, "sleep", nap)
    with pytest.raises(asyncio.CancelledError):
        await u._loop()
    assert naps == [updates.FIRST_S, updates.RETRY_S, 2 * updates.RETRY_S, updates.EVERY_S]
    assert u.releases[0]["version"] == "99.0.0" and u.checked_at and not u.error


async def test_retries_never_wait_longer_than_a_day(monkeypatch):
    import asyncio
    naps = []

    async def nap(s):
        naps.append(s)
        if len(naps) > 20:
            raise asyncio.CancelledError
    u = _live(monkeypatch, lambda req: httpx.Response(503))
    monkeypatch.setattr(updates.asyncio, "sleep", nap)
    with pytest.raises(asyncio.CancelledError):
        await u._loop()
    assert max(naps) == updates.EVERY_S


async def test_page_view_checks_when_stale_and_a_sign_in_always(monkeypatch):
    calls = []

    def server(req):
        calls.append(1)
        return httpx.Response(200, json=DATA)
    u = _live(monkeypatch, server)
    await u.refresh()
    await u.refresh()                                    # just checked
    assert len(calls) == 1 and u.releases
    u.expire()                                           # signed in
    await u.refresh()
    assert len(calls) == 2
    monkeypatch.setenv("UPDATE_CHECK", "off")
    u.expire()
    await u.refresh()
    assert len(calls) == 2


async def test_a_slow_answer_does_not_hold_the_page(monkeypatch):
    import asyncio
    import time

    async def slow(req):
        await asyncio.sleep(30)
        return httpx.Response(200, json=DATA)
    u = _live(monkeypatch, slow)
    t0 = time.monotonic()
    await u.refresh(wait=0.05)
    assert time.monotonic() - t0 < 2
    await u.close()


async def test_a_message_that_cannot_be_sent_keeps_the_badge(monkeypatch):
    async def broken():
        raise RuntimeError("indexer down")
    u = _live(monkeypatch, lambda req: httpx.Response(200, json=DATA))
    monkeypatch.setattr(u, "announce", broken)
    assert await u.attempt() and u.releases and not u.error


def test_sign_in_shows_the_release_to_administrators_only(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import app
    calls = []

    def server(req):
        calls.append(1)
        return httpx.Response(calls_status[0], json=DATA)
    calls_status = [200]
    monkeypatch.setenv("UPDATE_CHECK", "on")
    with TestClient(app) as c:
        up = app.state.rt.updates
        up.transport = httpx.MockTransport(server)
        monkeypatch.setattr(up, "active", lambda: True)
        c.post("/login", data={"password": "vwpw"})
        assert not calls and "99.0.0" not in c.get("/").text and not calls
        c.post("/login", data={"password": "pw"}, follow_redirects=False)
        page = c.get("/").text                           # the first page after the sign-in
        assert len(calls) == 1 and page.count("99.0.0") >= 2
        calls_status[0] = 503
        c.post("/login", data={"password": "pw"}, follow_redirects=False)
        about = c.get("/about").text
        assert "HTTPStatusError" in about and "99.0.0" in about      # the failure is visible, the known release stays
