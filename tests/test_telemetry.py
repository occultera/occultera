# SPDX-License-Identifier: AGPL-3.0-only
"""Telemetry sends structured data only; public demo and TELEMETRY=off send nothing."""
import asyncio
import json
import logging

import httpx
import pytest

from app.telemetry import Telemetry, TelemetryHandler, error_event, level
from app.telemetry.schema import check, usage_event


def _boom():
    raise ValueError("secret.example.com 10.1.2.3 user=ayse password=hunter2")


def test_error_event_carries_no_message():
    try:
        _boom()
    except ValueError as e:
        ev = error_event(e, "wdt.test")
    text = json.dumps(ev)
    for leak in ("secret.example.com", "10.1.2.3", "ayse", "hunter2", "/home", "\\\\"):
        assert leak not in text
    assert ev["exception"] == "ValueError" and ev["category"] == "internal" and len(ev["fingerprint"]) == 16
    assert all(":" in f and f.startswith("tests.") is False for f in ev["frames"])
    check(ev)


def test_unexpected_key_is_refused():
    ev = usage_event({"mcp": True}, 2, ["4.14.10"], "openai")
    assert ev["llm"] == "openai" and ev["wazuh"] == ["4.14.10"]
    with pytest.raises(ValueError):
        check({**ev, "message": "x"})
    assert usage_event({}, 1, [], "deepseek-v4-pro")["llm"] == "other"     # model names never leave


def test_levels(monkeypatch):
    monkeypatch.delenv("TELEMETRY", raising=False)
    assert level() == "errors+usage"
    monkeypatch.setenv("TELEMETRY", "OFF")
    assert level() == "off"
    monkeypatch.setenv("TELEMETRY", "nonsense")
    assert level() == "off"
    monkeypatch.setenv("TELEMETRY", "errors")
    monkeypatch.setenv("WDT_PUBLIC_DEMO", "true")
    monkeypatch.setenv("WDT_DEMO", "true")
    assert level() == "off"


async def test_handler_sends_once_per_fingerprint(monkeypatch):
    monkeypatch.setenv("TELEMETRY", "errors")
    monkeypatch.delenv("WDT_PUBLIC_DEMO", raising=False)
    got = []

    def h(req):
        got.append(json.loads(req.content))
        return httpx.Response(204)
    tel = Telemetry(url="https://telemetry.invalid/v1/events", transport=httpx.MockTransport(h))
    tel.start()
    lg = logging.getLogger("wdt.test.telemetry_case")
    hd = TelemetryHandler(tel)
    lg.addHandler(hd)
    try:
        for _ in range(3):
            try:
                _boom()
            except ValueError:
                lg.exception("failed with a message that must not be sent")
        lg.error("an error without an exception is not a crash report")
        for _ in range(50):
            if got:
                break
            await asyncio.sleep(0.02)
    finally:
        lg.removeHandler(hd)
        await tel.close()
    assert len(got) == 1 and got[0]["kind"] == "error" and "must not be sent" not in json.dumps(got[0])


async def test_off_sends_nothing(monkeypatch):
    monkeypatch.setenv("TELEMETRY", "off")
    tel = Telemetry(transport=httpx.MockTransport(lambda r: pytest.fail("sent while off")))
    tel.start()
    try:
        _boom()
    except ValueError as e:
        assert tel.report_error(e) is False


class _Store:
    def __init__(self, fail=False):
        self.docs, self.fail = {}, fail

    async def get(self, kind, doc_id):
        if self.fail:
            raise RuntimeError("indexer down")
        return self.docs.get((kind, doc_id))

    async def put(self, kind, doc_id, doc):
        self.docs[(kind, doc_id)] = doc


class _Rt:
    def __init__(self, *stores):
        self.envs = {str(i): type("E", (), {"store": s})() for i, s in enumerate(stores)}


def test_install_id_survives_restart_without_salt(monkeypatch):
    from app.telemetry import schema
    from app.telemetry.send import load_install_id
    for k in ("PRIVACY_SALT", "APP_SECRET", "TELEMETRY_ID"):
        monkeypatch.delenv(k, raising=False)
    store = _Store()
    assert asyncio.run(load_install_id(_Rt(_Store(fail=True), store)))   # first env unreachable → next one
    first = schema.install_id()
    schema.set_install_id(None)                                           # "restart"
    assert asyncio.run(load_install_id(_Rt(store)))
    assert schema.install_id() == first
    assert not asyncio.run(load_install_id(_Rt(_Store(fail=True))))
    monkeypatch.setenv("PRIVACY_SALT", "x")                               # a configured salt wins
    assert schema.install_id() != first
    schema.set_install_id(None)


def test_events_wait_for_the_stored_id_while_the_indexer_is_down(monkeypatch):
    """Without a salt, an error raised during an indexer outage must not go out under a random per-process id."""
    from app.telemetry import schema
    for k in ("PRIVACY_SALT", "APP_SECRET", "TELEMETRY_ID"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("TELEMETRY", "errors")
    got = []
    store = _Store(fail=True)
    tel = Telemetry(rt=_Rt(store), transport=httpx.MockTransport(lambda r: got.append(json.loads(r.content))
                                                                  or httpx.Response(204)))
    try:
        _boom()
    except ValueError as e:
        ev = error_event(e, "wdt.test")

    async def run():
        await tel._post(ev)
        assert got == [] and len(tel.pending) == 1          # held, not sent with a throw-away id
        await tel._retry_pending()
        assert got == []                                     # still down
        store.fail = False
        await tel._retry_pending()
    asyncio.run(run())
    assert len(got) == 1 and tel.pending == []
    assert got[0]["install"] == schema.install_id()                  # the id stored in the indexer
    schema.set_install_id(None)
