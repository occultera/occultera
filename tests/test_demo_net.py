"""The demo shows every integration, and none of it leaves the process (app/demo_net.py)."""
import asyncio

import httpx
import pytest

from app import connections, demo_seed, dojo_view
from app.config import load_settings
from app.runtime import Runtime


@pytest.fixture
def offline(monkeypatch):
    """Any real HTTP request or name lookup fails the test."""
    asked = []

    async def refuse(self, request):
        asked.append(str(request.url))
        raise httpx.ConnectError("the demo tried to reach " + str(request.url))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", refuse)
    return asked


def _demo():
    dojo_view._cache.clear()
    return Runtime(load_settings("config/demo.yaml"), demo=True)


def test_every_integration_works_and_nothing_goes_out(offline):
    rt = _demo()

    async def go():
        await demo_seed.seed_demo(rt)
        for e in rt.envs:
            er = rt.get(e)
            c = await connections.build(rt, e)
            rows = {r["key"]: r["state"] for r in c["receives"] + c["sends"]}
            assert c["missing"] == []
            assert "bad" not in rows.values() and "unknown" not in rows.values(), rows
            v = await dojo_view.load(e, er.env.defectdojo, transport=rt.notify_transport)
            assert v["counts"]["Critical"] and v["accepted"] and {r["source"] for r in v["rows"]}
            names = {p["name"] for p in v["products"]}
            assert "shop-web" in names and sum(n.startswith("Wazuh") for n in names) == 1     # its own Wazuh product only
            res = await rt.backup_export(e, "a long demo passphrase", "t", to_s3=True)
            assert res["s3"] and not res["s3_error"]
            s = er.sources
            assert (await s["loki"].query('{namespace="erp"} |= "panic"', None, None))["lines"]
            assert (await s["prometheus"].alerts()) and (await s["prometheus"].query("count(up == 1)"))["series"]
            pods = (await s["kubernetes"].get("pods", namespace="erp"))["items"]
            assert any(w["reason"] == "CrashLoopBackOff" for p in pods for w in p["waiting"])
    asyncio.run(go())
    assert offline == []


def test_demo_tickets(offline):
    from app import incident as inc
    rt = _demo()

    async def go():
        cfg = rt.get("demo").env.incident
        z = await inc.zammad_ticket(cfg.zammad, "t", "b", transport=rt.notify_transport)
        j = await inc.jira_ticket(cfg.jira, "t", "b", transport=rt.notify_transport)
        assert z["number"] and j["key"].startswith("SEC-")
    asyncio.run(go())
    assert offline == []


def test_demo_addresses_never_resolve_and_own_settings_stay():
    """Reserved names only: even a forgotten transport cannot reach a real system. The samples are in code, so a demo with
    an older copy of config/demo.yaml has them too; a block of the file is kept."""
    import re
    from pathlib import Path
    assert "defectdojo:" not in Path("config/demo.yaml").read_text(encoding="utf-8")
    s = load_settings("config/demo.yaml")
    s.environments[0].defectdojo = type(s.environments[0].defectdojo)(url="https://own.demo.invalid", token="t", product_type="own")
    rt = Runtime(s, demo=True)
    assert rt.get("demo").env.defectdojo.product_type == "own" and rt.get("demo5").env.defectdojo.enabled
    text = s.model_dump_json(include={"notify", "backup"}) + "".join(
        e.model_dump_json(include={"sources", "incident", "defectdojo"}) for e in s.environments)
    urls = re.findall(r"https?://([^/\"\s:]+)", text)
    assert len(urls) > 10 and all(u.endswith(".demo.invalid") for u in urls), urls


def test_an_installation_gets_no_samples():
    s = load_settings("config/demo.yaml")
    Runtime(s)
    assert not s.notify.channels and not s.backup.s3.enabled and not s.environments[0].defectdojo.url
