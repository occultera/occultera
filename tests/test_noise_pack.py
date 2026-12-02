"""Noise pack: curated noisy standard rules, added to the knowledge base as proposals only."""
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))


def test_every_entry_is_complete_in_english_and_turkish():
    from app import noisepack
    pack = noisepack.load(4)
    ids = [e["id"] for e in pack["entries"]]
    assert len(ids) == len(set(ids)) >= 10
    for e in pack["entries"]:
        assert e["rules"] and all(r.isdigit() for r in e["rules"]), e["id"]
        for f in ("title", "why", "keep_in_view"):
            assert e[f]["en"].strip() and e[f]["tr"].strip(), (e["id"], f)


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


async def test_overview_counts_and_proposals_need_approval():
    from app import noisepack
    rt = await _rt()
    er = rt.envs["demo"]
    ov = await noisepack.overview(er, "en")
    rows = {r["id"]: r for r in ov["rows"]}
    assert ov["major"] == 4 and rows["web-4xx-scanners"]["count"] > 0          # the demo has scanner noise
    assert rows["web-4xx-scanners"]["known"] == "active"                         # the demo seed already knows 31101
    assert rows["ssh-invalid-user"]["known"] is None
    added = await noisepack.propose(er, ["ssh-invalid-user", "web-4xx-scanners"], "ui · admin", "tr")
    assert len(added) == 1 and added[0]["status"] == "proposed" and added[0]["kind"] == "baseline"
    assert added[0]["rule_ids"] == ["5710", "5712"] and "Dikkat edilecekler" in added[0]["body"]
    assert await noisepack.propose(er, ["ssh-invalid-user"], "x", "en") == []      # not twice
    rows = {r["id"]: r for r in (await noisepack.overview(er, "en"))["rows"]}
    assert rows["ssh-invalid-user"]["known"] == "proposed"
    with pytest.raises(KeyError):
        await noisepack.propose(er, ["nope"], "x", "en")


async def test_5x_has_no_pack_yet():
    from app import noisepack
    rt = await _rt()
    ov = await noisepack.overview(rt.envs["demo5"], "en")
    assert ov["major"] == 5 and ov["rows"] == []


def test_routes_and_permissions(monkeypatch):
    from fastapi.testclient import TestClient
    for k, v in dict(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s",
                     WDT_SCHEDULER="false", WDT_CONFIG=os.path.join(ROOT, "config/demo.yaml")).items():
        monkeypatch.setenv(k, os.environ.get(k) or v)
    from app.main import app
    from app.web.auth import required_perm
    assert required_perm("POST", "/api/e/demo/noise-pack") == "knowledge"
    with TestClient(app) as c:
        c.post("/login", data={"password": "pw"})
        r = c.get("/e/demo/k/noise-pack")
        assert r.status_code == 200 and 'name="ids"' in r.text
        assert c.post("/api/e/demo/noise-pack", json={"ids": ["nope"]}).status_code == 400
        c.post("/logout")
        c.post("/login", data={"password": "vwpw"})
        assert 'name="ids"' not in c.get("/e/demo/k/noise-pack").text
        assert c.post("/api/e/demo/noise-pack", json={"ids": ["ssh-invalid-user"]}).status_code == 403
