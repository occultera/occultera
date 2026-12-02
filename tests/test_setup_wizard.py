"""Settings → Add an environment: the connection probe and the configuration it hands back."""
import json

import httpx
import pytest

from app import setup_wizard as W

PASSWORD = "S3cret-not-to-leak"


def _ix(roles=("occultera_read",), alerts=1200, knowledge=False, status=200, user="occultera"):
    def handler(req: httpx.Request):
        p = req.url.path
        if status != 200:
            return httpx.Response(status, json={"error": "x"})
        if p == "/_cluster/health":
            return httpx.Response(200, json={"cluster_name": "wazuh-cluster", "status": "green"})
        if p == "/_plugins/_security/authinfo":
            return httpx.Response(200, json={"user_name": user, "roles": list(roles), "backend_roles": []})
        if p.endswith("/_count"):
            idx = p.split("/")[1]
            n = 0 if "findings-v5" in idx else (alerts if "alerts" in idx else 50)
            return httpx.Response(200, json={"count": n})
        if p == "/daily-triage-knowledge" and req.method == "HEAD":
            return httpx.Response(200 if knowledge else 404)
        if "/_doc/" in p:
            return httpx.Response(200, json={"result": "created" if req.method == "PUT" else "deleted"})
        return httpx.Response(404, json={})
    return httpx.MockTransport(handler)


def _t(**kw):
    base = dict(id="prod", name="Production Wazuh", indexer_url="https://ix.example.internal:9200",
                indexer_user="occultera", indexer_password=PASSWORD)
    return W.Target(**{**base, **kw})


@pytest.mark.parametrize("kw,msg", [({"id": "Prod"}, "id"), ({"indexer_url": "https://u:p@ix:9200"}, "own fields"),
                                    ({"indexer_url": "ftp://ix"}, "https"), ({"indexer_url": "http://169.254.169.254"},
                                                                             "not allowed"),
                                    ({"ca_pem": "hello"}, "PEM"), ({"ca_file": "certs/ca.pem"}, "absolute")])
def test_input_is_checked_before_any_connection(kw, msg):
    with pytest.raises(ValueError, match=msg):
        W.validate(_t(**kw))


async def test_a_read_only_4x_installation():
    t = await W.probe(_t(), transport=_ix())
    st = {s["key"]: s["status"] for s in t.steps if not s["key"].startswith("_")}
    assert st == {"indexer": "ok", "account": "ok", "version": "ok", "alerts": "ok", "vulns": "ok",
                  "storage": "skip", "api": "skip"}
    cfg = W.config(t)
    assert "alerts_index: wazuh-alerts-4.x-*" in cfg["yaml"] and "${PROD_INDEXER_PASSWORD}" in cfg["yaml"]
    assert "PROD_INDEXER_USER=occultera" in cfg["env"] and PASSWORD not in json.dumps(cfg)
    assert PASSWORD not in json.dumps(t.steps)


async def test_admin_account_and_existing_results_indices():
    t = await W.probe(_t(), transport=_ix(roles=("all_access",), user="admin", knowledge=True))
    st = {s["key"]: s for s in t.steps}
    assert st["account"]["status"] == "warn" and st["account"]["advice"] == "wiz.adv.admin"
    assert st["storage"]["status"] == "ok"


async def test_unreachable_indexer_stops_after_the_first_check():
    t = await W.probe(_t(), transport=_ix(status=401))
    assert [s["key"] for s in t.steps] == ["indexer"] and t.steps[0]["status"] == "fail"


async def test_no_alerts_is_a_warning_with_the_index():
    t = await W.probe(_t(), transport=_ix(alerts=0))
    a = next(s for s in t.steps if s["key"] == "alerts")
    assert a["status"] == "warn" and a["args"]["index"] == "wazuh-alerts-4.x-*"


async def test_pasted_ca_is_used_and_removed(monkeypatch):
    import os
    seen = {}
    orig = W.Indexer

    def spy(ep, transport=None):
        seen["ca"] = ep.ca_file
        seen["exists"] = os.path.exists(ep.ca_file)
        return orig(ep, transport=transport)
    monkeypatch.setattr(W, "Indexer", spy)
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    t = await W.probe(_t(ca_pem=pem), transport=_ix())
    assert seen["exists"] and not os.path.exists(seen["ca"])
    assert W.config(t)["ca"] == "/app/config/certs/prod-root-ca.pem"


def test_routes_are_admin_only_and_off_in_the_public_demo(monkeypatch):
    import os

    from fastapi.testclient import TestClient
    root = os.path.dirname(os.path.dirname(__file__))
    for k, v in dict(WDT_DEMO="true", APP_PASSWORD="pw", VIEWER_PASSWORD="vwpw", APP_SECRET="s", WDT_SCHEDULER="false",
                     WDT_CONFIG=os.path.join(root, "config/demo.yaml")).items():
        monkeypatch.setenv(k, os.environ.get(k) or v)

    from app.main import app
    from app.web import common
    with TestClient(app) as c:
        c.post("/login", data={"password": "pw"})
        assert c.get("/settings/new-environment").status_code == 200
        c.post("/logout")
        c.post("/login", data={"password": "vwpw"})
        assert c.get("/settings/new-environment").status_code in (302, 303, 403)
        c.post("/logout")
        c.post("/login", data={"password": "pw"})
        r = c.post("/api/settings/environment-probe", json={"id": "Bad", "name": "x", "indexer_url": "https://ix"})
        assert r.status_code == 400
    monkeypatch.setattr(common, "PUBLIC_DEMO", True)
    with TestClient(app) as c:
        assert c.post("/api/settings/environment-probe",
                      json={"id": "x", "name": "x", "indexer_url": "https://ix"}).status_code in (401, 403)


async def test_api_roles_as_names_on_5x_and_ids_on_4x():
    def api(roles):
        def handler(req):
            if req.url.path == "/security/user/authenticate":
                return httpx.Response(200, json={"data": {"token": "t"}})
            if req.url.path == "/":
                return httpx.Response(200, json={"data": {"api_version": "5.0.0"}})
            if req.url.path == "/security/users/me":
                return httpx.Response(200, json={"data": {"affected_items": [{"roles": roles}]}})
            return httpx.Response(404, json={})
        return httpx.MockTransport(handler)
    t = await W.probe(_t(api_url="https://mgr:55000", api_user="occultera", api_password="x"), transport=_ix(),
                      api_transport=api([{"id": 2, "name": "readonly", "policies": []}]))
    a = next(s for s in t.steps if s["key"] == "api")
    assert a["status"] == "ok" and a["detail"].endswith("roles readonly")
    t = await W.probe(_t(api_url="https://mgr:55000", api_user="occultera", api_password="x"), transport=_ix(),
                      api_transport=api([1]))
    assert next(s for s in t.steps if s["key"] == "api")["status"] == "warn"
