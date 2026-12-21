# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.x rule deployment: the deploy user's role, the query allow-list, and clean-up after a failed rollback."""
import os

ROOT = os.path.dirname(os.path.dirname(__file__))


def _runtime():
    os.environ.setdefault("WDT_DEMO", "true")
    from app.config import load_settings
    from app.runtime import Runtime
    return Runtime(load_settings(os.path.join(ROOT, "config/demo.yaml")), demo=True)


def test_role_gap_names_the_securityanalytics_logtype_permission():
    from app.wazuh.v5 import deployuser
    assert deployuser.missing(deployuser.ROLE) == []
    old = {**deployuser.ROLE, "cluster_permissions": [p for p in deployuser.CLUSTER if "wazuh/securityanalytics" not in p]}
    assert deployuser.missing(old) == ["cluster: cluster:admin/wazuh/securityanalytics/*"]


async def test_check_reports_a_missing_role():
    from app.wazuh.v5 import deployuser

    class Ix:
        def __init__(self, roles, role_doc=None):
            self.roles, self.doc = roles, role_doc

        async def request(self, method, path, body=None, **kw):
            if path.endswith("/authinfo"):
                return {"user_name": "dep", "roles": self.roles}
            if self.doc is None:
                raise RuntimeError("403")
            return {deployuser.ROLE_NAME: self.doc}

    try:
        await deployuser.check(Ix(["own_index"]))
        raise AssertionError("no error")
    except RuntimeError as e:
        assert "deploy-user" in str(e)
    assert "not readable" in await deployuser.check(Ix([deployuser.ROLE_NAME]))
    assert "all" in await deployuser.check(Ix([deployuser.ROLE_NAME], deployuser.ROLE))


def test_k8s_audit_fields_are_allowed_on_5x():
    from app import query_guard as Q
    from app.wazuh import schema as W
    W.bind(type("E", (), {"wazuh_version": "5"})())
    try:
        for f in ("orchestrator.namespace", "orchestrator.resource.name", "url.path", "http.request.method",
                  "user_agent.original", "user.roles", "orchestrator.anything.below"):
            assert Q.field(f) == f
        assert Q.query_string('url.path:"/api/v1/namespaces" AND orchestrator.namespace:kube-system')
    finally:
        W.bind(type("E", (), {"wazuh_version": "4"})())


async def test_failed_rollback_is_dirty_and_clean_up_removes_everything(monkeypatch):
    from app import demo_seed
    from app.wazuh.v5 import deploy as D
    rt = _runtime()
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    await demo_seed.seed_demo(rt)
    er = rt.envs["demo5"]
    k = next(x for x in await er.repo.list_knowledge(kinds=["rule_draft"], size=50) if "shadow" in x["title"])
    # a rule that also matches the routine event: logtest fails, and the rollback is made to fail
    broad = k["rule"].replace("[/etc/shadow, /etc/gshadow]", "[/usr/bin/]")
    await er.repo.update_knowledge(k["id"], rule=broad, status="active")
    real = D.remove_all

    async def broken(cm, rule_id):
        return ["rule in test"]
    monkeypatch.setattr(D, "remove_all", broken)
    rec = await rt.rule_deploy("demo5", k["id"], "ui")
    assert rec["state"] == "failed_dirty" and rec["rollback_state"] == "failed" and rec.get("rule_id"), rec
    view = await rt.rule_view("demo5", k["id"])
    assert view["commands"].startswith("# CLEAN-UP")
    monkeypatch.setattr(D, "remove_all", real)
    rec = await rt.rule_deploy("demo5", k["id"], "ui", remove=True)
    assert rec["state"] == "removed" and rec.get("cleanup"), rec
    cm = er.ix.raw.content
    for sp in ("draft", "test", "custom"):
        assert not cm.spaces[sp]["rules"], sp
    d = await rt._rule_entry(er, k["id"])
    assert d["status"] == "active"                       # a clean-up does not close the draft


def test_package_loader_never_shells_out():
    """A.4: the 5.x package loader talks HTTP (httpx, per-request timeout); no kubectl exec, so no stdin to hang on."""
    import inspect

    from app.wazuh.v5 import package
    src = inspect.getsource(package)
    assert "subprocess" not in src and "kubectl" not in src and "timeout=" in src


async def test_storage_403_names_the_missing_permission():
    """Telemetry 0.21.1: a new installation failed with a bare 403 while creating its own indices."""
    import pytest

    from app.errors import classify
    from app.store import IndexStore, StoragePermissionError
    from app.wazuh.indexer import IndexerError

    class Ix:
        ep = type("Ep", (), {"username": "occ"})()

        async def index_exists(self, index):
            return False

        async def create_index(self, index, body):
            raise IndexerError(f"indexer authorization error 403 /{index}: no permissions for [indices:admin/create]")

    with pytest.raises(StoragePermissionError) as e:
        await IndexStore(Ix(), "occ").verify()
    msg = str(e.value)
    assert "occ-*" in msg and "indices_all" in msg and "indices:data/write/bulk" in msg and "user occ" in msg
    assert classify(e.value) == "auth"
