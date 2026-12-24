# SPDX-License-Identifier: AGPL-3.0-only
"""DefectDojo export: complete or not at all, stable identity, the same result on 4.x and 5.x."""
import json

import httpx
import pytest
from pydantic import ValidationError

from app import dojo
from app.config import DefectDojoCfg, load_settings
from app.demo import FakeIndexer
from app.demo5 import FakeV5Indexer
from app.runtime import Runtime
from app.wazuh.schema import V4, V5, using

DD = {"enabled": True, "url": "https://dojo.test", "token": "sekret", "product_type": "infra"}


def doc(agent="web 01", cve="CVE-2026-1", pkg="openssl", sev="High", ver="1.0", **vuln):
    return {"agent": {"id": "001", "name": agent}, "package": {"name": pkg, "version": ver},
            "vulnerability": {"id": cve, "severity": sev, "detected_at": "2026-12-01T10:00:00Z", **vuln}}


def make(docs, **cfg):
    rt = Runtime(load_settings("config/demo.yaml"), demo=True)
    eid = next(i for i, e in rt.envs.items() if str(e.env.wazuh_version) != "5")
    e = rt.envs[eid]
    e.ix = FakeIndexer(alerts=[], vulns=docs)
    e.env.defectdojo = DefectDojoCfg(**(DD | cfg))
    return rt, eid


class Server:
    def __init__(self, types=("infra",), status=201):
        self.types, self.status, self.posts = types, status, []

    def __call__(self, req):
        assert req.headers["authorization"] == "Token sekret"
        if req.method == "GET":
            return httpx.Response(200, json={"results": [{"id": 4, "name": n} for n in self.types]})
        self.posts.append(req.content.decode())
        return httpx.Response(self.status, json={"test_id": 7, "test": 7})

    @property
    def transport(self):
        return httpx.MockTransport(self)


async def test_send_then_drop_is_refused_and_can_be_allowed():
    docs = [doc(cve=f"CVE-2026-{i}") for i in range(10)]
    rt, eid = make(docs)
    srv = Server()
    r = await rt.dojo_export(eid, send=True, transport=srv.transport)
    assert r["sent"] and r["count"] == 10 and r["test_id"] == 7
    body = srv.posts[0]
    for part in ('name="close_old_findings"\r\n\r\ntrue', 'name="push_to_jira"\r\n\r\nfalse',
                 'name="product_type_name"\r\n\r\ninfra', f"occultera-{eid}"):
        assert part in body
    rt.envs[eid].ix.vulns = docs[:6]
    with pytest.raises(dojo.DojoError, match="only 6 findings, 10"):
        await rt.dojo_export(eid, send=True, transport=srv.transport)
    assert len(srv.posts) == 1
    assert (await rt.dojo_export(eid, send=True, allow_drop=True, transport=srv.transport))["sent"]
    rt.envs[eid].ix.vulns = []
    with pytest.raises(dojo.DojoError, match="no vulnerabilities"):
        await rt.dojo_export(eid, send=True, allow_drop=True, transport=srv.transport)


async def test_dry_run_sends_nothing_and_reports_the_problem():
    rt, eid = make([doc()], enabled=False)
    srv = Server(types=("Infra",))
    r = await rt.dojo_export(eid, transport=srv.transport)
    assert not r["sent"] and not srv.posts and "'infra' does not exist" in r["problem"]
    assert await rt.envs[eid].repo.get_state(dojo.STATE) is None
    with pytest.raises(dojo.DojoError, match="enabled is false"):
        await rt.dojo_export(eid, send=True, transport=srv.transport)


async def test_a_failed_import_keeps_the_last_count():
    rt, eid = make([doc()])
    with pytest.raises(dojo.DojoError, match="DefectDojo 500"):
        await rt.dojo_export(eid, send=True, transport=Server(status=500).transport)
    assert await rt.envs[eid].repo.get_state(dojo.STATE) is None


@pytest.mark.parametrize("spoil,msg", [
    (lambda r: r.update(_shards={"failed": 1}), "shard"),
    (lambda r: r["hits"]["hits"].pop() if r["hits"]["hits"] else None, "could be read")])
async def test_incomplete_reads_stop(spoil, msg):
    class Ix(FakeIndexer):
        async def search(self, index, body):
            r = await super().search(index, body)
            spoil(r)
            return r
    with pytest.raises(dojo.DojoError, match=msg):
        await dojo.read(Ix(alerts=[], vulns=[doc(), doc(cve="CVE-2026-2")]), "vulnerabilities", "High")


async def test_an_agent_above_the_result_window_is_read_per_severity(monkeypatch):
    monkeypatch.setattr(dojo, "PAGE", 3)
    docs = [doc(cve=f"CVE-1-{i}", sev=s) for s in ("High", "Critical") for i in range(3)]
    got, _ = await dojo.read(FakeIndexer(alerts=[], vulns=docs), "vulnerabilities", "High")
    assert len(got) == 6
    with pytest.raises(dojo.DojoError, match="3 of 4"):
        await dojo.read(FakeIndexer(alerts=[], vulns=docs + [doc(cve="CVE-9")]), "vulnerabilities", "High")


def test_identity_survives_version_text_and_agent_id_changes():
    a, _ = dojo.findings("prod", [doc(ver="1.0", description="old")])
    new = doc(ver="1.1", description="new", detected_at="2026-12-20T00:00:00Z")
    new["agent"]["id"] = "099"
    b, _ = dojo.findings("prod", [new])
    same = ("title", "description", "unique_id_from_tool", "endpoints", "component_name")
    assert [a[0][k] for k in same] == [b[0][k] for k in same]
    assert "component_version" not in a[0] and a[0]["endpoints"] == [{"host": "web-01"}]
    c, _ = dojo.findings("other", [doc()])
    assert c[0]["unique_id_from_tool"] != a[0]["unique_id_from_tool"]


def test_grouping_score_and_skips():
    fs, skipped = dojo.findings("p", [
        doc(ver="1"), doc(ver="2", sev="critical", score={"base": 9.8, "version": "3.1"}),
        doc(pkg="curl", score={"base": 7.5, "version": "2.0"}), doc(cve="")])
    assert skipped == 1 and len(fs) == 2
    ssl = next(f for f in fs if f["component_name"] == "openssl")
    assert ssl["severity"] == "Critical" and ssl["cvssv3_score"] == 9.8 and "1, 2" in ssl["steps_to_reproduce"]
    assert "cvssv3_score" not in next(f for f in fs if f["component_name"] == "curl")
    # keys DefectDojo 3.5 accepts; it refuses a file with any other key
    allowed = {"title", "severity", "description", "date", "cvssv3_score", "impact", "steps_to_reproduce", "references",
               "active", "component_name", "unique_id_from_tool", "vuln_id_from_tool", "publish_date", "tags",
               "endpoints", "vulnerability_ids"}
    assert all(set(f) <= allowed for f in fs)
    json.dumps(fs)


async def test_wazuh_4_and_5_give_the_same_findings():
    v4 = FakeIndexer(alerts=[])
    v5docs = [{"package": d["package"], "vulnerability": d["vulnerability"], "wazuh": {"agent": d["agent"]}}
              for d in v4.vulns]
    with using(V4):
        a = dojo.findings("p", (await dojo.read(v4, V4.vuln_index, "Low"))[0])
    with using(V5):
        b = dojo.findings("p", (await dojo.read(FakeV5Indexer(vulns=v5docs), V5.vuln_index, "Low"))[0])
    assert a == b and len(a[0]) > 50


async def test_schedule_runs_once_a_day_and_reports_failure(monkeypatch):
    rt, eid = make([doc()], time="00:00")
    calls, sent = [], []

    async def export(env_id, send=False, **kw):
        calls.append((env_id, send))
        raise dojo.DojoError("boom")

    async def notify(cfg, msg, transport=None):
        sent.append(msg)
        return {}
    monkeypatch.setattr(rt, "dojo_export", export)
    monkeypatch.setattr(dojo, "notify_send", notify)
    from app.notify import NotifyCfg
    rt.envs = {eid: rt.envs[eid]}
    rt.envs[eid].env.notify = NotifyCfg(enabled=True, ntfy={"topic": "https://ntfy.test/x"})
    for _ in range(2):
        await rt._dojo_tick()
        for task in list(rt._tasks):
            await task
    rt._fired.clear()          # a restart on the same day
    await rt._dojo_tick()
    assert calls == [(eid, True)] and len(sent) == 1 and "boom" in json.dumps(sent[0])


def test_config():
    assert not DefectDojoCfg().enabled
    with pytest.raises(ValidationError, match="product_type"):
        DefectDojoCfg(enabled=True, url="https://x", token="t")
    with pytest.raises(ValidationError, match="HH:MM"):
        DefectDojoCfg(time="6")
