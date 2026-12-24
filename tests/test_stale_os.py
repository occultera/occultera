"""Vulnerability records of a Windows build the server no longer runs (app/stale_os.py)."""
from app import stale_os
from app.collector import Collector
from app.wazuh.schema import bind

from .test_dojo import Server, doc, make

OLD, NEW = "Microsoft Windows Server 2022 Standard 10.0.20348.2849", "Microsoft Windows Server 2022 Standard 10.0.20348.6019"


class Api:
    def __init__(self, version="10.0.20348.6019"):
        self.version = version

    async def agents(self, **kw):
        if self.version is None:
            raise RuntimeError("API down")
        return [{"id": "001", "name": "DNS2", "os": {"version": self.version}}, {"id": "002", "name": "db", "os": {"version": "24.04"}}]


def docs():
    linux = [doc(agent="db", cve=f"CVE-2026-9{i}", pkg="linux-image-6.8.0-60", sev="Critical") for i in range(2)]
    for d in linux:
        d["agent"]["id"] = "002"
    return [doc(agent="DNS2", cve=f"CVE-2025-{i}", pkg=OLD, sev="Critical") for i in range(8)] + \
        [doc(agent="DNS2", cve="CVE-2026-1", pkg=NEW, sev="Critical")] + linux


def env(api):
    rt, eid = make(docs(), min_severity="Critical")
    er = rt.get(eid)
    bind(er.env)
    er.api = api
    return rt, eid, er


async def test_only_lower_builds_of_the_same_agent():
    _, _, er = env(Api())
    rows = await stale_os.find(er.ix, er.api, er.env.vuln_index)
    assert [(r["agent"], r["recorded"], r["current"], r["n"]) for r in rows] == [("DNS2", "10.0.20348.2849", "10.0.20348.6019", 8)]
    for api in (Api("10.0.20348.2849"), Api("10.0.20348.900"), Api(""), Api(None), None):      # same, lower, unknown, down, none
        kept = [r for r in await stale_os.find(er.ix, api, er.env.vuln_index) if r["package"] == OLD]
        assert kept == []


async def test_export_leaves_them_out_and_the_drop_does_not_stop_it():
    rt, eid, er = env(Api("10.0.20348.2849"))
    srv = Server()
    first = await rt.dojo_export(eid, send=True, transport=srv.transport)
    assert (first["count"], first["out_of_date"]) == (11, 0)
    er.api = Api()                                                       # the server was updated: 11 -> 3 findings
    r = await rt.dojo_export(eid, send=True, transport=srv.transport)
    assert r["sent"] and (r["count"], r["out_of_date"]) == (3, 8) and "2849" not in srv.posts[-1]


async def test_report_counts_without_them_and_names_the_server():
    _, _, er = env(Api())
    v = await Collector(er.env, er.ix, er.api, "en")._vulns()
    assert v["severity"] == {"Critical": 3} and v["out_of_date"][0]["n"] == 8
    er.ix.vulns = docs()[:8]                                             # nothing but old records: still reported
    v = await Collector(er.env, er.ix, er.api, "en")._vulns()
    assert v["severity"] == {} and v["out_of_date"]


async def test_mcp_tool_says_what_it_left_out():
    from app.agent.tools import ToolBox
    _, _, er = env(Api())
    v = await ToolBox(er.env, er.ix, er.api, er.repo).vulnerabilities({"agent": "DNS2"})
    assert v["total"] == 1 and v["out_of_date_not_counted"][0]["n"] == 8
