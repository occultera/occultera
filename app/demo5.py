# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Demo/test mode for Wazuh 5.x: the same synthetic story as :mod:`app.demo`, in the shape a 5.0 server stores.

The 4.x demo alerts become ``wazuh-findings-v5-*`` documents (Wazuh Common Schema, checked against the 5.0.0-rc2
lab fixtures in ``tests/fixtures/wazuh5``): rule UUIDs, a severity instead of the level, the ``data.*`` bag as
ECS fields. Two 5.x-only stories are added:

* the stock "Sudo command targeting a persistence path" rule firing every hour on the anacron cron line (the
  noise a standard 5.x rule makes, which cannot be tuned on the server — see docs/rule-deployment.md);
* ``sudo cat /etc/shadow`` on db01 that no rule reports (a detection gap: the event is in
  ``wazuh-events-v5-*`` only), next to a routine ``sudo docker ps -q`` — what a 5.x rule draft is tested with.

The indexer stand-in stores the numeric level a real 5.x indexer derives at query time; the server API stand-in
answers the 5.x routes the adapter calls (``/cluster/{node}/status|logs`` …). All addresses are documentation
ranges (RFC 5737). Nothing here is used outside demo mode and the tests.
"""
from __future__ import annotations

import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .demo import AGENTS, MITRE, FakeAPI, FakeIndexer, generate, generate_vulns
from .demo_engine import _agg, _match, _sort, _src
from .wazuh.schema import AUTH_FAIL, AUTH_OK
from .wazuh.v5.schema import GROUP_TAGS, LEVEL, V5

NS = uuid.UUID("6f1c5c2e-6c43-4d0f-9a43-0ccc17e7a000")
FINDINGS, EVENTS, VULNS = "wazuh-findings-v5", "wazuh-events-v5", "wazuh-states-vulnerabilities"
NODE = "manager"
PERSIST_ID = "1e38e42c-a3bf-5aec-9bbe-000000000000"     # the stock rule, as in the lab
PERSIST_TITLE = "Sudo command targeting a persistence path"
ANACRON = ("if [ -x /etc/init.d/anacron ] && ! [ -d /run/systemd/system ]; then exec /usr/sbin/invoke-rc.d "
           "anacron start >/dev/null; fi")

# decoder → (integration, category) of the 5.x ruleset
INTEGRATIONS = {"web-accesslog": ("web-access", "network-activity"), "syslog": ("system-auth", "access-management"),
                "syscheck_integrity_changed": ("fim", "security"), "dpkg-decoder": ("package-manager", "system-activity"),
                "windows_eventchannel": ("windows", "system-activity"), "json": ("kubernetes-audit", "cloud-services")}


def rule_uuid(rid: str) -> str:
    """A stable 5.x rule id for a 4.x demo rule."""
    return str(uuid.uuid5(NS, "occultera-demo/" + rid))


def _ts(s: str) -> str:
    """4.x ``2026-11-29T10:00:00.123+0000`` → 5.x ``2026-11-29T10:00:00.123Z``."""
    return s[:23] + "Z"


def _agent(a: tuple) -> dict:
    return {"id": a[0], "name": a[1], "groups": ["default"], "version": "v5.0.0",
            "host": {"hostname": a[1], "ip": [a[2]], "architecture": "x86_64",
                     "os": {"name": "Ubuntu", "type": "linux", "platform": "ubuntu", "version": "26.04.1 LTS"}}}


def _rule(rid: str, sev: str, title: str, tags: list[str], space: str) -> dict:
    out: dict[str, Any] = {"id": rid, "title": title, "level": sev, "status": "stable", "tags": [sev, *tags]}
    if space == "custom":
        out["sigma_id"] = rid
    return out


def finding(ev: dict) -> dict | None:
    """One 4.x demo alert as a 5.x finding (``None`` for what 5.x keeps in the state index only)."""
    rid = ev["rule"]["id"]
    if "vulnerability-detector" in ev["rule"]["groups"]:
        return None
    sev = V5.severity_of(int(ev["rule"]["level"]))
    custom = len(rid) == 6 and rid.startswith("1")
    space = "custom" if custom else "standard"
    groups = ev["rule"]["groups"]
    failed, ok = bool({*groups} & {*AUTH_FAIL}), bool({*groups} & {*AUTH_OK})
    # as the 5.x ruleset tags them: the 4.x names of logins and scans do not exist there
    tags = [GROUP_TAGS.get(g, g) for g in groups if g not in AUTH_FAIL + AUTH_OK]
    if failed or ok:
        tags += ["normalized-authentication"] + (["attack.t1110"] if failed else [])
    rule = _rule(rule_uuid(rid), sev, ev["rule"]["description"], tags, space)
    if rid in MITRE:
        ids, tactics, names = MITRE[rid]
        rule["mitre"] = {"technique": {"id": list(ids), "name": list(names)}, "tactic": {"name": list(tactics)}}
        rule["tags"] += [x for x in ("attack." + i.lower() for i in ids) if x not in rule["tags"]]
    a = next(x for x in AGENTS if x[0] == ev["agent"]["id"])
    integ, cat = INTEGRATIONS.get(ev["decoder"]["name"], ("system-auth", "system-activity"))
    log = ev.get("full_log") or ""
    d: dict[str, Any] = {
        "@timestamp": _ts(ev["timestamp"]),
        "wazuh": {"rule": rule, "agent": _agent(a), "cluster": {"name": "wazuh", "node": NODE},
                  "integration": {"name": integ, "category": cat, "decoders": [f"decoder/{integ}/0"]},
                  "protocol": {"location": ev.get("location", "")}, "space": {"name": space},
                  "event": {"id": str(uuid.uuid5(NS, ev["timestamp"] + rid + log))}},
        "host": {"hostname": a[1]},
        "event": {"original": log, "kind": "event", "category": [cat], "dataset": integ},
        "message": log}
    data = ev.get("data") or {}
    if data.get("srcip"):
        d["source"] = {"ip": data["srcip"]}
    if failed or ok:
        d["event"].update(category=["authentication"], action="authentication-failure" if failed else "logged-in",
                          outcome="failure" if failed else "success")
        data = {**data, "srcuser": data.get("dstuser") or data.get("srcuser"), "dstuser": None}
    user = {k: v for k, v in (("name", data.get("srcuser")), ("target", {"name": data.get("dstuser")}
                                                              if data.get("dstuser") else None)) if v}
    if user:
        d["user"] = user
    if data.get("url"):
        d["url"] = {"original": data["url"]}
        d["http"] = {"request": {"method": data.get("protocol", "GET")},
                     "response": {"status_code": int(data["id"])}}
        d["event"]["outcome"] = "failure" if str(data.get("id", "")).startswith(("4", "5")) else "success"
    if ev.get("syscheck"):
        d["file"] = {"path": ev["syscheck"]["path"]}
        d["event"]["action"] = ev["syscheck"]["event"]
    if isinstance(data.get("objectRef"), dict):
        o = data["objectRef"]
        d["orchestrator"] = {"resource": {"type": o.get("resource"), "name": o.get("name")},
                             "namespace": o.get("namespace")}
        d["event"]["action"] = data.get("verb")
        d["user"] = {"name": (data.get("user") or {}).get("username")}
    return d


def _event_only(ts: datetime, agent: tuple, command: str, user: str, effective: str, action: str) -> dict:
    line = f"{agent[1]} sudo[4120]: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER={effective} ; COMMAND={command}"
    return {"@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "wazuh": {"agent": _agent(agent), "cluster": {"name": "wazuh", "node": NODE},
                      "integration": {"name": "system-auth", "category": "access-management"},
                      "protocol": {"location": "journald"}},
            "host": {"hostname": agent[1]},
            "process": {"name": command.split()[0].rsplit("/", 1)[-1], "command_line": command},
            "user": {"name": user, "effective": {"name": effective}},
            "event": {"original": line, "kind": "event", "action": action, "category": ["process"],
                      "outcome": "success", "dataset": "system-auth"},
            "message": line}


def native(now: datetime, days: int = 18, seed: int = 11) -> tuple[list[dict], list[dict]]:
    """The 5.x-only stories: ``(findings, events_without_a_finding)``."""
    rnd = random.Random(seed)
    out: list[dict] = []
    t = (now - timedelta(days=days)).replace(minute=30, second=5, microsecond=0)
    while t < now:                               # cron runs the anacron line every hour on the Linux servers
        for a in AGENTS[:6]:
            d = _event_only(t + timedelta(seconds=rnd.randint(0, 40)), a, ANACRON, "root", "root",
                            "scheduled-task-executed")
            d["process"]["name"] = "CRON"
            d["event"]["original"] = d["message"] = f"{a[1]} CRON[1373633]: (root) CMD ({ANACRON})"
            d["wazuh"]["rule"] = _rule(PERSIST_ID, "high", f"{PERSIST_TITLE} - {ANACRON}",
                                       ["auditd", "attack.privilege-escalation", "attack.persistence",
                                        "attack.t1548.003", "attack.t1037.004", "attack.t1053.003"], "standard")
            d["wazuh"]["rule"]["mitre"] = {
                "technique": {"id": ["T1548", "T1037", "T1053"],
                              "name": ["Abuse Elevation Control Mechanism", "Boot or Logon Initialization Scripts",
                                       "Scheduled Task/Job"]},
                "tactic": {"name": ["Privilege Escalation", "Persistence"]}}
            d["wazuh"]["space"] = {"name": "standard"}
            d["wazuh"]["event"] = {"id": str(uuid.uuid5(NS, f"anacron/{a[1]}/{t.isoformat()}"))}
            out.append(d)
        t += timedelta(hours=1)
    db = AGENTS[1]
    plain = [_event_only(now - timedelta(hours=h, minutes=rnd.randint(0, 50)), db, "/usr/bin/docker ps -q",
                         "deploy", "root", "sudo-command") for h in range(1, 72, 6)]
    plain.append(_event_only(now - timedelta(hours=3, minutes=12), db, "/usr/bin/cat /etc/shadow", "deploy",
                             "root", "sudo-command"))
    return out, plain


def as_findings(alerts: list[dict]) -> list[dict]:
    """4.x demo alerts → 5.x findings, with the numeric level the 5.x indexer derives at query time."""
    out = [f for f in (finding(e) for e in alerts) if f]
    for d in out:
        d[LEVEL] = V5.level_of(d["wazuh"]["rule"]["level"])
    return out


def generate_v5(now: datetime | None = None, days: int = 18) -> tuple[list[dict], list[dict]]:
    """``(findings, events)``: every finding is also an event, plus the events no rule reported."""
    now = now or datetime.now(UTC)
    extra, plain = native(now, days)
    found = as_findings(generate(now, days)) + [dict(d, **{LEVEL: V5.level_of(d["wazuh"]["rule"]["level"])})
                                                 for d in extra]
    found.sort(key=lambda d: d["@timestamp"])
    events = [{k: v for k, v in d.items() if k != LEVEL} for d in found] + plain
    return found, events


def vulns_v5() -> list[dict]:
    """The demo vulnerabilities in the ``wazuh-states-vulnerabilities`` shape."""
    out = []
    for v in generate_vulns():
        a = next(x for x in AGENTS if x[0] == v["agent"]["id"])
        out.append({"package": {"name": v["package"]["name"], "type": "deb"},
                    "vulnerability": dict(v["vulnerability"], category="Packages",
                                          scanner={"vendor": "Wazuh", "source": "Canonical Security Tracker"}),
                    "wazuh": {"agent": _agent(a), "cluster": {"name": "wazuh"}}})
    return out


class FakeV5Indexer(FakeIndexer):
    """OpenSearch stand-in for the 5.x indices (what :class:`app.wazuh.v5.indexer.V5Indexer` talks to)."""

    def __init__(self, findings: list[dict] | None = None, events: list[dict] | None = None,
                 vulns: list[dict] | None = None):
        super().__init__(alerts=[], vulns=[])
        if findings is None:
            findings, gen_events = generate_v5()
            events = gen_events if events is None else events
        self.findings, self.events = findings, events or []
        self.vulns = vulns if vulns is not None else vulns_v5()
        self.bodies: list[dict] = []
        from .demo5_cm import FakeContentManager
        self.content = FakeContentManager(self)               # "Approve and deploy" on the 5.x demo

    @property
    def alerts(self) -> list[dict]:          # the demo seed adds to "the alerts"; on 5.x those are the findings
        return getattr(self, "findings", [])

    @alerts.setter
    def alerts(self, value: list[dict]) -> None:
        pass

    def _pool(self, index: str) -> list[dict]:
        if index.startswith(FINDINGS):
            return self.findings
        if index.startswith(EVENTS):
            return self.events
        if index.startswith(VULNS):
            return self.vulns
        return list(self.docs.get(index, {}).values())

    async def search(self, index, body):
        self.bodies.append(body)
        docs = [d for d in self._pool(index) if _match(d, body.get("query") or {})]
        sort = [s for s in (body.get("sort") or []) if "_script" not in s]   # level sorts: script on keyword
        res: dict[str, Any] = {"hits": {"total": {"value": len(docs), "relation": "eq"},
                                        "hits": [{"_index": index, "_id": str(i), "_source": _src(d, body.get("_source"))}
                                                 for i, d in enumerate(_sort(docs, sort)[: body.get("size", 10)])]}}
        if body.get("aggs"):
            res["aggregations"] = {n: _agg(docs, s) for n, s in body["aggs"].items()}
        return res


class FakeV5API(FakeAPI):
    """The Wazuh 5.x server API routes the 5.x adapter calls; the 4.x-only routes are not reached."""

    async def info(self):
        return {"api_version": "5.0.0", "hostname": "wazuh-manager"}

    async def get(self, path: str, **params: Any) -> dict:
        items: list[Any]
        if path == "/":
            return {"data": {"api_version": "5.0.0", "title": "Wazuh API REST", "hostname": "wazuh-manager"}}
        if path == "/cluster/local/info":
            items = [{"node": NODE, "cluster": "wazuh", "type": "master"}]
        elif path == f"/cluster/{NODE}/status":
            st = await FakeAPI.manager_status(self)
            items = [{"wazuh-manager-" + k[len("wazuh-"):]: {"running": v == "running"} for k, v in st.items()}]
        elif path == f"/cluster/{NODE}/logs":
            items = await self.manager_errors(int(params.get("limit") or 30))
        elif path == "/cluster/status":
            return {"data": {"running": "yes"}}
        elif path == "/cluster/healthcheck":
            items = [{"info": {"name": NODE, "type": "master", "version": "5.0.0", "n_active_agents": 7}}]
        elif path == "/agents":
            items = await self.agents(params.get("status"), params.get("search"), int(params.get("limit") or 100))
            for r in items:
                r.pop("node_name", None)
                r["version"] = "Wazuh v5.0.0"
        else:
            from .wazuh.api import WazuhAPIError
            raise WazuhAPIError(f"demo: {path} is not part of the Wazuh 5.x stand-in")
        return {"data": {"affected_items": items, "total_affected_items": len(items)}}
