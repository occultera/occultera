# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Detection test: "if this happened, would we hear about it?"

Occultera never runs anything on a host. It shows a harmless command with a unique marker in it; a person runs it, and
Occultera looks for the marker in the alerts. No alert after ``WAIT`` minutes is a miss, and logtest (Wazuh 4.x) then
tells whether a rule is missing or the log does not arrive. The marker makes the result certain: an alert that contains
it can only come from this test.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .collector import _parse, iso
from .store import new_id, now_iso
from .wazuh.schema import S, dig

STATE = "detect"
WAIT = 15                # minutes until "no alert" counts as a miss
KEEP = 100               # results kept per environment
SCAN = 1000              # alerts of the host read when the text search finds nothing
RECORDED = 3             # Wazuh writes alerts from this rule level on by default
_locks: dict[str, asyncio.Lock] = {}


@dataclass(frozen=True)
class Test:
    id: str
    os: str               # linux | windows
    technique: str
    command: str          # {m} = marker
    sample: str = ""      # a log line of this action, for logtest
    fim: bool = False     # seen by file integrity monitoring, not by a log


_SYS = "Dec 24 10:00:00 host "
TESTS = {x.id: x for x in (
    Test("ssh_guess", "linux", "T1110.001",
         "for i in $(seq 1 10); do ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no "
         "-o UserKnownHostsFile=/dev/null {m}@127.0.0.1 true; done",
         _SYS + "sshd[4321]: Invalid user {m} from 127.0.0.1 port 51234"),
    Test("new_user", "linux", "T1136.001",
         "sudo useradd -M -s /bin/false {m} && sudo userdel {m}",
         _SYS + "useradd[4321]: new user: name={m}, UID=1999, GID=1999, home=/home/{m}, shell=/bin/false, from=none"),
    Test("admin_group", "linux", "T1098",
         "G=$(getent group sudo >/dev/null && echo sudo || echo wheel); sudo useradd -M -s /bin/false {m} "
         "&& sudo usermod -aG $G {m}; sudo userdel {m}",
         _SYS + "usermod[4321]: add '{m}' to group 'sudo'"),
    Test("cron_file", "linux", "T1053.003",
         "echo '# detection test' | sudo tee /etc/cron.d/{m} >/dev/null; sleep 120; sudo rm -f /etc/cron.d/{m}", fim=True),
    Test("web_attack", "linux", "T1190",
         "curl -s -o /dev/null \"http://127.0.0.1/{m}?id=1%27%20UNION%20SELECT%201,2,3--%20\"",
         '127.0.0.1 - - [24/Dec/2026:10:00:00 +0000] "GET /{m}?id=1%27%20UNION%20SELECT%201,2,3--%20 HTTP/1.1" 404 153 "-" "curl/8.5.0"'),
    Test("win_guess", "windows", "T1110.001",
         "1..10 | ForEach-Object {{ net use '\\\\127.0.0.1\\IPC$' /user:{m} 'wrong-password' 2>$null }}"),
    Test("win_new_user", "windows", "T1136.001",
         "New-LocalUser -Name {m} -NoPassword -Disabled; Remove-LocalUser -Name {m}"),
    Test("win_service", "windows", "T1543.003",
         "New-Service -Name {m} -BinaryPathName 'C:\\Windows\\System32\\svchost.exe -k {m}' -StartupType Disabled; "
         "sc.exe delete {m}"),
)}


class DetectError(ValueError):
    """The argument is a text key (``dt.err.*``)."""


# ------------------------------------------------------------------ state
async def _load(er: Any) -> list[dict]:
    return list((await er.repo.get_state(STATE) or {}).get("runs") or [])


async def _save(er: Any, runs: list[dict]) -> None:
    await er.repo.put_state(STATE, {"runs": runs[:KEEP]})


def _lock(er: Any) -> asyncio.Lock:
    return _locks.setdefault(er.env.id, asyncio.Lock())


async def start(er: Any, test: str, host: str, by: str, title: str = "", marker: str = "") -> dict:
    """A new run with its own marker; ``test='custom'`` watches for a text the user names."""
    host = host.strip()[:120]
    if test == "custom":
        title, marker = title.strip()[:200], marker.strip()
        if not title or not re.fullmatch(r"[\w.:@/-]{5,80}", marker):
            raise DetectError("dt.err.text")
        command, technique = "", ""
    elif test in TESTS and not host:
        raise DetectError("dt.err.host")
    elif test in TESTS:
        # letters and digits only, starting with a letter: a valid user, file and service name and one search token
        marker, title = "occt" + secrets.token_hex(4), ""
        command, technique = TESTS[test].command.format(m=marker), TESTS[test].technique
    else:
        raise DetectError("dt.err.gone")
    run = {"id": new_id("d"), "test": test, "title": title, "host": host, "marker": marker, "command": command,
           "technique": technique, "status": "waiting", "started_at": now_iso(), "by": by}
    async with _lock(er):
        await _save(er, [run] + await _load(er))
    return run


async def remove(er: Any, rid: str) -> None:
    async with _lock(er):
        await _save(er, [r for r in await _load(er) if r["id"] != rid])


# ------------------------------------------------------------------ look for the marker
def _alert(d: dict) -> dict:
    return {"rule": str(dig(d, S.RULE_ID) or ""), "level": int(dig(d, S.RULE_LEVEL) or 0),
            "desc": str(dig(d, S.RULE_DESC) or "")[:200], "agent": str(dig(d, S.AGENT_NAME) or ""), "at": dig(d, S.TS)}


async def _find(er: Any, run: dict) -> tuple[list[dict], int | None, bool]:
    """(alerts with the marker, alerts of the host since the start, whether all of those were read)."""
    since = {"range": {S.TS: {"gte": iso(_parse(run["started_at"]) - timedelta(minutes=2))}}}
    body = {"size": 50, "sort": [{S.TS: "asc"}]}
    try:
        r = await er.ix.search(er.env.alerts_index, body | {"query": {"bool": {"filter": [
            since, {"query_string": {"query": json.dumps(run["marker"]), "lenient": True}}]}}})
        hits = [h["_source"] for h in r["hits"]["hits"] if run["marker"].lower() in json.dumps(h["_source"]).lower()]
        if hits:
            return [_alert(h) for h in hits], None, True
    except Exception:  # noqa: BLE001 — not every index has default search fields; the host's alerts are read below
        if not run["host"]:
            raise          # nothing else to look at: a failed search must not count as "no alert"
    if not run["host"]:
        return [], None, False
    r = await er.ix.search(er.env.alerts_index, body | {"size": SCAN, "query": {"bool": {"filter": [
        since, {"term": {S.AGENT_NAME: run["host"]}}]}}})
    docs, total = [h["_source"] for h in r["hits"]["hits"]], int(r["hits"]["total"]["value"])
    needle = run["marker"].lower()
    return [_alert(d) for d in docs if needle in json.dumps(d, ensure_ascii=False).lower()], total, len(docs) >= total


async def _why(er: Any, run: dict, host_alerts: int | None) -> dict:
    """The likely reason of a miss: {code, ...}; ``unknown`` when it cannot be told."""
    test = TESTS.get(run["test"])
    if test and test.fim:
        return {"code": "fim"}
    if test and test.sample and er.api:
        try:
            out = (await er.api.logtest(test.sample.format(m=run["marker"]))).get("output") or {}
            rule = out.get("rule") or {}
            level = int(rule.get("level") or 0)
            if level >= RECORDED:
                return {"code": "no_log", "rule": str(rule.get("id") or ""), "level": level}
            return {"code": "no_rule", "rule": str(rule.get("id") or ""), "level": level}
        except Exception:  # noqa: BLE001 — no logtest on 5.x or no permission: say less instead of failing
            pass
    return {"code": "silent"} if host_alerts == 0 else {"code": "unknown"}


async def evaluate(er: Any, run: dict, now: datetime | None = None) -> dict:
    """``run`` with its result: waiting, detected, weak (recorded below the high level), missed or unsure."""
    now = now or datetime.now(UTC)
    hits, host_alerts, complete = await _find(er, run)
    out = {**run, "checked_at": iso(now)}
    if hits:
        top = max(hits, key=lambda h: h["level"])
        first = _parse(hits[0]["at"]) if hits[0]["at"] else now
        return {**out, "status": "detected" if top["level"] >= er.env.high_level else "weak", "alert": top, "alerts": len(hits),
                "minutes": max(0, round((first - _parse(run["started_at"])).total_seconds() / 60)), "why": None}
    if now - _parse(run["started_at"]) < timedelta(minutes=WAIT):
        return out
    if host_alerts is not None and not complete:
        return {**out, "status": "unsure", "why": {"code": "busy", "n": host_alerts}}
    return {**out, "status": "missed", "why": await _why(er, run, host_alerts)}


async def check(er: Any, rid: str) -> dict:
    run = next((r for r in await _load(er) if r["id"] == rid), None)
    if run is None:
        raise DetectError("dt.err.gone")
    done = await evaluate(er, run)
    async with _lock(er):      # other tests may have been added while the indexer was asked
        await _save(er, [done if r["id"] == rid else r for r in await _load(er)])
    return done


# ------------------------------------------------------------------ pages
async def overview(er: Any) -> dict:
    """Runs (newest first), the last result per test and the hosts to choose from."""
    runs = await _load(er)
    last: dict[str, dict] = {}
    for r in runs:
        if r["test"] != "custom" and r["status"] != "waiting":
            last.setdefault(r["test"], r)
    try:
        hosts = sorted({a["name"] for a in await er.api.agents(status="active", limit=500) if a.get("name")}) if er.api else []
    except Exception:  # noqa: BLE001 — the host can be typed
        hosts = []
    return {"runs": runs, "last": last, "tests": list(TESTS.values()), "hosts": hosts, "wait": WAIT}


def open_gaps(runs: list[dict]) -> list[dict]:
    """Misses that still need someone: the newest result per test and host, unless a rule was already asked for."""
    seen: set[tuple[str, str, str]] = set()
    out = []
    for r in runs:
        key = (r["test"], r["title"], r["host"])
        if r["status"] == "waiting" or key in seen:
            continue
        seen.add(key)
        if r["status"] == "missed" and not r.get("request"):
            out.append(r)
    return out


async def ask_for_rule(er: Any, rid: str, title: str, by: str) -> dict:
    """An open request with the facts of the miss; the next AI round works on it."""
    async with _lock(er):
        runs = await _load(er)
        run = next((r for r in runs if r["id"] == rid), None)
        if run is None or run["status"] not in ("missed", "weak"):
            raise DetectError("dt.err.gone")
        test, why = TESTS.get(run["test"]), run.get("why") or {}
        facts = [f"Detection test on host {run['host'] or '?'} at {run['started_at']}: {run['status']}.",
                 f"ATT&CK {run['technique']}." if run["technique"] else "", f"Search text: {run['marker']}.",
                 f"Command: `{run['command']}`" if run["command"] else "",
                 f"Log line: `{test.sample.format(m='<user or path>')}`" if test and test.sample else "",
                 f"Diagnosis: {json.dumps(why)}." if why else "",
                 f"Best alert so far: rule {run['alert']['rule']} level {run['alert']['level']}." if run.get("alert") else "",
                 "Propose a rule (general, not tied to the test's marker), or say which log source has to be collected."]
        doc = await er.repo.add_knowledge("request", title, "\n".join(x for x in facts if x), created_by=by)
        run["request"] = doc["id"]
        await _save(er, runs)
    return doc
