"""Detection test (app/detect.py): the marker decides, a failed search is never a miss, and a gap says why."""
from datetime import UTC, datetime, timedelta

import pytest

from app import detect
from app.i18n import t
from app.wazuh.schema import bind

from .test_impact import _rt


def later():
    return datetime.now(UTC) + timedelta(minutes=detect.WAIT + 1)


def alert(marker, rule="5710", level=5, host="web01"):
    return {"timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "agent": {"name": host, "id": "001"},
            "rule": {"id": rule, "level": level, "description": "x"}, "full_log": f"Invalid user {marker} from 127.0.0.1"}


class Ix:
    """Text search fails (as on an index without default fields) unless ``text``; the host's alerts are readable."""
    def __init__(self, docs, text=False, total=None):
        self.docs, self.text, self.total = docs, text, total

    async def search(self, index, body):
        filt = body["query"]["bool"]["filter"]
        if "query_string" in filt[1] and not self.text:
            raise RuntimeError("field expansion matches too many fields")
        return {"hits": {"total": {"value": self.total or len(self.docs)}, "hits": [{"_source": d} for d in self.docs]}}


class Api:
    def __init__(self, rule):
        self.rule = rule

    async def logtest(self, event, *a, **kw):
        assert "occt" in event
        return {"output": {"rule": self.rule}}


@pytest.fixture
async def er():
    er = (await _rt()).envs["demo"]
    await er.repo.put_state(detect.STATE, {"runs": []})
    return er


@pytest.mark.parametrize("text", [True, False])
async def test_found_by_marker(er, text):
    bind(er.env)                                        # as rt.get() does for every request
    run = await detect.start(er, "ssh_guess", "web01", "me")
    assert run["marker"] in run["command"] and run["status"] == "waiting"
    er.ix = Ix([alert("someone-else")], text)
    assert (await detect.check(er, run["id"]))["status"] == "waiting"
    er.ix = Ix([alert("other", level=15), alert(run["marker"], level=5), alert(run["marker"], "5712", 10)], text)
    r = await detect.check(er, run["id"])
    assert (r["status"], r["alert"]["rule"], r["alerts"]) == ("detected", "5712", 2)
    er.ix = Ix([alert(run["marker"], level=5)], text)
    assert (await detect.check(er, run["id"]))["status"] == "weak"


async def test_a_miss_says_why(er):
    run = await detect.start(er, "new_user", "web01", "me")
    er.ix = Ix([alert("x")])
    er.api = Api({"id": "5902", "level": 8})
    assert (await detect.evaluate(er, run, later()))["why"] == {"code": "no_log", "rule": "5902", "level": 8}
    er.api = Api({})
    assert (await detect.evaluate(er, run, later()))["why"]["code"] == "no_rule"
    er.api, er.ix = None, Ix([])
    assert (await detect.evaluate(er, run, later()))["why"]["code"] == "silent"
    er.ix = Ix([alert("x")], total=5000)
    r = await detect.evaluate(er, run, later())
    assert r["status"] == "unsure" and r["why"]["n"] == 5000


async def test_failed_search_is_not_a_miss(er):
    run = await detect.start(er, "custom", "", "me", "F-07", "10.1.2.3")
    er.ix = Ix([])
    with pytest.raises(RuntimeError):
        await detect.evaluate(er, run, later())


async def test_gap_until_a_rule_is_asked_for(er):
    run = await detect.start(er, "cron_file", "web01", "me")
    missed = {**run, "status": "missed", "why": {"code": "fim"}}
    await er.repo.put_state(detect.STATE, {"runs": [missed, {**missed, "id": "old"}]})
    runs = (await detect.overview(er))["runs"]
    assert [r["id"] for r in detect.open_gaps(runs)] == [run["id"]]            # the newest one only
    doc = await detect.ask_for_rule(er, run["id"], "gap", "me")
    assert doc["kind"] == "request" and "T1053.003" in doc["body"]
    assert detect.open_gaps((await detect.overview(er))["runs"]) == []
    # solved later: the newest result counts
    assert detect.open_gaps([{**missed, "id": "n", "status": "detected"}, missed]) == []


async def test_bad_input(er):
    for args in (("nope", "h"), ("ssh_guess", ""), ("custom", "h")):
        with pytest.raises(detect.DetectError):
            await detect.start(er, *args, "me")
    with pytest.raises(detect.DetectError):
        await detect.start(er, "custom", "h", "me", "t", 'x" OR *')


def test_commands_undo_themselves_and_every_text_exists():
    for x in detect.TESTS.values():
        cmd = x.command.format(m="occt12ab34cd")
        assert cmd.count("occt12ab34cd") >= 1 and "{" not in cmd.replace("{ net", "")
        if any(w in cmd for w in ("useradd", "tee ", "New-LocalUser", "New-Service")):
            assert any(w in cmd for w in ("userdel", "rm -f", "Remove-LocalUser", "sc.exe delete")), x.id
        for lang in ("en", "tr", "de", "es", "fr"):
            assert t(lang, f"dt.t.{x.id}") != f"dt.t.{x.id}" and t(lang, f"dt.d.{x.id}") != f"dt.d.{x.id}"
