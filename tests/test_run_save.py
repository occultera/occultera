# SPDX-License-Identifier: AGPL-3.0-only
"""A run survives a slow indexer; a run that cannot be stored is reported."""
import pytest

from app import review, store
from app.config import load_settings
from app.errors import classify
from app.notify import NotifyCfg
from app.runtime import Runtime
from app.store import MemoryStore, Repo
from app.wazuh.indexer import IndexerError

TIMEOUT = "indexer query timed out after 30s (https://ix:9200)"


class Flaky(MemoryStore):
    def __init__(self, errors):
        super().__init__()
        self.errors, self.puts = list(errors), 0

    async def put(self, kind, doc_id, doc):
        if kind == "runs":
            self.puts += 1
            if self.errors:
                raise IndexerError(self.errors.pop(0))
        await super().put(kind, doc_id, doc)


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(store, "RETRY_DELAYS", (0.0, 0.0))


async def test_a_transient_failure_is_retried():
    s = Flaky([TIMEOUT, "indexer 503 PUT /x-runs/_doc/a: unavailable"])
    await Repo(s, "e").save_run({"run_id": "a", "env": "e"})
    assert s.puts == 3 and (await s.get("runs", "a"))["run_id"] == "a"


@pytest.mark.parametrize("errors,puts", [
    ([TIMEOUT] * 5, 3), (["indexer authorization error 403 /x: no"], 1), (["indexer 400 PUT /x: mapping"], 1)])
async def test_other_failures_and_the_last_try_raise(errors, puts):
    s = Flaky(errors)
    with pytest.raises(IndexerError):
        await Repo(s, "e").save_run({"run_id": "a", "env": "e"})
    assert s.puts == puts


@pytest.mark.parametrize("failures,sent", [(1, 0), (99, 1)])
async def test_a_scheduled_round(monkeypatch, failures, sent):
    rt = Runtime(load_settings("config/demo.yaml"), demo=True)
    eid = next(iter(rt.envs))
    e = rt.envs[eid]
    s = Flaky([TIMEOUT] * failures)
    e.store, e.repo = s, Repo(s, eid)
    e.env.notify = NotifyCfg(enabled=True, on_run_error=True, ntfy={"topic": "https://n.test/x"})
    msgs = []

    async def notify(cfg, msg, transport=None):
        msgs.append(str(msg))
        return {}
    monkeypatch.setattr(review, "notify_send", notify)
    run_id = await rt.start_run(eid, trigger="schedule")
    for task in list(rt._tasks):
        await task
    assert e.current_run is None
    errors = [m for m in msgs if "timed out" in m]
    assert len(errors) == sent
    if not sent:
        assert (await e.repo.get_run(run_id))["status"] == "done"


def test_gateway_errors_are_unreachable():
    assert classify(IndexerError("indexer 503 POST /x/_search: all shards failed")) == "unreachable"
    assert classify(IndexerError("indexer 500 POST /x/_search: boom")) == "internal"
