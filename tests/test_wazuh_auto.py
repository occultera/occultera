# SPDX-License-Identifier: AGPL-3.0-only
"""wazuh_version: auto resolves per environment: a 4.x and a 5.x environment in one installation."""
import asyncio
from types import SimpleNamespace

import pytest

from app.wazuh import schema as W
from app.wazuh.resolve import resolve, resolve_all
from app.wazuh.v5.schema import V5


@pytest.fixture(autouse=True)
def _clean():
    W.RESOLVED.clear()
    yield
    W.RESOLVED.clear()


def _env(eid, **kw):
    from app.config.core import Environment
    return Environment(id=eid, name=eid, indexer={"url": "https://i:9200"}, **kw)


class Api:
    def __init__(self, version):
        self.version = version

    async def info(self):
        if self.version is None:
            raise ConnectionError("down")
        return {"api_version": self.version}


class Ix:
    def __init__(self, counts=None):
        self.counts = counts or {}

    async def count(self, pattern, query):
        return self.counts.get(pattern, 0)


def _rt(env, api, ix=None):
    return SimpleNamespace(env=env, api=api, ix=ix or Ix())


async def test_two_auto_environments_bind_their_own_schema():
    a, b = _env("lab4"), _env("lab5")
    await resolve_all([_rt(a, Api("v4.14.8")), _rt(b, Api("5.0.0"))])
    assert W.schema_for(a) is W.V4 and W.schema_for(b) is V5
    assert (a.alerts_index, a.vuln_index) == (W.V4.alerts_index, W.V4.vuln_index)
    assert (b.alerts_index, b.vuln_index) == (V5.alerts_index, V5.vuln_index)

    async def level(env):
        W.bind(env)
        await asyncio.sleep(0)
        return W.S.RULE_LEVEL

    assert await asyncio.gather(level(a), level(b)) == ["rule.level", "wazuh.rule.level"]


async def test_auto_without_an_answer_stays_on_4x():
    e = _env("down")
    await resolve_all([_rt(e, Api(None))])                   # API down, no documents anywhere
    assert W.schema_for(e) is W.V4 and e.alerts_index == W.V4.alerts_index
    assert "down" not in W.RESOLVED


async def test_auto_uses_the_indices_when_there_is_no_api():
    e = _env("noapi")
    await resolve_all([_rt(e, None, Ix({V5.alerts_index: 83}))])
    assert W.schema_for(e) is V5 and e.alerts_index == V5.alerts_index


async def test_unreachable_server_does_not_stop_the_start():
    class Slow(Api):
        async def info(self):
            await asyncio.sleep(5)

    class SlowIx(Ix):
        async def count(self, pattern, query):
            await asyncio.sleep(5)

    e = _env("slow")
    await resolve_all([_rt(e, Slow("5.0.0"), SlowIx())], timeout=0.05)
    assert W.schema_for(e) is W.V4


async def test_explicit_patterns_are_kept_and_explicit_versions_are_not_touched():
    e = _env("custom", alerts_index="my-alerts-*")
    await resolve(e, Api("5.0.0"), Ix())
    assert W.schema_for(e) is V5 and e.alerts_index == "my-alerts-*" and e.vuln_index == V5.vuln_index
    four = _env("pinned", wazuh_version="4")
    await resolve_all([_rt(four, Api("5.0.0"))])
    assert W.schema_for(four) is W.V4 and four.alerts_index == W.V4.alerts_index


async def test_an_upgrade_or_downgrade_is_followed():
    e = _env("moving")
    await resolve(e, Api("4.14.8"), Ix())
    assert W.schema_for(e) is W.V4
    await resolve(e, Api("5.0.0"), Ix())
    assert W.schema_for(e) is V5 and e.alerts_index == V5.alerts_index
    await resolve(e, None, Ix({W.V4.alerts_index: 10}))      # back on 4.x, told by the 4.x indices
    assert W.schema_for(e) is W.V4 and e.alerts_index == W.V4.alerts_index
