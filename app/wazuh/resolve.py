# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""``wazuh_version: auto``: find each environment's Wazuh major version and bind its schema.

Runs at startup for every ``auto`` environment (concurrently, with a timeout) and again in the connection test.
The answer is kept per environment id in ``schema.RESOLVED``, so a 4.x and a 5.x environment in one installation
each bind their own schema. Index patterns left at a version's default follow the detected version; patterns
written in the configuration are kept. When the version cannot be told the previous binding stays (4.x at first,
as before ``auto`` resolved anything).
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterable
from typing import Any

from .detect import Detection, detect
from .schema import RESOLVED, SCHEMAS, V4
from .v5.adapt import adapt, raw_api, raw_indexer

log = logging.getLogger("wdt")

TIMEOUT = 10.0


def is_auto(env: Any) -> bool:
    return getattr(env, "wazuh_version", None) in ("auto", "", None)


def apply(env: Any, d: Detection) -> None:
    """Bind the detected major version for an ``auto`` environment (no-op for explicit versions)."""
    if not is_auto(env) or d.major not in SCHEMAS:
        return
    RESOLVED[env.id] = d.major
    want = SCHEMAS[d.major]
    defaults = {s.alerts_index for s in SCHEMAS.values()}, {s.vuln_index for s in SCHEMAS.values()}
    if env.alerts_index in defaults[0]:
        env.alerts_index = want.alerts_index
    if env.vuln_index in defaults[1]:
        env.vuln_index = want.vuln_index


async def resolve(env: Any, api: Any, ix: Any, timeout: float = TIMEOUT) -> Detection:
    # detect against the 4.x default too, so an environment already switched to 5.x can be told it went back
    pattern = V4.alerts_index if env.alerts_index in {s.alerts_index for s in SCHEMAS.values()} else env.alerts_index
    d = await asyncio.wait_for(detect(api, ix, pattern), timeout)
    apply(env, d)
    return d


async def resolve_all(runtimes: Iterable[Any], timeout: float = TIMEOUT) -> None:
    """Resolve every ``auto`` environment; a failure leaves that environment on its current binding."""
    todo = [rt for rt in runtimes if is_auto(rt.env)]

    async def one(rt: Any) -> None:
        try:
            d = await resolve(rt.env, raw_api(rt.api), raw_indexer(rt.ix), timeout)
            adapt(rt)
        except Exception as e:  # noqa: BLE001 - an unreachable server must not stop the start
            log.warning("wazuh_version auto: %s: could not detect the version (%s); keeping 4.x", rt.env.id, e)
            return
        log.info("wazuh_version auto: %s: %s", rt.env.id,
                 f"Wazuh {d.major}.x from the {d.source}" if d.major else "unknown, keeping 4.x")

    await asyncio.gather(*(one(rt) for rt in todo))
