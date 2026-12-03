# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""A deployment lock shared by every Occultera process that writes to the same target.

``EnvRuntime.deploy_lock`` (an ``asyncio.Lock``) only serialises one process and one environment. Two replicas,
or two environments that point at the same Wazuh 5 indexer (one Content Manager) or the same 4.x manager, would
otherwise deploy at the same time: a promote or a rule-file write of one could carry or undo the other's change.

The lock is a document created with ``op_type=create`` in the shared settings index (atomic in the cluster), keyed
by the deployment *target*, with an expiry so a crashed process does not block deployments forever.
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

log = logging.getLogger("wdt")
KIND = "settings"
TTL_MINUTES = 30          # longer than any deployment (manager restart + verification + rollback)


class DeployLockBusy(RuntimeError):
    pass


def lock_id(target: str) -> str:
    return "_deploy_lock_" + hashlib.sha256(target.encode()).hexdigest()[:20]


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


async def acquire(store, target: str, env: str, kid: str, actor: str, ttl: int = TTL_MINUTES) -> str:
    """Returns a holder token; raises ``DeployLockBusy`` when another deployment holds the target."""
    did, now = lock_id(target), datetime.now(UTC)
    holder = uuid.uuid4().hex
    doc = {"id": did, "env": "__meta__", "kind": "deploy_lock", "status": "closed", "holder": holder,
           "lock_env": env, "draft": kid, "by": actor, "at": _iso(now), "expires": _iso(now + timedelta(minutes=ttl))}
    for _ in range(2):
        if await store.create(KIND, did, doc):
            return holder
        cur = await store.get(KIND, did)
        if cur and str(cur.get("expires") or "") > _iso(now):
            raise DeployLockBusy(f"another deployment to the same target is in progress (environment "
                                 f"{cur.get('lock_env')}, draft {cur.get('draft')}, by {cur.get('by')}, since "
                                 f"{cur.get('at')}) — try again when it has finished")
        log.warning("deploy lock %s expired (held by %s since %s): taking it over", did,
                    (cur or {}).get("by"), (cur or {}).get("at"))
        await store.delete(KIND, did)
    raise DeployLockBusy("another deployment to the same target took the lock just now — try again")


async def release(store, target: str, holder: str) -> None:
    did = lock_id(target)
    cur = await store.get(KIND, did)
    if cur and cur.get("holder") == holder:   # never remove a lock someone else took over after an expiry
        await store.delete(KIND, did)


@asynccontextmanager
async def held(store, target: str, env: str, kid: str, actor: str) -> AsyncIterator[None]:
    holder = await acquire(store, target, env, kid, actor)
    try:
        yield
    finally:
        try:
            await release(store, target, holder)
        except Exception as e:  # noqa: BLE001 - the lock expires on its own; the deployment result stands
            log.error("deploy lock for %s could not be released (it expires in %d min): %s", target, TTL_MINUTES, e)
