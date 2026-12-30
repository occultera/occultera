# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Personal MCP tokens: every signed-in user creates their own on the "MCP access" page, no server change needed.

* A token is shown once; only its SHA-256 is stored (``settings`` index of the first reachable environment, one
  document for the installation, like the telemetry id). Tokens are 256-bit random values, so a fast hash is
  enough; lookups compare digests in constant time.
* Scope follows the creator: a viewer gets ``read`` (read-only tools); an admin chooses ``read`` or ``write``
  (also ``start_review``, ``submit_review``, ``propose_knowledge``). The environments are the creator's
  (``VIEWER_ENVS`` for a viewer) within ``MCP_ENVS``.
* A token never outlives its owner's rights: the environments are cut to what the role may see *now*
  (``ADMIN_ENVS`` / ``VIEWER_ENVS``), and behind SSO the role itself is the one the proxy last reported for the
  owner (:func:`seen`): a former admin's token stops writing, the token of a user without a role stops working.
  Somebody who left never comes back to report it, so ``MCP_SSO_RECHECK_DAYS=30`` pauses a token until its owner
  opens Occultera again (default 0 = off: an unattended client would stop).
* Expiry 30 / 90 / 365 days or none; revoke from the page (own tokens; an admin also anyone's). Last use is kept.
* The operator tokens of ``MCP_TOKEN`` / ``MCP_TOKENS`` keep working unchanged. ``MCP_USER_TOKENS=false`` turns
  personal tokens off; the public demo never offers them.

Several replicas share the document; each re-reads it at most every ``CACHE_SECONDS`` (a revoke reaches every
replica within that time) and on every change it makes itself. Only ``create`` and ``revoke`` write the token
list, under a lock and right after a fresh read; the last use goes to a separate document, so recording a use can
never write back a list that a revoke has just changed.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from . import authz

log = logging.getLogger("wdt")

DOC = "_mcp_tokens"
USED_DOC = "_mcp_tokens_used"           # {token id: last use}; never written together with the token list
OWNERS_DOC = "_mcp_token_owners"        # SSO only: {user: {"role": last role or "none", "at": last visit}}
PREFIX = "occ_"
EXPIRY_DAYS = (30, 90, 365, 0)          # 0 = never
MAX_PER_OWNER = 10
MAX_TOTAL = 200
CACHE_SECONDS = 30
SEEN_EVERY = 6 * 3600                   # seconds between writes of an owner's visit (a role change: at once)
LAST_USED_EVERY = 300                   # seconds between last-use writes per token
_NAME = re.compile(r"^[\w .@-]{1,40}$")

_cache: dict[str, Any] = {"at": 0.0, "tokens": None}
_owners_cache: dict[str, Any] = {"at": 0.0, "owners": None}
_used: dict[str, float] = {}
_lock = asyncio.Lock()                  # create / revoke in this process
_used_lock = asyncio.Lock()
_owners_lock = asyncio.Lock()


def enabled(env=os.environ) -> bool:
    from .web.common import public_demo_enabled
    if public_demo_enabled(env):
        return False
    return env.get("MCP_USER_TOKENS", "true").strip().lower() not in ("0", "false", "no", "off")


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _store(rt: Any):
    for er in getattr(rt, "envs", {}).values():
        if getattr(er, "store", None) is not None:
            return er.store
    raise RuntimeError("no environment store to keep MCP tokens in")


async def _load(rt: Any, fresh: bool = False) -> list[dict]:
    if not fresh and _cache["tokens"] is not None and time.monotonic() - _cache["at"] < CACHE_SECONDS:
        return list(_cache["tokens"])
    d = await _store(rt).get("settings", DOC)
    toks = list((d or {}).get("tokens") or [])
    _cache.update(at=time.monotonic(), tokens=toks)
    return list(toks)


async def _save(rt: Any, toks: list[dict]) -> None:
    await _store(rt).put("settings", DOC, {"id": DOC, "env": "__meta__", "kind": "mcp_tokens", "status": "closed",
                                           "title": "mcp tokens", "tokens": toks})
    _cache.update(at=time.monotonic(), tokens=list(toks))


def _expired(t: dict, now: datetime) -> bool:
    exp = t.get("expires_at")
    return bool(exp) and datetime.fromisoformat(str(exp).replace("Z", "+00:00")) <= now


def public(t: dict) -> dict:
    """What the page shows: never the digest."""
    return {k: t.get(k) for k in ("id", "name", "owner", "role", "scope", "envs", "created_at", "expires_at",
                                  "last_used_at", "hint")} | {"expired": _expired(t, _now())}


def owner_key(actor: str, role: str | None) -> str:
    """Password mode has one shared login per role, so the owner is the login and its role (``ui · admin``);
    with SSO it is the user."""
    return f"{actor} · {role or '?'}"


async def _last_used(rt: Any) -> dict[str, str]:
    try:
        d = await _store(rt).get("settings", USED_DOC)
    except Exception:  # noqa: BLE001
        return {}
    return dict((d or {}).get("used") or {})


async def list_for(rt: Any, owner: str, admin: bool) -> list[dict]:
    toks = await _load(rt, fresh=True)
    used = await _last_used(rt)
    return [public({**t, "last_used_at": used.get(str(t.get("id"))) or t.get("last_used_at")})
            for t in toks if admin or t.get("owner") == owner]


async def create(rt: Any, *, name: str, owner: str, role: str, scope: str, days: int,
                 envs: list[str]) -> tuple[str, dict]:
    """Returns ``(token, public record)``; the token itself is never stored."""
    name = (name or "").strip()
    if not _NAME.match(name):
        raise ValueError("name: 1-40 letters, digits, space, . @ _ -")
    if days not in EXPIRY_DAYS:
        raise ValueError(f"expiry must be one of {EXPIRY_DAYS} days (0 = never)")
    if scope not in ("read", "write"):
        raise ValueError("scope must be read or write")
    if scope == "write" and role != "admin":
        raise PermissionError("only an admin can create a token that writes")
    if not envs:
        raise PermissionError("no environment is open to MCP for this user (MCP_ENVS / VIEWER_ENVS)")
    async with _lock:
        return await _create_locked(rt, name, owner, role, scope, days, envs)


async def _create_locked(rt: Any, name: str, owner: str, role: str, scope: str, days: int,
                         envs: list[str]) -> tuple[str, dict]:
    toks = await _load(rt, fresh=True)
    now = _now()
    toks = [t for t in toks if not _expired(t, now - timedelta(days=30))]     # forget long-expired ones
    if sum(1 for t in toks if t.get("owner") == owner and not _expired(t, now)) >= MAX_PER_OWNER:
        raise ValueError(f"at most {MAX_PER_OWNER} active tokens per user: revoke one first")
    if len(toks) >= MAX_TOTAL:
        raise ValueError(f"at most {MAX_TOTAL} tokens in this installation")
    token = PREFIX + secrets.token_urlsafe(32)
    rec = {"id": secrets.token_hex(4), "name": name, "owner": owner, "role": role, "scope": scope,
           "envs": sorted(envs), "created_at": _iso(now), "expires_at": _iso(now + timedelta(days=days)) if days else None,
           "last_used_at": None, "hint": token[:8] + "…" + token[-4:], "sha256": digest(token)}
    await _save(rt, [*toks, rec])
    return token, public(rec)


async def revoke(rt: Any, tid: str, owner: str, admin: bool) -> dict:
    async with _lock:
        toks = await _load(rt, fresh=True)
        hit = next((t for t in toks if t.get("id") == tid), None)
        if hit is None:
            raise KeyError(tid)
        if not admin and hit.get("owner") != owner:
            raise PermissionError("not your token")
        await _save(rt, [t for t in toks if t.get("id") != tid])
    return public(hit)


def _sso_actor(t: dict) -> str | None:
    """The SSO user behind a token, or None (password mode, shared logins)."""
    from .web.common import AUTH_DISABLED
    actor = str(t.get("owner") or "").rsplit(" · ", 1)[0]
    return actor if AUTH_DISABLED and actor not in ("", "ui", "proxy-user") else None


def recheck_days(env=os.environ) -> int:
    try:
        return max(0, int(env.get("MCP_SSO_RECHECK_DAYS") or 0))
    except ValueError:
        log.warning("MCP_SSO_RECHECK_DAYS is not a number; using 0 (off)")
        return 0


async def _owners(rt: Any, fresh: bool = False) -> dict[str, dict]:
    if fresh or _owners_cache["owners"] is None or time.monotonic() - _owners_cache["at"] >= CACHE_SECONDS:
        d = await _store(rt).get("settings", OWNERS_DOC)
        _owners_cache.update(at=time.monotonic(), owners=dict((d or {}).get("owners") or {}))
    return dict(_owners_cache["owners"])


async def seen(rt: Any, actor: str | None, role: str | None) -> None:
    """An SSO user opened Occultera with this role (None = no role granted). Called for every authenticated request,
    written only for owners of tokens, when the role changed or the last visit is older than ``SEEN_EVERY``."""
    if not actor or not enabled():
        return
    now, have = _now(), role or "none"

    def known(o: dict | None) -> bool:
        return o is not None and o.get("role") == have and not _older(o.get("at"), now - timedelta(seconds=SEEN_EVERY))
    try:
        if known((await _owners(rt)).get(actor)):
            return
        if not any(_sso_actor(t) == actor for t in await _load(rt)):
            return
        async with _owners_lock:
            owners = dict(await _owners(rt, fresh=True))
            live = {_sso_actor(t) for t in await _load(rt)}
            owners = {k: v for k, v in owners.items() if k in live}
            owners[actor] = {"role": have, "at": _iso(now)}
            _owners_cache.update(at=time.monotonic(), owners=owners)    # holds here even if the write fails
            await _store(rt).put("settings", OWNERS_DOC, {"id": OWNERS_DOC, "env": "__meta__", "kind": "mcp_token_owners",
                                                          "status": "closed", "title": "mcp token owners",
                                                          "owners": owners})
    except Exception as e:  # noqa: BLE001 - a page must open while the indexer is down
        log.warning("mcp: the role of a token owner could not be stored: %s", type(e).__name__)
        _owners_cache.update(at=time.monotonic(), owners=_owners_cache["owners"] or {})      # next try later


def _older(ts: Any, limit: datetime) -> bool:
    return not ts or datetime.fromisoformat(str(ts).replace("Z", "+00:00")) < limit


def effective(t: dict, owner: dict | None, sso: bool, days: int = 0) -> dict | None:
    """The token with the rights its owner has now (never more than it was created with); None = refused."""
    role = str(t.get("role") or authz.VIEWER)
    if sso:
        now_role = (owner or {}).get("role") or role
        if now_role not in authz.ROLES:
            return None
        if days and _older((owner or {}).get("at") or t.get("created_at"), _now() - timedelta(days=days)):
            return None
        if now_role == authz.VIEWER:
            role = authz.VIEWER
    mine = authz.env_scope(role)
    return {**t, "role": role, "scope": t.get("scope") if role == authz.ADMIN else "read",
            "envs": [e for e in t.get("envs") or [] if mine is None or e in mine]}


async def lookup(rt: Any, given: str) -> dict | None:
    """The active token record for a bearer value, else None (also when personal tokens are off)."""
    if not given.startswith(PREFIX) or not enabled():
        return None
    try:
        toks = await _load(rt)
    except Exception:  # noqa: BLE001 - indexer down: personal tokens cannot be checked, operator tokens still work
        log.warning("mcp: personal tokens cannot be read (indexer unreachable)")
        return None
    want, found = digest(given).encode(), None
    for t in toks:
        if hmac.compare_digest(want, str(t.get("sha256", "")).encode()):
            found = t
    if found is None or _expired(found, _now()):
        return None
    sso = _sso_actor(found)
    try:
        owner = (await _owners(rt)).get(sso) if sso else None
    except Exception:  # noqa: BLE001 - the owner's role is unknown: refuse, like an unreadable token list
        log.warning("mcp: token owners cannot be read (indexer unreachable)")
        return None
    now = effective(found, owner, bool(sso), recheck_days())
    if now is None:
        log.info("mcp: token %s refused: its owner has no role now or has not signed in lately", found.get("id"))
        return None
    await _touch(rt, found)
    return now


async def _touch(rt: Any, t: dict) -> None:
    """Record the last use in its own document, at most every LAST_USED_EVERY seconds per token (best effort;
    a lost update only loses a timestamp, never a token or a revoke)."""
    tid = str(t.get("id"))
    # never compare with 0: monotonic() counts from boot, so on a host up for less than LAST_USED_EVERY the first
    # use would be skipped (seen on fresh CI runners)
    if tid in _used and time.monotonic() - _used[tid] < LAST_USED_EVERY:
        return
    _used[tid] = time.monotonic()
    try:
        async with _used_lock:
            used = await _last_used(rt)
            live = {str(x.get("id")) for x in await _load(rt)}
            used = {k: v for k, v in used.items() if k in live}
            used[tid] = _iso(_now()) or ""
            await _store(rt).put("settings", USED_DOC, {"id": USED_DOC, "env": "__meta__", "kind": "mcp_tokens_used",
                                                        "status": "closed", "title": "mcp token use", "used": used})
    except Exception:  # noqa: BLE001
        pass


def reset_cache() -> None:
    _cache.update(at=0.0, tokens=None)
    _owners_cache.update(at=0.0, owners=None)
    _used.clear()
