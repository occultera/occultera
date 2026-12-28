# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Is there a newer Occultera? Read from a static file; shown to administrators with its release notes.

Checked right after the start, once a day, and when an administrator signs in or opens Today or About and the last
try is older than ``STALE_S``. A failed check is tried again after 15 minutes, then less and less often.

The request is a plain GET of ``https://occultera.dev/releases.json``: no installation id, no version, no other data.
``UPDATE_CHECK=off`` switches it off, and so does ``TELEMETRY=off`` unless UPDATE_CHECK is set. Nothing is downloaded
or installed. The file is untrusted input: versions and dates are matched, texts are cut and rendered without HTML.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from typing import Any

import httpx

from . import __version__
from .i18n import t
from .notify import plain_message
from .notify import send as notify_send
from .store import now_iso

log = logging.getLogger("wdt.updates")
URL = "https://occultera.dev/releases.json"
EVERY_S = 24 * 3600
FIRST_S = 5
RETRY_S = 15 * 60
STALE_S = 10 * 60
PAGE_WAIT_S = 2.0                        # a page waits this long for a check, then goes on without it
MAX_BYTES = 256 * 1024
MAX_RELEASES = 10
_VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def enabled(env: Any = os.environ) -> bool:
    from .telemetry import level
    from .web.common import public_demo_enabled
    if public_demo_enabled(env):
        return False
    v = env.get("UPDATE_CHECK", "").strip().lower()
    if v:
        return v in ("1", "true", "yes", "on")
    return level(env) != "off"


def key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def newer(data: Any, current: str = __version__) -> list[dict]:
    """The releases after ``current``, newest first; entries that do not look like a release are left out."""
    rows = data.get("releases") if isinstance(data, dict) else None
    out = []
    for r in rows if isinstance(rows, list) else []:
        v = r.get("version") if isinstance(r, dict) else None
        if not isinstance(v, str) or not _VERSION.fullmatch(v) or key(v) <= key(current):
            continue
        d = str(r.get("date") or "")
        out.append({"version": v, "date": d if _DATE.fullmatch(d) else "",
                    "summary": str(r.get("summary") or "")[:600], "notes": str(r.get("notes") or "")[:20_000]})
    return sorted(out, key=lambda r: key(r["version"]), reverse=True)[:MAX_RELEASES]


class UpdateCheck:
    def __init__(self, rt: Any, url: str | None = None, transport: Any = None):
        self.rt = rt
        self.url = url or os.environ.get("UPDATE_URL") or URL
        self.transport = transport
        self.releases: list[dict] = []
        self._task: asyncio.Task | None = None
        self.checked_at = ""                    # the last check that worked
        self.tried_at = ""
        self.error = ""                         # why the last try failed; empty when it worked
        self._tried: float | None = None
        self._page: asyncio.Task | None = None

    def active(self) -> bool:
        return not self.rt.demo and enabled()

    def start(self) -> None:
        if self._task or not self.active():
            return
        self._task = asyncio.create_task(self._loop())
        log.info("update check: at the start, daily and at sign-in from %s (UPDATE_CHECK=off switches it off)", self.url)

    async def close(self) -> None:
        for task in (self._task, self._page):
            if task:
                task.cancel()
        self._task = self._page = None

    async def _loop(self) -> None:
        await asyncio.sleep(FIRST_S)
        failed = 0
        while True:
            failed = 0 if await self.attempt() else failed + 1
            await asyncio.sleep(min(RETRY_S * 2 ** min(failed - 1, 10), EVERY_S) if failed else EVERY_S)

    async def attempt(self) -> bool:
        """One check that never raises: offline or blocked egress is normal, but it leaves a line in the log."""
        before = self.error
        try:
            await self.check()
        except Exception as e:  # noqa: BLE001
            if self.error != before:                            # once per reason, not every retry
                log.warning("update check failed: %s (tried again later)", type(e).__name__)
            return False
        return True

    def expire(self) -> None:
        """The next page view checks again (an administrator has just signed in)."""
        self._tried = None

    async def refresh(self, max_age: float = STALE_S, wait: float = PAGE_WAIT_S) -> None:
        """Check when the last try is older than ``max_age``; the page waits at most ``wait`` seconds for it."""
        if not self.active():
            return
        if not (self._page and not self._page.done()):
            if self._tried is not None and time.monotonic() - self._tried < max_age:
                return
            self._tried = time.monotonic()
            self._page = asyncio.create_task(self.attempt())
        await asyncio.wait({self._page}, timeout=wait)

    async def check(self) -> list[dict]:
        self._tried, self.tried_at = time.monotonic(), now_iso()
        try:
            self.releases = newer(json.loads(await self._read()))
        except Exception as e:
            self.error = type(e).__name__
            raise
        self.checked_at, self.error = self.tried_at, ""
        if self.releases:
            try:
                await self.announce()
            except Exception as e:  # noqa: BLE001 - the badge does not depend on the message
                log.warning("update notice could not be sent: %s", type(e).__name__)
        return self.releases

    async def _read(self) -> bytes:
        async with httpx.AsyncClient(timeout=10, transport=self.transport) as c:
            async with c.stream("GET", self.url, headers={"User-Agent": "occultera"}) as r:
                r.raise_for_status()
                body = b""
                async for part in r.aiter_bytes():
                    body += part
                    if len(body) > MAX_BYTES:
                        raise ValueError("release list too large")
        return body

    async def announce(self) -> bool:
        """One message per version and installation, on the channels of the first environment that has any."""
        latest = self.releases[0]["version"]
        for er in self.rt.envs.values():
            cfg = self.rt.settings.notify_for(er.env)
            if not (cfg.enabled and cfg.channels and cfg.on_update):
                continue
            mark = f"_update_{latest}"
            if not await er.store.create("settings", mark, {"id": mark, "env": "__meta__", "kind": "update_notice",
                                                            "status": "closed", "title": latest}):
                return False                                    # already told, before a restart or by another pod
            lang = self.rt.lang(er.env)
            lines = [t(lang, "upd.current", v=__version__)]
            lines += [f"{r['version']}: {r['summary'][:300]}".rstrip(": ") for r in self.releases[:3]]
            link = f"{cfg.ui_url.rstrip('/')}/about#update" if cfg.ui_url else "https://occultera.dev/changelog/"
            await notify_send(cfg, plain_message(t(lang, "upd.title", v=latest), lines, link),
                              transport=self.rt.notify_transport)
            log.info("Occultera %s is available (running %s): notified", latest, __version__)
            return True
        return False
