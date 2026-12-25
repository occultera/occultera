# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Runtime: settings, per-environment containers and the mixin composition.

The behaviour lives in focused mixins so each file stays reviewable:

- ``runs.py`` — start/guard a run, pick the window, collect, call the model, save
- ``review.py`` — recommendation inbox, run/rule/liveness notifications
- ``ruledeploy.py`` — rule analysis, deploy/rollback, live verification, promotion
- ``incident_ops.py`` — monthly audit report and incident records
- ``diagnostics.py`` — the connection test
- ``knowledgeio.py`` — seed import and knowledge import/export
- ``scheduler.py`` — scheduler loop, retention tick, shutdown
- ``watch.py`` — rule-based alerts between AI rounds (no model), verdict hand-over
- ``admin.py`` — settings document, storage safety (lost indices, retention policies)
- ``backup.py`` — encrypted export/import, S3
- ``dojo.py`` — open vulnerabilities to DefectDojo

``Runtime`` itself only builds the environments and keeps the shared caches; existing imports
(``normalize_report``, ``_compact``, ``demo_enabled``, ``build_sources``) are re-exported here.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import UTC
from typing import Any
from zoneinfo import ZoneInfo

from .admin import AdminMixin
from .backup import BackupMixin
from .config import Environment, LLMConfig, Settings
from .diagnostics import DiagnosticsMixin
from .dojo import DojoMixin
from .external import ExternalMixin
from .incident_ops import IncidentMixin
from .jobs import Jobs
from .knowledgeio import KnowledgeIOMixin
from .llm.base import make_llm
from .reporting import _compact, _fmt_local, _neg_ts, flags_only_report, normalize_report
from .reporting import demo_enabled as demo_enabled
from .review import ReviewMixin
from .ruledeploy import RuleDeployMixin
from .ruledrift import RuleDriftMixin
from .ruleexception import RuleExceptionMixin
from .runs import RunMixin
from .scheduler import SchedulerMixin
from .services import EnvRuntime
from .services import build_sources as build_sources
from .store import IndexStore, MemoryStore
from .watch import WatchMixin
from .wazuh.api import WazuhAPI
from .wazuh.indexer import Indexer
from .wazuh.schema import bind as bind_schema
from .wazuh.v5.adapt import adapt as adapt_clients
from .weekly import WeeklyMixin

log = logging.getLogger("wdt")

__all__ = ["Runtime", "EnvRuntime", "build_sources", "demo_enabled", "normalize_report", "_compact",
           "_fmt_local", "_neg_ts", "flags_only_report", "UTC"]


class Runtime(KnowledgeIOMixin, RunMixin, ExternalMixin, ReviewMixin, RuleDeployMixin, RuleExceptionMixin, RuleDriftMixin, IncidentMixin, DiagnosticsMixin,
              WatchMixin, AdminMixin, BackupMixin, WeeklyMixin, DojoMixin, SchedulerMixin):
    def __init__(self, settings: Settings, demo: bool = False):
        self.settings = settings
        self.demo = demo
        self.tz = ZoneInfo(settings.app.timezone)
        self.envs: dict[str, EnvRuntime] = {}
        self._llms: dict[int, object] = {}
        self._sched_task: asyncio.Task | None = None
        self._fired: set[str] = set()
        self._seeded: set[str] = set()
        self._pruned: set[str] = set()
        self._pending_sent: set[str] = set()
        self._prune_last: dict[str, float] = {}
        self._tasks: set[asyncio.Task] = set()
        self._run_locks: dict[str, asyncio.Lock] = {}
        self.notify_transport: Any = None       # the demo and the tests put an httpx.MockTransport here
        self.live_state: dict[str, dict] = {}
        self._live_last: dict[str, float] = {}
        self._live_busy: set[str] = set()
        self._watch_last: dict[str, float] = {}
        self._watch_busy: set[str] = set()
        self._storage_last: dict[str, float] = {}
        self._backup_done: set[str] = set()
        self.jobs = Jobs()                 # background jobs: deploy, connection test, incident draft, what-if
        net = None
        if demo:                           # every external system of the demo is in memory (app/demo_net.py)
            from .demo_net import DemoNet
            net = DemoNet(settings)
            self.notify_transport = net.transport
        for e in settings.environments:
            ix: Any
            api: Any
            store: Any
            if demo and str(e.wazuh_version) == "5":
                from .demo5 import FakeV5API, FakeV5Indexer
                ix, api, store = FakeV5Indexer(), FakeV5API(), MemoryStore()
            elif demo:
                from .demo import FakeAPI, FakeIndexer
                ix, api, store = FakeIndexer(), FakeAPI(), MemoryStore()
            else:
                ix = Indexer(e.indexer, limits=e.query)
                api = WazuhAPI(e.api) if e.api else None
                store = IndexStore(ix, e.storage_prefix)
            self.envs[e.id] = EnvRuntime(e, ix, api, store)
            if net:
                self.envs[e.id].sources = net.sources(e)
            adapt_clients(self.envs[e.id])   # wazuh_version: 5 reads through the 5.x adapters; 4.x unchanged
        from .ruleexception import register
        register(self)                       # the AI's rule_exception / 5.x rule tools reach this runtime

    # ------------------------------------------------------------ helpers
    def llm_cfg(self, env: Environment) -> LLMConfig:
        return self.settings.llm_for(env)

    def llm_for(self, env: Environment, only: LLMConfig | None = None):
        """The (masking) client of an environment. ``only``: one model without its fallback, for the connection test."""
        if only is not None:
            return make_llm(only.model_copy(update={"fallback": None}))      # sends a fixed "ping", no environment data
        cfg = self.llm_cfg(env)
        key = id(cfg)
        if key not in self._llms:
            self._llms[key] = make_llm(cfg)
        from .privacy import MaskingLLM, masker_for
        rt = self.envs.get(env.id)
        m = masker_for(env, getattr(getattr(rt, "settings", None), "mask", None))
        return MaskingLLM(self._llms[key], m) if m else self._llms[key]

    def lang(self, env: Environment) -> str:
        return self.settings.lang_for(env)

    async def resolve_wazuh_versions(self) -> None:
        """Bind the detected Wazuh schema for every ``wazuh_version: auto`` environment."""
        from .wazuh.resolve import resolve_all
        await resolve_all(self.envs.values())

    def get(self, env_id: str) -> EnvRuntime:
        if env_id not in self.envs:
            raise KeyError(env_id)
        rt = self.envs[env_id]
        bind_schema(rt.env)  # every entry point that resolves an environment also binds its Wazuh schema
        return rt
