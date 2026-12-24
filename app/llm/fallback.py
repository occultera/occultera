# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""A second model for when the first one fails (no balance, wrong key, outage): ``llm.fallback``.

The message format is provider independent, so a round continues where it stopped. After a failure the first model is
left alone for a while: every further step would otherwise wait through its retries again.
"""
from __future__ import annotations

import logging
import time
from typing import Any

from .base import LLM, LLMError, LLMResponse

log = logging.getLogger("wdt.llm")
PAUSE = 600.0       # seconds the first model is skipped after a failure


class FallbackLLM:
    def __init__(self, first: LLM, cfg: Any, make: Any):
        self.first, self.cfg, self._make = first, cfg, make
        self.name = first.name
        self._second: LLM | None = None
        self._until, self._why = 0.0, ""

    @property
    def second(self) -> LLM:
        """Created on first use: a mistake in the fallback settings must not break the first model."""
        if self._second is None:
            self._second = self._make(self.cfg)
        return self._second

    async def complete(self, system: str, messages: list[dict], tools: list[dict],
                       force_tool: str | None = None) -> LLMResponse:
        if time.monotonic() >= self._until:
            try:
                return await self.first.complete(system, messages, tools, force_tool=force_tool)
            except LLMError as e:
                self._why, self._until = str(e)[:300], time.monotonic() + PAUSE
                log.warning("AI provider failed, using the fallback %s %s: %s", self.cfg.provider, self.cfg.model, e)
        try:
            r = await self.second.complete(system, messages, tools, force_tool=force_tool)
        except LLMError as e:
            raise LLMError(f"{self._why} — the fallback {self.cfg.provider} {self.cfg.model} failed too: {e}") from e
        r.fallback = {"provider": self.cfg.provider, "model": self.cfg.model, "reason": self._why}
        return r
