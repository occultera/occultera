# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""MCP access log: who read what through ``/mcp`` — every tool call, reads included, and every refused token.

A file of its own next to the audit trail (``mcp-access.jsonl``; ``MCP_ACCESS_LOG_FILE`` moves it,
``MCP_ACCESS_LOG=false`` turns it off). Reads are frequent: in the audit trail they would rotate the state-changing
operations away. Same format, hash chain and rotation as :mod:`app.auditlog`; ``auditlog.verify(path)`` checks it.

Arguments are masked like the results (pseudonyms, no secrets) and cut; for the tools that write, only the argument
names are kept (the operation itself is in the audit trail). Results are never written, only their size.

A failed write is logged and counted (``wdt_audit_write_failures_total``) and does not stop a read.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

from . import auditlog
from .observability import metrics, scrub

log = logging.getLogger("wdt.audit")
MAX_ARGS = 500
_lock = threading.Lock()
_heads: dict[Path, str | None] = {}


def enabled() -> bool:
    return os.environ.get("MCP_ACCESS_LOG", "true").strip().lower() not in ("0", "false", "no", "off")


def path() -> Path:
    want = os.environ.get("MCP_ACCESS_LOG_FILE")
    return Path(want) if want else (auditlog.path() or auditlog.configure()).with_name("mcp-access.jsonl")


def arguments(args: dict, masker, names_only: bool = False) -> str:
    """The arguments as one masked line. ``masker``: the environment's, None = the default one (this is a log file,
    so it is masked even where masking for the model is off)."""
    if names_only:
        return ", ".join(sorted(str(k)[:40] for k in args))[:MAX_ARGS]
    if masker is None:
        from .privacy import Masker
        masker = Masker()
    text = scrub(masker.mask(json.dumps(args, ensure_ascii=False, default=str)))
    return text if len(text) <= MAX_ARGS else text[:MAX_ARGS] + "…"


def record(action: str, *, actor: str, env: str = "", tool: str = "", result: str = "", request_id: str = "",
           **detail) -> dict | None:
    """Append one line. Never raises."""
    if not enabled():
        return None
    rec = {"ts": datetime.now(UTC).isoformat(timespec="seconds"), "action": action, "actor": actor or "unknown",
           "role": "mcp", "env": env[:80], "target": tool[:80], "result": result, "request_id": request_id}
    detail = {k: v for k, v in detail.items() if v not in (None, "")}
    if detail:
        rec["detail"] = detail
    p = path()
    try:
        with _lock:
            p.parent.mkdir(parents=True, exist_ok=True)
            if auditlog._rotate(p):
                _heads[p] = None
            elif _heads.get(p) is None:
                _heads[p] = auditlog._tail_hash(p)
            _heads[p] = auditlog.append_chained(p, rec, _heads[p])
        return rec
    except OSError as e:
        log.error("mcp access record LOST (%s): %s %s %s: %s", p, action, actor, tool, e)
        metrics.inc("wdt_audit_write_failures_total")
        return None
