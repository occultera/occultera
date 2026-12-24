# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Everything that waits for a person in one environment: the Today page, and nowhere else.

Findings, the assistant's questions, rule changes, knowledge base proposals and open items, plus the urgent alerts
of the last 24 hours and the Wazuh health flags. Reads stored records only; no indexer aggregation, no AI.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .collector import _parse
from .detect import STATE as DETECT
from .detect import open_gaps

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BROKEN = ("failed", "failed_dirty", "interrupted")      # a deployment that needs a person
RULES = ("rule_draft", "rule_exception")


def is_urgent(f: dict) -> bool:
    return f.get("label") in ("real_incident", "detection_gap") or f.get("severity") in ("critical", "high")


def open_questions(runs: list[dict]) -> list[dict]:
    """Unanswered questions across recent runs (newest first, the same question once)."""
    questions, seen_q = [], set()
    for r in runs:
        for q in r.get("questions") or []:
            k = (q.get("question") or "").strip().lower()
            if not q.get("answer") and k and k not in seen_q:
                seen_q.add(k)
                questions.append({"q": q, "run_id": r["run_id"], "at": r.get("started_at")})
    return questions


def split_health(inbox: list[dict], flags: list[dict]) -> tuple[list[dict], list[dict]]:
    """(work items, health flags): a finding that repeats a health flag is shown with the flag only."""
    def norm(x: Any) -> str:
        return (x or "").strip().lower()
    texts = {norm(f.get("message")) for f in flags}
    items = [dict(it, idx=n) for n, it in enumerate(inbox)]
    by_msg = {norm(it["finding"].get("title")): it for it in items if norm(it["finding"].get("title")) in texts}
    by_msg.pop("", None)
    work = [it for it in items if norm(it["finding"].get("title")) not in by_msg]
    health = [{"f": f, "item": by_msg.get(norm(f.get("message")))} for f in flags]
    health.sort(key=lambda x: (x["f"].get("severity") == "info", x["item"] is None))
    work.sort(key=lambda it: SEV_RANK.get(it["finding"].get("severity"), 5))
    return work, health


def split_knowledge(kb: list[dict], can_deploy: bool) -> tuple[list[dict], list[dict], list[dict]]:
    """(rule changes, proposals, open items) that still need someone.

    An approved rule waits for its deployment only where Occultera can deploy; elsewhere approval was the last step.
    """
    def rule_waits(k: dict) -> bool:
        state = (k.get("deploy") or {}).get("state")
        if state in BROKEN or k["status"] == "proposed":
            return True
        return k["status"] == "active" and can_deploy and not state and not k.get("promoted")
    kb = sorted(kb, key=lambda k: k.get("updated_at") or "", reverse=True)
    rules = [k for k in kb if k["kind"] in RULES and rule_waits(k)]
    rules.sort(key=lambda k: (k.get("deploy") or {}).get("state") not in BROKEN)
    return (rules, [k for k in kb if k["status"] == "proposed" and k["kind"] not in RULES],
            [k for k in kb if k["status"] == "active" and k["kind"] in ("request", "open_item")])


def recent(events: list[dict], hours: int = 24) -> list[dict]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    return [e for e in events if e.get("created_at") and e.get("status") != "muted" and _parse(e["created_at"]) >= since]


async def build(rt: Any, er: Any, read: Any) -> dict:
    """``read(coroutine, default)`` keeps the page alive when one of the reads fails."""
    runs = await read(er.repo.list_runs(8, light=True), [])
    last = next((r for r in runs if r.get("status") == "done"), None)
    inbox = await read(rt.inbox(er.env.id), [])
    kb = await read(er.repo.list_knowledge(status=["proposed", "active"], size=500), [])
    events = await read(er.repo.list_events(100), [])
    live = await read(rt.liveness_state(er.env.id), None) if er.env.liveness.enabled else None
    work, health = split_health(inbox, list((last or {}).get("flags") or []))
    rules, proposals, items = split_knowledge(kb, rt.deploy_ready(er.env))
    gaps = open_gaps((await read(er.repo.get_state(DETECT), None) or {}).get("runs") or [])
    return {"env": er.env, "last": last, "gaps": gaps, "live": live, "running": er.current_run, "health": health,
            "urgent": [it for it in work if is_urgent(it["finding"])],
            "waiting": [it for it in work if not is_urgent(it["finding"])],
            "questions": open_questions(runs), "rules": rules, "proposals": proposals, "items": items,
            "report_items": list((last or {}).get("open_items") or []), "events": recent(events)}
