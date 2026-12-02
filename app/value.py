# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Impact: what Occultera did for an environment over a period, from what was measured — no estimates, no AI.

* oversight — alerts in the period against the period before, alerts the AI rounds reviewed, SIEM outages noticed;
* decisions — findings that needed a person, how many were decided and how long that took (median, from the run to
  the decision; decisions recorded before 0.19 carry no time and are counted but not timed);
* urgent — watch events, how many were notified and how long after the alert (median);
* noise — known-noise entries and rule changes with their measured effect (level-N+ alerts per day before and after,
  from ``rule_effects``);
* knowledge — answers, decisions and lessons added.

Each number names its source, so the page can be shown to a manager or an auditor as it is.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any

from .collector import _parse, iso
from .wazuh.schema import S, bind

PERIODS = (7, 30, 90)
HUMAN_LABELS = ("real_incident", "investigate", "detection_gap")


def _in(ts: Any, a: datetime, b: datetime) -> bool:
    try:
        return bool(ts) and a <= _parse(str(ts)) < b
    except (TypeError, ValueError):
        return False


def _minutes(a: Any, b: Any) -> float | None:
    try:
        return (_parse(str(b)) - _parse(str(a))).total_seconds() / 60
    except (TypeError, ValueError):
        return None


def _median(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None and x >= 0]
    return round(median(xs), 1) if xs else None


def change(before: float, after: float) -> float | None:
    """Percent change, None when there is nothing to compare with."""
    return None if not before else round((after - before) * 100 / before)


async def build(runtime: Any, env_id: str, days: int = 30, now: datetime | None = None) -> dict:
    days = days if days in PERIODS else 30
    rt = runtime.get(env_id)
    env = rt.env
    bind(env)
    now = now or datetime.now(UTC)
    start, prev = now - timedelta(days=days), now - timedelta(days=2 * days)
    out: dict[str, Any] = {"days": days, "from": iso(start), "to": iso(now), "errors": [],
                           "high_level": env.high_level}

    # --- oversight: alert volume and the AI rounds ---------------------------------------------
    async def cnt(a: datetime, b: datetime, level: int | None = None) -> int:
        f: list[dict] = [{"range": {S.TS: {"gte": iso(a), "lt": iso(b)}}}]
        if level is not None:
            f.append(S.level_gte(level))
        return await rt.ix.count(env.alerts_index, {"bool": {"filter": f}})
    try:
        tot, tot0 = await cnt(start, now), await cnt(prev, start)
        hi, hi0 = await cnt(start, now, env.high_level), await cnt(prev, start, env.high_level)
        out["alerts"] = {"total": tot, "total_change": change(tot0, tot), "high": hi, "high_change": change(hi0, hi)}
    except Exception as err:  # noqa: BLE001 - the stored part of the page is still useful
        out["errors"].append(f"alerts: {type(err).__name__}")
        out["alerts"] = None
    runs = [r for r in await rt.repo.list_runs(400, light=True) if _in(r.get("started_at"), start, now)]
    done = [r for r in runs if r.get("status") == "done"]
    out["rounds"] = {"done": len(done), "reviewed": sum(int((r.get("metrics") or {}).get("total") or 0) for r in done),
                     "with_ai": sum(1 for r in done if r.get("agent") and not r.get("ai_error"))}

    # --- decisions ------------------------------------------------------------------------------
    need, decided, waits = 0, 0, []
    labels: dict[str, int] = {}
    for r in done:
        for f in r.get("findings") or []:
            lab = f.get("label") or "?"
            labels[lab] = labels.get(lab, 0) + 1
            if lab not in HUMAN_LABELS:
                continue
            need += 1
            if f.get("user_status", "new") != "new":
                decided += 1
                if f.get("user_status_at"):
                    waits.append(_minutes(r.get("started_at"), f["user_status_at"]))
    timed = [w for w in waits if w is not None]
    mid = _median(timed)
    out["decisions"] = {"labels": labels, "needed": need, "decided": decided,
                        "decided_pct": round(decided * 100 / need) if need else None,
                        "median_hours": round(mid / 60, 1) if mid is not None else None, "timed": len(timed)}

    # --- urgent: the watch ----------------------------------------------------------------------
    try:
        ev = [e for e in await rt.repo.list_events(1000) if _in(e.get("created_at"), start, now)]
    except Exception as err:  # noqa: BLE001
        out["errors"].append(f"watch: {type(err).__name__}")
        ev = []
    notified = [e for e in ev if e.get("notified_at")]
    delays = [_minutes(e.get("first_seen"), e.get("notified_at")) for e in notified]
    out["watch"] = {"events": len(ev), "notified": len(notified),
                    "median_minutes": _median([d for d in delays if d is not None]),
                    "verdicts": _count(e.get("verdict") for e in ev)}

    # --- noise ----------------------------------------------------------------------------------
    kn = await rt.repo.list_knowledge(size=5000)
    base = [k for k in kn if k.get("kind") == "baseline" and k.get("status") == "active"]
    effects = []
    for k in kn:
        e = k.get("effect") or {}
        if k.get("kind") == "rule_draft" and e.get("since"):
            effects.append({"id": k["id"], "title": k.get("title", ""), "since": e["since"], "days": e.get("days"),
                            "before": e.get("high_before"), "after": e.get("high_after"), "level": e.get("level"),
                            "change": change(float(e.get("high_before") or 0), float(e.get("high_after") or 0))})
    effects.sort(key=lambda x: x["since"], reverse=True)
    out["noise"] = {"baselines": len(base), "baselines_new": sum(1 for k in base if _in(k.get("created_at"), start, now)),
                    "effects": effects[:20],
                    "fewer_per_day": round(sum(max(0.0, float(x["before"] or 0) - float(x["after"] or 0))
                                               for x in effects), 1)}

    # --- SIEM availability ------------------------------------------------------------------------
    live = await runtime.liveness_state(env_id) or {}
    lev = [e for e in live.get("events") or [] if _in(e.get("start"), start, now)]
    out["liveness"] = {"enabled": env.liveness.enabled, "outages": len(lev),
                       "minutes": round(sum(e.get("minutes") or 0 for e in lev)),
                       "interval": getattr(env.liveness, "interval_minutes", None)}

    # --- knowledge --------------------------------------------------------------------------------
    added = [k for k in kn if _in(k.get("created_at"), start, now)]
    out["knowledge"] = {kind: sum(1 for k in added if k.get("kind") == kind)
                        for kind in ("answer", "decision", "baseline", "lesson", "rule_draft")}
    out["knowledge"]["total"] = len(kn)
    return out


def _count(xs) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in xs:
        if x:
            out[str(x)] = out.get(str(x), 0) + 1
    return out
