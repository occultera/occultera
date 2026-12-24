# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The Connections page: what one environment receives, what it sends, and whether each connection works.

Opening the page queries no external system. A state comes from the last connection test (``remember``), from the last AI
round or from the last delivery; ``on`` means switched on, with nothing to test.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from .collector import _parse
from .store import now_iso

STATE = "connections"
FRESH = timedelta(minutes=15)      # older than this, the page repeats the quick test (no AI call) when it is opened
WIKI = {"api": "Configuration", "prometheus": "Cluster-Pulse", "loki": "Features", "kubernetes": "Kubernetes",
        "ai": "Configuration", "notify": "Configuration", "defectdojo": "DefectDojo", "mcp": "MCP",
        "ticket": "Features", "deploy": "Rule-Lifecycle", "backup": "Backup"}


async def remember(er: Any, results: list[dict]) -> None:
    """Keep the outcome of a connection test; a test without the AI keeps the earlier AI result."""
    prev = await er.repo.get_state(STATE) or {}
    now = now_iso()
    checks = {r["key"]: {"ok": bool(r["ok"]), "detail": str(r.get("detail") or "")[:500], "at": now} for r in results}
    if "llm" not in checks:
        checks |= {k: v for k, v in (prev.get("checks") or {}).items() if k.startswith("llm")}
    await er.repo.put_state(STATE, {"checks": checks, "at": now})


def _tested(checks: dict, *keys: str) -> dict:
    """One state for several test steps: bad when one failed, unknown when none ran."""
    found = [(k, c) for k, c in checks.items() if k.split("[")[0] in keys]
    if not found:
        return {"state": "unknown"}
    return {"state": "ok" if all(c["ok"] for _, c in found) else "bad",
            "detail": "\n".join(f"{k}: {c['detail']}" for k, c in found)}


def _ai(checks: dict, runs: list[dict]) -> dict:
    """The newer of the last test and the last round that called the AI."""
    seen = []
    if checks.get("llm"):
        c = checks["llm"]
        seen.append((c["at"], c["ok"], c["detail"]))
    run = next((r for r in runs if r.get("status") == "done" and (r.get("agent") or r.get("ai_error"))), None)
    if run:      # a round the fallback finished is still a problem of the first model
        why = run.get("ai_error") or ((run.get("agent") or {}).get("fallback") or {}).get("reason") or ""
        seen.append((run.get("finished_at") or run.get("started_at") or "", not why, why))
    if not seen:
        return {"state": "unknown"}
    at, ok, detail = max(seen, key=lambda x: _parse(x[0]) if x[0] else datetime.min.replace(tzinfo=UTC))
    return {"state": "ok" if ok else "bad", "detail": detail, "at": at or None}


def _delivered(runs: list[dict]) -> dict:
    """Notification channels: the last message that was sent with a report."""
    run = next((r for r in runs if r.get("notify_result")), None)
    if not run:
        return {"state": "on"}
    res = run["notify_result"]
    return {"state": "ok" if all(v == "ok" for v in res.values()) else "bad", "at": run.get("finished_at"),
            "detail": "\n".join(f"{k}: {v}" for k, v in res.items())}


def _dojo(checks: dict, state: dict) -> dict:
    out = _tested(checks, "defectdojo")
    if state.get("error"):
        out = {"state": "bad", "detail": state["error"]}
    return out | {"at": state.get("sent_at"), "count": state.get("count")}


async def build(rt: Any, env_id: str) -> dict:
    """{receives, sends, missing, at, stale, bad}; rows are {key, state, detail?, at?, ...} without any secret."""
    from .authz import mcp_envs
    from .dojo import STATE as DOJO_STATE
    from .dojo_view import ready as dojo_ready
    from .mcp import enabled as mcp_enabled
    from .services import clusters_of
    from .telemetry import level
    er = rt.get(env_id)
    env = er.env
    saved = await er.repo.get_state(STATE) or {}
    checks = saved.get("checks") or {}
    runs = await er.repo.list_runs(10, light=True)
    llm, notify = rt.llm_cfg(env), rt.settings.notify_for(env)
    clusters, dojo = clusters_of(er.sources), env.defectdojo
    tickets = [n for n, c in (("Zammad", env.incident.zammad), ("Jira", env.incident.jira)) if c]
    s3 = rt.settings.backup.s3

    mcp_on = mcp_enabled() and env.id in mcp_envs(list(rt.envs))

    receives: list[tuple[str, bool, dict]] = [
        ("wazuh", True, _tested(checks, "indexer", "alerts", "vulns")),
        ("api", bool(er.api), _tested(checks, "api")),
        ("prometheus", bool(clusters),
         {**_tested(checks, "prometheus"),
          "names": list(clusters) if len(clusters) > 1 else []}),
        ("loki", bool(er.sources.get("loki")), _tested(checks, "loki")),
        ("kubernetes", env.sources.kubernetes.enabled, _tested(checks, "kubernetes")),
        ("dojo_read", dojo_ready(dojo), _tested(checks, "defectdojo")),
    ]
    sends: list[tuple[str, bool, dict]] = [
        ("ai", llm.provider != "none", {**_ai(checks, runs), "names": [x for x in (llm.provider, llm.model) if x],
                                        "fallback": f"{llm.fallback.provider} {llm.fallback.model}" if llm.fallback else "",
                                        "fallback_ok": (checks.get("llm_fallback") or {}).get("ok"),
                                        "masked": env.privacy.mode == "mask"}),
        ("notify", bool(notify.enabled and notify.channels), {**_delivered(runs), "names": list(notify.channels)}),
        ("defectdojo", dojo.enabled, {**_dojo(checks, await er.repo.get_state(DOJO_STATE) or {}),
                                      "severity": dojo.min_severity, "time": dojo.time}),
        ("mcp", mcp_on or rt.demo, {"state": "on" if mcp_on else "sample"}),
        ("ticket", bool(tickets), {"state": "on", "names": tickets}),
        ("deploy", rt.deploy_ready(env), {"state": "on"}),
        ("backup", bool(s3.endpoint and s3.bucket), {"state": "on"}),
    ]
    if level() != "off":
        sends.append(("telemetry", True, {"state": "on"}))
    rows = {side: [{"key": k, **d} for k, on, d in items if on] for side, items in
            (("receives", receives), ("sends", sends))}
    at = saved.get("at")
    return {**rows, "missing": [k for k, on, _ in receives + sends if not on and k != "dojo_read"], "at": at,
            "stale": not at or datetime.now(UTC) - _parse(at) > FRESH,
            "bad": sum(1 for r in rows["receives"] + rows["sends"] if r["state"] == "bad")}
