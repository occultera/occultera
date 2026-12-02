# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Model comparison and labelled cases for ``python -m app.eval`` (see docs/eval.md).

* ``cases_from_history`` turns the decisions people made on past reports into evaluation cases: findings someone
  acknowledged, closed or kept (real incident, investigate, detection gap) become ``expect``; findings marked false
  positive or known noise become ``forbid``. Only rule ids go into the cases — no agent names, addresses or text —
  so the file can be shared to compare models without carrying personal data.
* ``load_models`` reads a list of model configurations to compare; ``summarize`` and ``markdown`` turn the results
  into one row per configuration: recall, noise violations, findings, steps, tokens, time and, when prices are given,
  the cost per round.
"""
from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

import yaml

KEEP = {"acknowledged", "closed"}          # a person agreed it needed attention
NOT_INCIDENT = {"false_positive", "baseline"}
HUMAN_LABELS = {"real_incident", "investigate", "detection_gap"}


def _z(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


async def cases_from_history(rt: Any, env_id: str, days: int = 30) -> list[dict]:
    """One case per reviewed run in the last ``days`` that has at least one decision."""
    er = rt.get(env_id)
    since = _z(datetime.now(UTC) - timedelta(days=days))
    out = []
    for light in await er.repo.list_runs(400, light=True):
        if light.get("status") != "done" or (light.get("started_at") or "") < since:
            continue
        run = await er.repo.get_run(light["run_id"]) or {}
        win = run.get("window") or {}
        expect, forbid = [], []
        for f in run.get("findings") or []:
            rules = [str(r) for r in f.get("rule_ids") or []]
            us = f.get("user_status", "new")
            if not rules or us == "new":
                continue
            if us in KEEP and f.get("label") in HUMAN_LABELS:
                expect.append({"id": f"{f.get('id')}", "rules": rules})
            elif us in NOT_INCIDENT:
                forbid.append({"id": f"{f.get('id')}", "rules": rules})
        if (expect or forbid) and win.get("from") and win.get("to"):
            out.append({"name": f"{env_id} {str(run.get('started_at'))[:16]}", "env": env_id,
                        "from": win["from"], "to": win["to"], "expect": expect, "forbid": forbid})
    return sorted(out, key=lambda c: c["from"])


def load_models(text: str) -> list[dict]:
    """``[{name, provider?, model?, base_url?, api_key_env?, price_in?, price_out?}]``; prices per million tokens."""
    rows = yaml.safe_load(text) or []
    if not isinstance(rows, list) or not rows:
        raise ValueError("the comparison file is a YAML list of model configurations")
    seen = set()
    for r in rows:
        if not isinstance(r, dict) or not r.get("name"):
            raise ValueError("every model configuration needs a name")
        if r["name"] in seen:
            raise ValueError(f"duplicate name: {r['name']}")
        seen.add(r["name"])
        if r.get("api_key_env") and not os.environ.get(r["api_key_env"]):
            raise ValueError(f"{r['name']}: environment variable {r['api_key_env']} is not set")
    return rows


def llm_update(m: dict) -> dict:
    """Fields of LLMConfig to override for one comparison entry."""
    up = {k: m[k] for k in ("provider", "model", "base_url", "max_tool_steps", "temperature") if m.get(k) is not None}
    if m.get("api_key_env"):
        up["api_key"] = os.environ[m["api_key_env"]]
    return up


def summarize(results: list[dict], models: list[dict]) -> list[dict]:
    prices = {m["name"]: (m.get("price_in"), m.get("price_out")) for m in models}
    rows = []
    for m in models:
        rs = [r for r in results if r.get("config") == m["name"]]
        ok = [r for r in rs if "error" not in r]
        rec = [r["recall"] for r in ok if r.get("recall") is not None]
        tin = sum(r.get("input_tokens") or 0 for r in ok)
        tout = sum(r.get("output_tokens") or 0 for r in ok)
        pin, pout = prices[m["name"]]
        cost = None
        if ok and pin is not None and pout is not None:
            cost = round((tin * float(pin) + tout * float(pout)) / 1_000_000 / len(ok), 4)
        rows.append({
            "name": m["name"], "model": m.get("model") or m.get("provider") or "(environment)", "runs": len(rs), "errors": len(rs) - len(ok),
            "recall": round(sum(rec) / len(rec), 2) if rec else None,
            "noise": sum(len(r.get("noise_violations") or []) for r in ok),
            "submitted": sum(1 for r in ok if r.get("submitted")),
            "findings": round(sum(r.get("findings") or 0 for r in ok) / len(ok), 1) if ok else None,
            "steps": round(sum(r.get("steps") or 0 for r in ok) / len(ok), 1) if ok else None,
            "seconds": round(sum(r.get("seconds") or 0 for r in ok) / len(ok)) if ok else None,
            "tokens_in": round(tin / len(ok)) if ok else None, "tokens_out": round(tout / len(ok)) if ok else None,
            "cost": cost})
    return rows


def markdown(rows: list[dict], cases: int, repeat: int) -> str:
    def f(v, fmt="{}"):
        return "—" if v is None else fmt.format(v)
    lines = [f"# Occultera model comparison — {datetime.now(UTC):%Y-%m-%d}", "",
             f"{cases} case(s) × {repeat} run(s) per model. Recall: share of the expected findings reported with an "
             "acceptable label. Noise: known-noise items reported as incidents or to investigate. Per-run averages "
             "for findings, steps, time, tokens and cost.", "",
             "| Model | Recall | Noise | Report submitted | Findings | Steps | Seconds | Tokens in / out | Cost / run | Errors |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['name']} (`{r['model']}`) | {f(r['recall'])} | {r['noise']} | {r['submitted']}/{r['runs'] - r['errors']} "
                     f"| {f(r['findings'])} | {f(r['steps'])} | {f(r['seconds'])} | "
                     f"{f(r['tokens_in'], '{:,}')} / {f(r['tokens_out'], '{:,}')} | {f(r['cost'], '{:.4f}')} | {r['errors']} |")
    lines += ["", "Generated by `python -m app.eval --compare`. The cases name rule ids only; the knowledge base used is "
              "today's (see docs/eval.md for the limits)."]
    return "\n".join(lines) + "\n"
