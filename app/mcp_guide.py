# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""What an MCP client can do here: one guide for the ``help`` tool and the About page.

Built from the tools each environment really offers (``ToolBox.specs`` — Wazuh version, API, extra sources), so the
guide never lists a tool an environment does not have; group titles, examples and rules are translated
(``mg.*`` keys), tool descriptions are the tool specs themselves.
"""
from __future__ import annotations

from typing import Any

from .i18n import t
from .wazuh.schema import schema_for

GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("start", ("help", "list_environments")),
    ("investigate", ("search_alerts", "aggregate_alerts", "rule_timeline", "ip_profile", "correlate_around",
                     "vulnerabilities", "agent_info")),
    ("review", ("start_review", "submit_review", "list_reports", "get_report", "inbox", "audit_report")),
    ("rules", ("propose_knowledge", "knowledge", "validate_rule_xml", "simulate_rule", "rule_info", "logtest")),
    ("sources", ("prom_query", "prom_range", "prom_alerts", "loki_query", "loki_labels", "k8s_get", "k8s_logs")),
)
EXAMPLES = ("mg.ex.health", "mg.ex.ip", "mg.ex.rule", "mg.ex.review", "mg.ex.draft", "mg.ex.audit")
SAFETY = ("mg.safe.read", "mg.safe.approve", "mg.safe.mask")


def _first_line(text: str) -> str:
    s = " ".join(str(text or "").split())
    for end in (". ", "; "):
        if end in s:
            s = s[: s.index(end) + 1]
            break
    return s[:-1] + "." if s.endswith(";") else s


def guide(rt: Any, env_ids: list[str], extra: dict[str, dict], lang: str) -> dict:
    """``{"envs": [...], "groups": [...], "examples": [...], "safety": [...]}`` for the given environments."""
    from .agent.tools import ToolBox
    envs = []
    have: dict[str, dict] = {n: s for n, s in extra.items()}
    for eid in env_ids:
        er = rt.envs[eid]
        sc = schema_for(er.env)
        tb = ToolBox(er.env, er.ix, er.api, er.repo, mode="mcp", sources=er.sources)
        offered = [s["name"] for s in tb.specs() if s["name"] != "submit_report"]
        for s in tb.specs():
            have.setdefault(s["name"], s)
        envs.append({"id": eid, "name": er.env.name, "version": sc.version,
                     "rules": t(lang, "mg.rules.v5" if sc.version == 5 else "mg.rules.v4"),
                     "tools": offered})
    in_env = {n for e in envs for n in e["tools"]} | set(extra)
    groups = []
    for key, names in GROUPS:
        tools = [{"name": n, "summary": _first_line(have[n]["description"]),
                  "envs": [e["id"] for e in envs if n in e["tools"]] if n not in extra else [e["id"] for e in envs]}
                 for n in names if n in in_env and n in have]
        if tools:
            groups.append({"key": key, "title": t(lang, f"mg.grp.{key}"), "tools": tools})
    return {"envs": envs, "groups": groups, "examples": [t(lang, k) for k in EXAMPLES],
            "safety": [t(lang, k) for k in SAFETY]}


def markdown(g: dict, lang: str) -> str:
    """The guide as the text the ``help`` tool returns (the client shows or summarises it to the user)."""
    out = [f"# {t(lang, 'mg.title')}", "", t(lang, "mg.intro"), ""]
    if len(g["envs"]) > 0:
        out.append(f"## {t(lang, 'mg.envs')}")
        for e in g["envs"]:
            out.append(f"- `{e['id']}` — {e['name']} (Wazuh {e['version']}.x): {e['rules']}")
        out.append("")
    for grp in g["groups"]:
        out.append(f"## {grp['title']}")
        for tl in grp["tools"]:
            only = "" if len(g["envs"]) < 2 or len(tl["envs"]) == len(g["envs"]) else f" _({', '.join(tl['envs'])})_"
            out.append(f"- `{tl['name']}` — {tl['summary']}{only}")
        out.append("")
    out.append(f"## {t(lang, 'mg.examples')}")
    out += [f"- {x}" for x in g["examples"]]
    out += ["", f"## {t(lang, 'mg.safety')}"] + [f"- {x}" for x in g["safety"]]
    return "\n".join(out)
