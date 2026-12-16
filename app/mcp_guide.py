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


TOKEN_PLACEHOLDER = "PASTE_YOUR_TOKEN_HERE"


def setup_markdown(url: str, snips: dict[str, str], guide_md: str | None) -> str:
    """One Markdown file a user downloads from the MCP access page: how to connect each client, what an AI
    connected to Occultera should and should not do, and the tool guide of this installation. The token is
    never in it (it is shown once, when created): the file has a placeholder to replace."""
    fence = "```"
    out = [
        "# Occultera MCP: connection and usage guide", "",
        f"Server: `{url}` (Streamable HTTP). Create a personal token on the **MCP access** page and replace "
        f"`{TOKEN_PLACEHOLDER}` below with it. Keep this file private once the token is in it.", "",
        "## Connect", "",
        "### Claude Code", f"{fence}sh", snips["claude_code"], fence, "",
        "### Clients with an `mcpServers` JSON (Cursor, Windsurf, Claude Desktop with remote servers …)",
        f"{fence}json", snips["json"], fence, "",
        "### VS Code (`.vscode/mcp.json`)", f"{fence}json", snips["vscode"], fence, "",
        "### Clients that only start local servers (stdio bridge, standard-library Python)",
        f"{fence}sh", snips["bridge"], fence, f"{fence}json", snips["desktop"], fence, "",
        "### Test from a terminal", f"{fence}sh", snips["test"], fence, "",
        "## For the AI assistant using this server", "",
        "- Start with `help` and `list_environments`; every other tool takes an environment id.",
        "- Answer from tool results only. Name the rule id, agent and time of every alert you rely on.",
        "- Wazuh 4.x and 5.x use different field names; the tools translate common 4.x names, but rules you "
        "write for a 5.x environment are Sigma with Wazuh Common Schema fields (`source.ip`, `user.name`, "
        "`event.outcome`), never `data.*` or `rule.*`.",
        "- On 5.x, `|re` is a Lucene regexp: it matches the whole value, has no `^`/`$`, and never matches a "
        "numeric field. Prefer `|contains`, `|startswith`, `|endswith` and lists of numbers.",
        "- Personal data in results is masked. Do not try to reconstruct it.",
        "- Nothing you propose goes live by itself: knowledge entries and rule drafts wait for a person to "
        "approve them in Occultera. Say what you proposed and where it can be reviewed.",
        "- A read-only token cannot submit reviews or propose drafts; say so instead of retrying.", "",
    ]
    if guide_md:
        out += ["---", "", guide_md.strip(), ""]
    return "\n".join(out)
