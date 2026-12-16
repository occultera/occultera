# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x rule drafts: Sigma-style YAML, checked and turned into a Content Manager resource.

A draft is written the way Sigma rules are (``title``, ``description``, ``logsource``, ``detection``, ``level``,
``tags`` …). ``analyse`` checks it before anything is sent and returns the resource the Content Manager takes
(``metadata`` + rule body). The checks cover what 5.0.0-rc2 gets wrong silently or with an unhelpful error:

* every tag must be dotted (``attack.t1552.001``): a bare tag crashes Security Analytics rule indexing;
* the level is a severity name; the system adds the level and the integration title as tags itself;
* ``logsource.product`` is the integration the rule is filed under (the Security Analytics log type);
* fields are Wazuh Common Schema names: a 4.x name (``data.srcip``, ``rule.level``) never matches on 5.x;
* ``|re`` becomes a Lucene ``regexp`` query (checked on 5.0.0 GA): it must match the whole value and has no
  ``^``/``$`` anchors, so ``^2[0-9]{2}$`` or ``/exec(\\?|$)`` never match; on a numeric field (``*.status_code``,
  ``*.port``, ``*.bytes`` …) it never matches at all — use a list of numbers or ``event.outcome``, and
  ``|contains`` / ``|startswith`` / ``|endswith`` for text.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

from ..schema import LEVEL_BANDS

INTEGRATION = "occultera-custom"          # the integration Occultera files its rules under
SEVERITIES = tuple(name for _, _, name in LEVEL_BANDS)
STATUSES = ("experimental", "test", "stable")
_4X_PREFIXES = ("rule.", "data.", "agent.", "manager.", "decoder.", "predecoder.", "syscheck.", "full_log")
_TECH = re.compile(r"^attack\.(t\d{4})(?:\.(\d{3}))?$")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_*]*")
_CONDITION_WORDS = {"and", "or", "not", "of", "all", "them", "1"}
MAX_YAML = 20000
# WCS fields that are numbers in the 5.0 event indices: a regexp query on them never matches
_NUMERIC = re.compile(r"(^|\.)(status_code|port|bytes|packets|pid|ppid|code|size|count|duration)$")


def _modified(detection: dict) -> list[tuple[str, list[str], list]]:
    """``(field, modifiers, values)`` for every field condition in the selections."""
    out: list[tuple[str, list[str], list]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                parts = str(k).split("|")
                if isinstance(v, dict):
                    walk(v)
                elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                    walk(v)
                else:
                    out.append((parts[0], [m.lower() for m in parts[1:]], v if isinstance(v, list) else [v]))
        elif isinstance(node, list):
            for x in node:
                walk(x)

    for name, sel in detection.items():
        if name != "condition":
            walk(sel)
    return out


def regex_problems(detection: dict) -> tuple[list[str], list[str]]:
    """``(errors, warnings)`` for ``|re`` conditions that the 5.x indexer cannot run as written."""
    errors: list[str] = []
    warnings: list[str] = []
    for field, mods, values in _modified(detection):
        if "re" not in mods:
            continue
        if _NUMERIC.search(field):
            errors.append(f"{field}|re: a regular expression never matches a numeric field on Wazuh 5 — list the "
                          "values instead (e.g. [200, 201, 204]) or use event.outcome: success")
            continue
        for v in values:
            sv = str(v)
            if sv.startswith("^") or (sv.endswith("$") and not sv.endswith("\\$")) or "|$)" in sv:
                warnings.append(f"{field}|re: {sv!r} — the indexer runs |re as a Lucene regexp, which always "
                                "matches the whole value and has no ^/$ anchors; drop them and add .* where the "
                                "value may continue, or use |startswith / |endswith / |contains")
            elif not sv.startswith(".*") and not sv.endswith(".*") and sv not in (".+", ".*"):
                warnings.append(f"{field}|re: {sv!r} must match the whole value (Lucene regexp) — add .* before "
                                "or after it if it is a part of the value, or use |contains")
    return errors, warnings


def parse(text: str) -> dict:
    if not text or not text.strip():
        raise ValueError("the rule is empty")
    if len(text) > MAX_YAML:
        raise ValueError(f"the rule is too long (max {MAX_YAML} characters)")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {e}") from e
    if not isinstance(doc, dict):
        raise ValueError("the rule must be a YAML mapping (title, logsource, detection, level …)")
    return doc


def _fields(detection: dict) -> list[str]:
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                out.append(str(k).split("|", 1)[0])
                walk(v)
        elif isinstance(node, list):
            for x in node:
                walk(x)

    for name, sel in detection.items():
        if name != "condition":
            walk(sel)
    return [f for f in out if f]


def _mitre(tags: list[str]) -> dict:
    tech: list[str] = []
    sub: list[str] = []
    for t in tags:
        m = _TECH.match(t.lower())
        if not m:
            continue
        base = m.group(1).upper()
        if base not in tech:
            tech.append(base)
        if m.group(2) and f"{base}.{m.group(2)}" not in sub:
            sub.append(f"{base}.{m.group(2)}")
    out: dict = {}
    if tech:
        out["technique"] = {"id": tech}
    if sub:
        out["subtechnique"] = {"id": sub}
    return out


def _strings(v: Any) -> list[str]:
    """A YAML list of strings — or a single string, which is one entry (not one entry per character)."""
    if v is None or v == "":
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def analyse(text: str, author: str = "Occultera") -> dict:
    """``{"ok", "errors", "warnings", "title", "level", "fields", "resource"}``; ``resource`` is what the
    Content Manager takes (``None`` when there are errors)."""
    errors: list[str] = []
    warnings: list[str] = []
    try:
        doc = parse(text)
    except ValueError as e:
        return {"ok": False, "errors": [str(e)], "warnings": [], "title": "", "level": "", "fields": [],
                "resource": None, "ids": [], "risky": []}

    title = str(doc.get("title") or "").strip()
    if not title:
        errors.append("title is required")
    elif len(title) > 200:
        errors.append("title is too long (max 200 characters)")

    level = str(doc.get("level") or "").strip().lower()
    if level not in SEVERITIES:
        errors.append(f"level must be one of {', '.join(SEVERITIES)} (got {doc.get('level')!r})")

    status = str(doc.get("status") or "experimental").strip().lower()
    if status not in STATUSES:
        errors.append(f"status must be one of {', '.join(STATUSES)}")

    det = doc.get("detection")
    fields: list[str] = []
    if not isinstance(det, dict) or not det:
        errors.append("detection is required (selections and a condition)")
    else:
        cond = det.get("condition")
        if not isinstance(cond, str) or not cond.strip():
            errors.append("detection.condition is required")
        else:
            names = {n for n in det if n != "condition"}
            used = {w for w in _IDENT.findall(cond) if w.lower() not in _CONDITION_WORDS}
            missing = [w for w in used if "*" not in w and w not in names]
            if missing:
                errors.append(f"detection.condition names undefined selection(s): {', '.join(sorted(missing))}")
            if not names:
                errors.append("detection needs at least one selection")
        fields = _fields(det)
        rx_err, rx_warn = regex_problems(det)
        errors += rx_err
        warnings += rx_warn
        old = sorted({f for f in fields if f.startswith(_4X_PREFIXES)})
        if old:
            errors.append(f"Wazuh 4.x field names do not exist on 5.x: {', '.join(old)} — use Wazuh Common Schema "
                          "names (e.g. source.ip, user.name, process.command_line, event.action)")

    raw_tags = doc.get("tags") or []
    if not isinstance(raw_tags, list):
        errors.append("tags must be a list")
        raw_tags = []
    tags = [str(t).strip() for t in raw_tags if str(t).strip()]
    system = {level, INTEGRATION}
    undotted = [t for t in tags if "." not in t and t not in system]
    if undotted:
        errors.append(f"tags must be dotted (namespace.name, e.g. attack.t1552.001): {', '.join(undotted)}")
    tags = [t for t in tags if t not in system]

    raw_ls = doc.get("logsource")
    ls: dict = raw_ls if isinstance(raw_ls, dict) else {}
    if ls.get("product") and ls["product"] != INTEGRATION:
        warnings.append(f"logsource.product is set to {INTEGRATION!r} (the integration Occultera deploys to)")
    logsource = {k: v for k, v in ls.items() if k in ("category", "service")}
    logsource["product"] = INTEGRATION

    if errors:
        return {"ok": False, "errors": errors, "warnings": warnings, "title": title, "level": level,
                "fields": fields, "resource": None, "ids": [], "risky": []}

    refs = doc.get("references") or []
    resource: dict[str, Any] = {
        "metadata": {"title": title, "author": str(doc.get("author") or author),
                     "description": str(doc.get("description") or ""),
                     "references": [str(r) for r in refs] if isinstance(refs, list) else [],
                     "documentation": ""},
        "logsource": logsource,
        "detection": det,
        "level": level,
        "status": status,
        "enabled": True,
        "falsepositives": _strings(doc.get("falsepositives")),
        "tags": tags,
    }
    mitre = doc.get("mitre") if isinstance(doc.get("mitre"), dict) else _mitre(tags)
    if mitre:
        resource["mitre"] = mitre
    # a 5.x custom rule only adds detection (the standard ruleset cannot be changed from here): never "risky"
    return {"ok": True, "errors": [], "warnings": warnings, "title": title, "level": level, "fields": fields,
            "resource": resource, "ids": [], "risky": []}
