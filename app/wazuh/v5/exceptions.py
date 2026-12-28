# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Exceptions for existing custom Wazuh 5.x rules: add a ``filter_<name>`` to a live rule instead of a new rule.

A custom rule (custom space, not the standard ruleset) is changed only by adding: a selection ``filter_<name>``
and ``and not filter_<name>`` around the existing condition. Nothing else of the rule is rewritten.

* ``resolve``: one rule under all its ids — the id findings carry (Security Analytics, one per space), the
  Content Manager id, the Sigma id, its integration and, when a package directory is configured, its file.
* ``suggest``: the fields that stay the same across the selected findings (what the routine has in common).
* ``add_filter``: the new resource; ``whatif``: what the filter would have dropped in the last days;
  ``auto_tests``: real events for the logtest (one routine event that must stop matching, one that must not).
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from ...saferegex import PatternError, compile_pattern
from .content import INTEGRATIONS_INDEX, RULES_INDEX, SA

FINDINGS = "wazuh-findings-v5-*"
EVENTS = "wazuh-events-v5-*"
RESOURCE_KEYS = ("metadata", "logsource", "detection", "level", "status", "enabled", "falsepositives", "tags",
                 "mitre", "references", "author", "description", "title")
# fields worth proposing for an exception, in order (who / where / what)
SUGGEST_FIELDS = ("user.name", "user.effective.name", "source.user.name", "orchestrator.namespace",
                  "orchestrator.resource.type", "orchestrator.resource.name", "http.request.method", "url.path",
                  "user_agent.original", "agent.name", "host.hostname", "process.name", "process.command_line",
                  "service.name", "event.action", "file.path", "source.ip", "destination.ip")
_NAME = re.compile(r"^[a-z0-9_]{1,40}$")
WHATIF_SAMPLE = 5000
HIGH = ("high", "critical")


class ExceptionError(ValueError):
    pass


def _get(doc: Any, path: str) -> Any:
    for p in path.split("."):
        if not isinstance(doc, dict):
            return None
        if p in doc:
            doc = doc[p]
            continue
        return None
    return doc


def resource_of(document: dict) -> dict:
    """The Content Manager resource of a rule document (the document minus its bookkeeping)."""
    return {k: deepcopy(v) for k, v in document.items() if k in RESOURCE_KEYS}


def digest(resource: dict | None) -> str:
    """Short content hash of a rule (detection, level, status, enabled) — what drift compares."""
    if not resource:
        return ""
    core = {k: resource.get(k) for k in ("detection", "level", "status", "enabled")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()[:12]


def filters_of(resource: dict) -> list[str]:
    return sorted(k for k in (resource.get("detection") or {}) if str(k).startswith("filter_"))


# ------------------------------------------------------------------ B.1 one rule, all its ids
async def resolve(ix: Any, any_id: str, package_dir: str | None = None) -> dict:
    """``any_id`` is a finding's ``wazuh.rule.id`` (Security Analytics), a Content Manager id or a Sigma id."""
    any_id = str(any_id or "").strip()
    if not any_id:
        raise ExceptionError("a rule id is required")
    r = await ix.request("POST", SA + "/rules/_search", {"size": 1000, "query": {"match_all": {}}},
                         params={"pre_packaged": "false"})
    sa: dict[str, str] = {}
    content_id = None
    hits = (r or {}).get("hits", {}).get("hits", [])
    for h in hits:
        s = h.get("_source") or {}
        doc = s.get("document") if isinstance(s.get("document"), dict) else {}
        if any_id in (str(h.get("_id")), str(doc.get("id"))):
            content_id = str(doc.get("id"))
    if content_id is None:
        content_id = any_id      # maybe a Sigma id or a content id of a rule not yet in Security Analytics
    for h in hits:
        s = h.get("_source") or {}
        doc = s.get("document") if isinstance(s.get("document"), dict) else {}
        if str(doc.get("id")) == content_id and s.get("space"):
            sa[str(s["space"])] = str(h["_id"])
    spaces: dict[str, dict] = {}
    q = await ix.search(RULES_INDEX, {"size": 20, "query": {"bool": {"should": [
        {"term": {"document.id": content_id}}, {"term": {"document.sigma_id": any_id}},
        {"term": {"document.metadata.id": any_id}}]}}})
    for h in q["hits"]["hits"]:
        src = h["_source"]
        doc = src.get("document") or {}
        spaces[str((src.get("space") or {}).get("name", ""))] = doc
        content_id = str(doc.get("id") or content_id)
    if not spaces and not sa:
        raise ExceptionError(f"no custom rule found for {any_id!r} (standard rules cannot be changed on Wazuh 5.x)")
    live = spaces.get("custom")
    integ = await ix.search(INTEGRATIONS_INDEX, {"size": 1, "query": {"bool": {"filter": [
        {"term": {"space.name": "custom"}}, {"term": {"document.rules": content_id}}]}}})
    ih = integ["hits"]["hits"]
    integration = ((ih[0]["_source"].get("document") or {}).get("metadata") or {}).get("title") if ih else None
    res = resource_of(live) if live else None
    title = ((res or {}).get("metadata") or {}).get("title") or (res or {}).get("title") or ""
    sigma_id = (live or {}).get("sigma_id") or ((live or {}).get("metadata") or {}).get("id")
    out = {"content_id": content_id, "sa_ids": sa, "sigma_id": sigma_id, "title": title,
           "integration": integration, "custom": live is not None, "resource": res,
           "spaces": {k: digest(resource_of(v)) for k, v in spaces.items()},
           "filters": filters_of(res or {}), "file": None}
    if package_dir and res:
        out["file"] = package_file(package_dir, title, sigma_id or content_id)
    return out


def package_file(package_dir: str, title: str, rid: str | None) -> str | None:
    """The YAML file in the package directory that holds this rule (by id, else by title)."""
    base = Path(package_dir)
    if not base.is_dir():
        return None
    for p in sorted(base.rglob("*.y*ml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(doc, dict) and ((rid and str(doc.get("id")) == str(rid)) or doc.get("title") == title):
            return str(p.relative_to(base))
    return None


# ------------------------------------------------------------------ B.2 the change
def suggest(findings: list[dict], top: int = 5) -> list[dict]:
    """Per field: its most common values in the selected findings with counts; ``fixed`` = one value in all of
    them (what the routine has in common, pre-selected in the form)."""
    out = []
    for f in SUGGEST_FIELDS:
        vals = [_get(x, f) for x in findings]
        present = [v for v in vals if v not in (None, "", [], {}) and not isinstance(v, (list, dict))]
        if not present:
            continue
        c: dict[str, int] = {}
        for v in present:
            c[str(v)] = c.get(str(v), 0) + 1
        ranked = sorted(c.items(), key=lambda t: -t[1])[:top]
        out.append({"field": f, "values": [{"value": v, "n": n} for v, n in ranked],
                    "fixed": len(c) == 1 and len(present) == len(findings)})
    out.sort(key=lambda x: (not x["fixed"], -x["values"][0]["n"]))
    return out


def add_filter(resource: dict, name: str, selection: dict) -> dict:
    """``resource`` with ``filter_<name>`` added and excluded in the condition; nothing else changes."""
    name = str(name or "").strip().lower()
    if not _NAME.match(name):
        raise ExceptionError("the filter name is lower-case letters, digits and _ (at most 40), e.g. argocd_sync")
    if not isinstance(selection, dict) or not selection:
        raise ExceptionError("the filter needs at least one field and value")
    for k, v in selection.items():
        field = str(k).split("|")[0]
        if not re.fullmatch(r"[A-Za-z0-9_@.]{1,120}", field):
            raise ExceptionError(f"not a field name: {k!r}")
        if field.startswith(("rule.", "data.", "agent.id", "full_log")):
            raise ExceptionError(f"{field}: a Wazuh 4.x field name does not exist on 5.x events")
        if v in (None, "", []):
            raise ExceptionError(f"{k}: a value is required")
        if "re" in str(k).split("|")[1:]:
            for p in v if isinstance(v, list) else [v]:
                try:
                    compile_pattern(str(p))
                except PatternError as e:
                    raise ExceptionError(f"{k}: {e}") from e
    det = deepcopy((resource or {}).get("detection") or {})
    cond = str(det.get("condition") or "").strip()
    if not cond:
        raise ExceptionError("the rule has no detection.condition")
    key = "filter_" + name
    if key in det:
        raise ExceptionError(f"the rule already has {key}; pick another name")
    det[key] = deepcopy(selection)
    det["condition"] = f"({cond}) and not {key}"
    out = deepcopy(resource)
    out["detection"] = det
    return out


def matches(selection: dict, doc: dict) -> bool:
    from ...migrate.check import _one
    try:
        return all(_one(str(k), v, doc) for k, v in selection.items())
    except PatternError as e:
        raise ExceptionError(str(e)) from e


def as_yaml(resource: dict) -> str:
    return yaml.safe_dump({"title": ((resource.get("metadata") or {}).get("title") or ""),
                           "detection": resource.get("detection"), "level": resource.get("level")},
                          sort_keys=False, allow_unicode=True)


# ------------------------------------------------------------------ B.3 what would it do
async def findings_of(ix: Any, sa_id: str, days: int = 14, size: int = WHATIF_SAMPLE) -> tuple[int, list[dict]]:
    since = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = await ix.search(FINDINGS, {"size": size, "sort": [{"@timestamp": "desc"}], "query": {"bool": {"filter": [
        {"term": {"wazuh.rule.id": sa_id}}, {"range": {"@timestamp": {"gte": since}}}]}}})
    total = r["hits"]["total"]
    return (total["value"] if isinstance(total, dict) else int(total)), [h["_source"] for h in r["hits"]["hits"]]


async def findings_since(ix: Any, sa_id: str, since: str, size: int = 2000) -> list[dict]:
    r = await ix.search(FINDINGS, {"size": size, "query": {"bool": {"filter": [
        {"term": {"wazuh.rule.id": sa_id}}, {"range": {"@timestamp": {"gte": since}}}]}}})
    return [h["_source"] for h in r["hits"]["hits"]]


def whatif(total: int, sample: list[dict], selection: dict, days: int = 14, warn_share: float = 0.5) -> dict:
    """How many findings the filter would have dropped, how many of them were high/critical, what stays."""
    dropped = [f for f in sample if matches(selection, f)]
    kept = [f for f in sample if not matches(selection, f)]
    n = len(sample) or 1
    share = len(dropped) / n
    est = round(total * share)

    def top(rows, field, k=5):
        c: dict[str, int] = {}
        for x in rows:
            v = _get(x, field)
            if v not in (None, ""):
                c[str(v)] = c.get(str(v), 0) + 1
        return sorted(c.items(), key=lambda t: -t[1])[:k]

    high = [f for f in dropped if str(_get(f, "wazuh.rule.level") or "").lower() in HIGH]
    warnings = []
    if share > warn_share:
        warnings.append(f"the filter would drop {share:.0%} of this rule's findings")
    for field in ("user.name", "orchestrator.namespace", "agent.name"):
        vals = top(dropped, field)
        if len(vals) > 1:
            warnings.append(f"it covers more than one {field}: " + ", ".join(v for v, _ in vals))
    return {"days": days, "total": total, "sampled": len(sample), "exact": len(sample) >= total,
            "dropped": est, "kept": total - est, "share": round(share, 4), "per_day": round(est / max(days, 1), 1),
            "dropped_high": round(total * len(high) / n), "kept_top": {f: top(kept, f, 3) for f in
                                                                  ("user.name", "orchestrator.namespace", "agent.name")},
            "warnings": warnings}


# ------------------------------------------------------------------ B.4 logtest events
def _event_of(finding: dict) -> dict:
    ev = deepcopy(finding)
    w = ev.get("wazuh") or {}
    for k in ("rule", "space"):
        w.pop(k, None)
    ev.pop("rule", None)
    return ev


def auto_tests(sample: list[dict], selection: dict) -> list[dict]:
    """One routine finding (the filter matches: the changed rule must NOT match it any more) and one finding
    outside the routine (the changed rule must still match it), as normalised events."""
    tests = []
    routine = next((f for f in sample if matches(selection, f)), None)
    other = next((f for f in sample if not matches(selection, f)), None)
    if routine:
        tests.append({"query": "routine finding", "expect": "no_match", "event": _event_of(routine)})
    if other:
        tests.append({"query": "finding outside the routine", "expect": "match", "event": _event_of(other)})
    return tests


# ------------------------------------------------------------------ D.2 fields that exist
async def unknown_fields(ix: Any, fields: list[str]) -> dict[str, str | None]:
    """Fields not mapped in the 5.x event indices → the closest mapped field (or None). Empty when the mapping
    cannot be read (demo, missing permission): the logtest still catches a wrong field."""
    import difflib
    names = sorted({str(f).split("|")[0] for f in fields if f})
    if not names:
        return {}
    try:
        r = await ix.request("GET", f"/{EVENTS}/_mapping/field/*")
    except Exception:  # noqa: BLE001 - optional check
        return {}
    known: set[str] = set()
    for idx in (r.values() if isinstance(r, dict) else []):
        if isinstance(idx, dict) and isinstance(idx.get("mappings"), dict):
            known |= set(idx["mappings"].keys())
    if not known:
        return {}
    out: dict[str, str | None] = {}
    for f in names:
        if f not in known:
            near = difflib.get_close_matches(f, sorted(known), n=1, cutoff=0.6)
            same_tail = [k for k in known if k.split(".")[0] == f.split(".")[0] and k.endswith(f.split(".")[-1])]
            out[f] = (near or same_tail or [None])[0]
            if out[f] is None and f.startswith("url."):
                out[f] = "url.path" if "url.path" in known else None
    return out
