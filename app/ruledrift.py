# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x: where custom rules differ — between the Content Manager spaces and against the package files.

* spaces: every custom rule's content hash in draft / test / custom, and the changes still waiting for a promote
  (a fix that was written to draft but never promoted is the classic "it is fixed but not live");
* package: the Sigma YAML in ``rule_deploy.package_dir`` against the live rules — in the files but not live,
  live but not in the files, and different (for example a filter that is only in the YAML).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .wazuh.v5 import exceptions as X
from .wazuh.v5.content import CM, RULES_INDEX


def _det(d: Any) -> str:
    return json.dumps(d or {}, sort_keys=True, default=str)


def load_package(package_dir: str | None) -> list[dict]:
    """``{file, id, title, detection, level}`` for every Sigma YAML rule under the package directory."""
    if not package_dir or not Path(package_dir).is_dir():
        return []
    base = Path(package_dir)
    out = []
    for p in sorted(base.rglob("*.y*ml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("detection"), dict) and doc.get("title"):
            out.append({"file": str(p.relative_to(base)), "id": str(doc.get("id") or ""), "title": doc["title"],
                        "detection": doc["detection"], "level": doc.get("level")})
    return out


def compare_package(pkg: list[dict], live: list[dict]) -> dict:
    """``live``: ``{content_id, sigma_id, title, resource}`` of the custom-space rules."""
    by_id = {r["sigma_id"]: r for r in live if r.get("sigma_id")}
    by_title = {r["title"]: r for r in live}
    seen: set[str] = set()
    missing, differs = [], []
    for f in pkg:
        r = by_id.get(f["id"]) or by_title.get(f["title"])
        if not r:
            missing.append({"file": f["file"], "title": f["title"]})
            continue
        seen.add(r["content_id"])
        ld = (r["resource"] or {}).get("detection") or {}
        if _det(f["detection"]) != _det(ld):
            only_file = sorted(set(f["detection"]) - set(ld))
            only_live = sorted(set(ld) - set(f["detection"]))
            differs.append({"file": f["file"], "title": f["title"], "content_id": r["content_id"],
                            "only_in_file": only_file, "only_live": only_live})
    extra = [{"title": r["title"], "content_id": r["content_id"]} for r in live
             if r["content_id"] not in seen and not str(r.get("integration") or "").startswith("occultera-")]
    return {"not_live": missing, "not_in_files": extra, "differs": differs}


class RuleDriftMixin:
    async def _custom_rules(self, ix: Any) -> dict[str, dict[str, dict]]:
        """space → content id → rule document, for every custom rule (standard rules are not in these spaces)."""
        r = await ix.search(RULES_INDEX, {"size": 1000, "query": {"bool": {"filter": [
            {"terms": {"space.name": ["draft", "test", "custom"]}}]}}})
        out: dict[str, dict[str, dict]] = {"draft": {}, "test": {}, "custom": {}}
        for h in r["hits"]["hits"]:
            src = h["_source"]
            sp = str((src.get("space") or {}).get("name") or "")
            doc = src.get("document") or {}
            if sp in out and doc.get("id"):
                out[sp][str(doc["id"])] = doc
        return out

    async def drift_overview(self, env_id: str) -> dict:
        rt = self.get(env_id)  # type: ignore[attr-defined]
        ix = self._x_reader(rt)  # type: ignore[attr-defined]
        try:
            spaces = await self._custom_rules(ix)
            pending = {}
            for sp in ("draft", "test"):
                try:
                    ch = (await ix.request("GET", CM + "/promote", params={"space": sp}) or {}).get("changes") or {}
                except RuntimeError:
                    ch = {}
                pending[sp] = sum(len(v or []) for v in ch.values()) if isinstance(ch, dict) else 0
        finally:
            await self._x_close(ix, rt)  # type: ignore[attr-defined]
        rules = []
        for cid in sorted(set().union(*[set(v) for v in spaces.values()])):
            docs = {sp: spaces[sp].get(cid) for sp in spaces}
            res = X.resource_of(docs["custom"] or docs["test"] or docs["draft"] or {})
            hashes = {sp: X.digest(X.resource_of(d)) if d else "" for sp, d in docs.items()}
            present = [h for h in hashes.values() if h]
            rules.append({"content_id": cid, "title": (res.get("metadata") or {}).get("title") or res.get("title"),
                          "hashes": hashes, "in_sync": len(set(present)) == 1 and bool(hashes["custom"]),
                          "filters": X.filters_of(res), "live": bool(hashes["custom"]),
                          "sigma_id": (docs["custom"] or {}).get("sigma_id")})
        live = [{"content_id": r["content_id"], "sigma_id": r["sigma_id"], "title": r["title"],
                 "resource": X.resource_of(spaces["custom"][r["content_id"]])} for r in rules if r["live"]]
        pkg = load_package(rt.env.rule_deploy.package_dir)
        package = compare_package(pkg, live) if rt.env.rule_deploy.package_dir else None
        warnings = []
        if pending["draft"] or pending["test"]:
            warnings.append(f"{pending['draft']} change(s) in draft and {pending['test']} in test not promoted")
        unsynced = [r for r in rules if not r["in_sync"]]
        if unsynced:
            warnings.append(f"{len(unsynced)} custom rule(s) differ between draft, test and custom")
        if package and (package["differs"] or package["not_live"]):
            warnings.append(f"package: {len(package['differs'])} rule(s) differ from the live ones, "
                            f"{len(package['not_live'])} not live")
        return {"pending": pending, "rules": rules, "package": package, "warnings": warnings,
                "package_dir": rt.env.rule_deploy.package_dir}

    async def drift_for(self, env_id: str, t: dict) -> dict:
        """One rule (as ``exceptions.resolve`` returns it): spaces in sync, and its package file against live."""
        rt = self.get(env_id)  # type: ignore[attr-defined]
        hashes = t.get("spaces") or {}
        present = [h for h in hashes.values() if h]
        out: dict = {"spaces": hashes, "in_sync": len(set(present)) == 1}
        pkg = load_package(rt.env.rule_deploy.package_dir)
        if pkg and t.get("resource"):
            cmp = compare_package([f for f in pkg if f["file"] == t.get("file")],
                                  [{"content_id": t["content_id"], "sigma_id": t.get("sigma_id"), "title": t["title"],
                                    "resource": t["resource"]}])
            out["package"] = ("differs: " + json.dumps(cmp["differs"][0], ensure_ascii=False)) if cmp["differs"] \
                else ("same" if t.get("file") else "no file")
        return out
