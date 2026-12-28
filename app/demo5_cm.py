# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Demo stand-in for the Wazuh 5.x indexer Content Manager and Security Analytics, so "Approve and deploy" works
in the 5.x demo environment exactly as against a 5.0 server (app/wazuh/v5/content.py talks to it).

Content lives in three spaces (draft → test → custom); a promote copies one space onto the next. Every space has
its own Security Analytics rule id, as in 5.0.0-rc2. Logtest evaluates the Sigma-style detection on the event.
When a detector starts, its rules run once over the demo events of the last 30 days and what they match becomes
findings in ``wazuh-findings-v5-*`` — so a deployed rule shows up on the dashboard and in the watch.
In memory only; a restart resets it with the rest of the demo.
"""
from __future__ import annotations

import re
import uuid
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any

from .demo_engine import _match
from .migrate.check import _one
from .saferegex import PatternError
from .wazuh.v5.content import CM, INTEGRATIONS_INDEX, RULES_INDEX, SA
from .wazuh.v5.schema import LEVEL, V5

NS = uuid.UUID("6f1c5c2e-6c43-4d0f-9a43-0ccc17e7a001")
SPACES = ("draft", "test", "custom")
NEXT = {"draft": "test", "test": "custom"}
_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


# ------------------------------------------------------------------ Sigma condition
def selection_matches(block: Any, doc: dict) -> bool:
    if isinstance(block, list):                              # a list of maps: any of them
        return any(selection_matches(b, doc) for b in block)
    if not isinstance(block, dict):
        return False
    try:
        return all(_one(str(k), v, doc) for k, v in block.items())
    except PatternError:                                     # as on a real indexer: such a rule never matches
        return False


def detection_matches(det: dict, doc: dict) -> bool:
    """``detection`` (named selections + ``condition``) on one event: and / or / not, parentheses,
    ``1 of x*`` / ``all of x*`` / ``... of them``."""
    sels = {k: v for k, v in det.items() if k != "condition"}
    toks = _TOKEN.findall(str(det.get("condition") or ""))
    pos = 0

    def peek() -> str:
        return toks[pos].lower() if pos < len(toks) else ""

    def take() -> str:
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def names(pat: str) -> list[str]:
        if pat.lower() == "them":
            return list(sels)
        return [n for n in sels if re.fullmatch(re.escape(pat).replace(r"\*", ".*"), n)]

    def atom() -> bool:
        t = take()
        if t == "(":
            v = expr()
            take()
            return v
        if t.lower() == "not":
            return not atom()
        if t.lower() in ("1", "all") and peek() == "of":
            take()
            hits = [selection_matches(sels[n], doc) for n in names(take())]
            return any(hits) if t == "1" else bool(hits) and all(hits)
        return t in sels and selection_matches(sels[t], doc)

    def conj() -> bool:
        v = atom()
        while peek() == "and":
            take()
            v = atom() and v
        return v

    def expr() -> bool:
        v = conj()
        while peek() == "or":
            take()
            v = conj() or v
        return v

    return bool(toks) and expr()


# ------------------------------------------------------------------ the stand-in
class FakeContentManager:
    """``request`` / ``search`` / ``close`` as the indexer client ``ContentManager`` uses."""

    def __init__(self, events_ix: Any = None):
        self.ix = events_ix                                  # the FakeV5Indexer: events in, findings out
        self.spaces: dict[str, dict[str, dict]] = {s: {"rules": {}, "integrations": {}} for s in SPACES}
        self.detectors: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []

    async def close(self) -> None:
        pass

    @staticmethod
    def sa_id(space: str, rid: str) -> str:
        return str(uuid.uuid5(NS, f"{space}/{rid}"))

    def _draft(self) -> dict[str, dict]:
        return self.spaces["draft"]

    def _changes(self, space: str) -> dict:
        a, b = self.spaces[space], self.spaces[NEXT[space]]
        out: dict[str, list] = {}
        for kind in ("integrations", "rules"):
            ch = [{"operation": "add" if k not in b[kind] else "update", "id": k}
                  for k, v in a[kind].items() if b[kind].get(k) != v]
            ch += [{"operation": "remove", "id": k} for k in b[kind] if k not in a[kind]]
            out[kind] = ch
        return out

    def _err(self, msg: str, status: int = 400) -> dict:
        return {"status": status, "message": msg}

    async def request(self, method: str, path: str, body: Any = None, params: dict | None = None) -> Any:
        self.calls.append((method, path))
        body = body or {}
        d = self._draft()
        if path == CM + "/integrations" and method == "POST":
            iid = str(uuid.uuid4())
            d["integrations"][iid] = {"id": iid, "metadata": deepcopy(body["resource"]["metadata"]), "rules": []}
            return {"status": 201, "message": iid}
        if path.startswith(CM + "/integrations/") and method == "DELETE":
            iid = path.rsplit("/", 1)[1]
            if d["integrations"].get(iid, {}).get("rules"):
                return self._err("the integration still has rules")
            d["integrations"].pop(iid, None)
            return {"status": 200, "message": iid}
        if path == CM + "/rules" and method == "POST":
            integ = d["integrations"].get(body.get("integration", ""))
            if integ is None:
                return self._err("integration not found in the draft space", 404)
            rid = str(uuid.uuid4())
            d["rules"][rid] = {"id": rid, "integration": integ["id"], **deepcopy(body["resource"])}
            integ["rules"] = [*integ["rules"], rid]
            return {"status": 201, "message": rid}
        if path.startswith(CM + "/rules/"):
            rid = path.rsplit("/", 1)[1]
            if rid not in d["rules"]:
                return self._err("rule not found in the draft space", 404)
            if method == "PUT":
                d["rules"][rid] = {"id": rid, "integration": body["integration"], **deepcopy(body["resource"])}
                return {"status": 200, "message": rid}
            if method == "DELETE":
                integ = d["integrations"].get(d["rules"].pop(rid)["integration"])
                if integ:
                    integ["rules"] = [x for x in integ["rules"] if x != rid]
                return {"status": 200, "message": rid}
        if path == CM + "/promote":
            space = (params or {}).get("space") or body.get("space")
            if space not in NEXT:
                return self._err("only the draft and test spaces can be promoted")
            if method == "GET":
                return {"changes": self._changes(space)}
            used = {r for det in self.detectors.values() for r in self._detector_rules(det)}
            if space == "test" and used - set(self.spaces["test"]["rules"]):
                return self._err("a detector would be left without its rules")
            src, dst = self.spaces[space], self.spaces[NEXT[space]]
            for kind in ("integrations", "rules"):     # only what the request lists, as the real endpoint
                for c in (body.get("changes") or {}).get(kind) or []:
                    k = c.get("id")
                    if c.get("operation") == "remove":
                        dst[kind].pop(k, None)
                    elif k in src[kind]:
                        dst[kind][k] = deepcopy(src[kind][k])
            return {"status": 200, "message": "Promotion completed successfully"}
        if path == CM + "/logtest/detection":
            sp = self.spaces[body.get("space", "test")]
            integ = sp["integrations"].get(body.get("integration", ""))
            if integ is None:
                return self._err("integration not found in the " + body.get("space", "test") + " space", 404)
            ev = body.get("input") or {}
            hits = [{"rule": {"id": r, "title": sp["rules"][r]["metadata"]["title"]}, "matched_conditions": []}
                    for r in integ["rules"] if r in sp["rules"] and detection_matches(sp["rules"][r]["detection"], ev)]
            return {"status": 200, "message": {"matches": hits}}
        if path == SA + "/rules/_search":
            return {"hits": {"hits": [{"_id": self.sa_id(s, rid), "_source": {"document": {"id": rid}, "space": s}}
                                      for s in SPACES for rid in self.spaces[s]["rules"]]}}
        if path == SA + "/detectors/_search":
            return {"hits": {"hits": [{"_id": k, "_source": deepcopy(v)} for k, v in self.detectors.items()]}}
        if path == SA + "/detectors" and method == "POST":
            missing = [r for r in self._detector_rules(body) if r not in self.spaces["custom"]["rules"]]
            if missing:
                return self._err("custom rules not found: " + ", ".join(missing), 404)
            k = str(uuid.uuid4())
            self.detectors[k] = deepcopy(body)
            self._detect(self._detector_rules(body))
            return {"_id": k}
        if path.startswith(SA + "/detectors/"):
            k = path.rsplit("/", 1)[1]
            if method == "DELETE":
                self.detectors.pop(k, None)
                return {"result": "deleted"}
            if method == "PUT" and k in self.detectors:
                self.detectors[k] = deepcopy(body)
                self._detect(self._detector_rules(body))
                return {"_id": k}
        return self._err(f"demo: {method} {path} is not part of the Content Manager stand-in", 404)

    @staticmethod
    def _detector_rules(det: dict) -> list[str]:
        return [c.get("id") for c in det["inputs"][0]["detector_input"].get("custom_rules") or []]

    def _docs(self, index: str) -> list[dict]:
        kind = "rules" if index == RULES_INDEX else "integrations" if index == INTEGRATIONS_INDEX else ""
        return [{"document": deepcopy(v), "space": {"name": s}} for s in SPACES
                for v in (self.spaces[s][kind].values() if kind else [])]

    async def search(self, index: str, body: dict) -> dict:
        docs = [x for x in self._docs(index) if _match(x, body.get("query") or {})]
        return {"hits": {"total": {"value": len(docs)}, "hits": [{"_source": x} for x in docs[: body.get("size", 10)]]}}

    def _detect(self, rule_ids: list[str]) -> int:
        """Run live rules once over the demo events of the last 30 days; matches become findings."""
        if self.ix is None:
            return 0
        since = (datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S")
        seen = {(f["wazuh"]["rule"]["id"], (f.get("wazuh") or {}).get("event", {}).get("id"))
                for f in self.ix.findings}
        n = 0
        for rid in rule_ids:
            r = self.spaces["custom"]["rules"].get(rid)
            if not r:
                continue
            sa = self.sa_id("custom", rid)
            for ev in self.ix.events:
                if ev["@timestamp"] < since or not detection_matches(r["detection"], ev):
                    continue
                eid = str(uuid.uuid5(NS, sa + ev["@timestamp"] + str(ev.get("message"))))
                if (sa, eid) in seen:
                    continue
                f = deepcopy(ev)
                f["wazuh"]["rule"] = {"id": sa, "title": r["metadata"]["title"], "level": r["level"],
                                      "tags": [r["level"], *r.get("tags", [])], "status": r.get("status", ""),
                                      **({"mitre": r["mitre"]} if r.get("mitre") else {})}
                f["wazuh"]["space"], f["wazuh"]["event"] = {"name": "custom"}, {"id": eid}
                f[LEVEL] = V5.level_of(r["level"])
                self.ix.findings.append(f)
                n += 1
        self.ix.findings.sort(key=lambda x: x["@timestamp"])
        return n
