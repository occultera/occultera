# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Content packages for Wazuh 5.x: your own integrations, decoders and Sigma rules, pushed through the indexer
Content Manager and tested with Log test before they go live.

A package is a folder (docs/wazuh5-content-packages.md)::

    package.yaml          integrations, the optional root decoder of the custom space, logtest settings
    decoders/*.yml        decoders as the Content Manager takes them (name, metadata, parse/normalize, parents)
    rules/*.yml           Sigma rules (title, logsource, detection, level, tags …)
    tests/*.jsonl         raw events, one per line, for ``logtest`` (optional)

Usage::

    python -m app.wazuh.v5.package check   ./my-package
    python -m app.wazuh.v5.package push    ./my-package --indexer https://indexer:9200 --user admin
    python -m app.wazuh.v5.package preview ./my-package draft
    python -m app.wazuh.v5.package promote ./my-package draft           # draft → test
    python -m app.wazuh.v5.package logtest ./my-package tests/k8s.jsonl
    python -m app.wazuh.v5.package promote ./my-package test --live    # test → custom (live) + detectors
    python -m app.wazuh.v5.package detectors ./my-package              # create/update the detectors only

The password comes from ``OCC_INDEXER_PASSWORD`` (never a command-line argument). Ids the Content Manager gives
back are kept in ``.occultera-state.json`` next to ``package.yaml``, so a second ``push`` updates instead of
creating copies, and a promote only ever carries this package's own changes (a Dashboard user's unfinished draft
stays where it is). Checked against Wazuh 5.0.0 GA.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

from .sigma import _4X_PREFIXES, SEVERITIES, STATUSES, _fields, _mitre, regex_problems

CM = "/_plugins/_content_manager"
SA = "/_plugins/_security_analytics"
EVENT_INDICES = ["wazuh-events-v5-access-management", "wazuh-events-v5-applications", "wazuh-events-v5-cloud-services",
                 "wazuh-events-v5-network-activity", "wazuh-events-v5-other", "wazuh-events-v5-security",
                 "wazuh-events-v5-system-activity", "wazuh-events-v5-unclassified"]
DETECTOR_INTERVAL = 2      # minutes, as the standard detectors
STATE = ".occultera-state.json"
CATEGORIES = ("access-management", "applications", "cloud-services", "network-activity", "other", "security",
              "system-activity", "unclassified")
RULE_KEYS = ("status", "level", "logsource", "detection", "tags", "falsepositives")


class PackageError(ValueError):
    pass


# ---------------------------------------------------------------- reading and checking (no network)
def _yaml(path: Path) -> dict:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise PackageError(f"{path}: {e}") from e
    if not isinstance(doc, dict):
        raise PackageError(f"{path}: not a YAML mapping")
    return doc


def rule_resource(doc: dict, src: str = "") -> tuple[dict, list[str], list[str]]:
    """A Sigma rule → ``(resource, errors, warnings)``. Unlike Occultera's own drafts (``sigma.analyse``) the
    ``logsource.product`` is kept: in a package it names the integration the rule belongs to."""
    errors: list[str] = []
    warnings: list[str] = []
    title = str(doc.get("title") or "").strip()
    if not title:
        errors.append("title is required")
    level = str(doc.get("level") or "").lower()
    if level not in SEVERITIES:
        errors.append(f"level must be one of {', '.join(SEVERITIES)}")
    if str(doc.get("status") or "experimental") not in STATUSES:
        errors.append(f"status must be one of {', '.join(STATUSES)}")
    det = doc.get("detection")
    if not isinstance(det, dict) or not isinstance(det.get("condition"), str):
        errors.append("detection with a condition is required")
        det = {}
    else:
        old = sorted({f for f in _fields(det) if f.startswith(_4X_PREFIXES)})
        if old:
            errors.append("Wazuh 4.x field names do not exist on 5.x: " + ", ".join(old))
        e, w = regex_problems(det)
        errors += e
        warnings += w
    tags = [str(t) for t in doc.get("tags") or []]
    bad = [t for t in tags if "." not in t]
    if bad:
        errors.append("tags must be dotted (attack.t1098): " + ", ".join(bad))
    refs = doc.get("references") or []
    res: dict[str, Any] = {
        "metadata": {"title": title, "author": str(doc.get("author") or ""),
                     "description": str(doc.get("description") or ""),
                     "references": [str(r) for r in refs] if isinstance(refs, list) else [],
                     "documentation": "", "date": str(doc.get("date") or ""), "modified": str(doc.get("modified") or "")},
        "enabled": bool(doc.get("enabled", True)),
    }
    for k in RULE_KEYS:
        if doc.get(k) is not None:
            res[k] = doc[k]
    res["level"] = level
    if doc.get("id"):
        res["sigma_id"] = str(doc["id"])
    mitre = _mitre(tags)
    if mitre:
        res["mitre"] = mitre
    return res, [f"{src}: {x}" for x in errors], [f"{src}: {x}" for x in warnings]


def load(folder: str | Path) -> dict:
    """Read and check a package: ``{"dir", "integrations", "decoders", "rules", "root_decoder", "logtest",
    "errors", "warnings"}``. Nothing is sent anywhere."""
    d = Path(folder)
    man = _yaml(d / "package.yaml")
    errors: list[str] = []
    warnings: list[str] = []
    decoders: dict[str, dict] = {}
    rules: dict[str, dict] = {}
    ints = man.get("integrations") or []
    if not ints:
        errors.append("package.yaml: integrations is empty")
    keys = set()
    for it in ints:
        k = str(it.get("key") or "")
        if not k or k in keys:
            errors.append(f"package.yaml: every integration needs a unique key (got {k!r})")
        keys.add(k)
        if str(it.get("category") or "") not in CATEGORIES:
            errors.append(f"package.yaml: integration {k}: category must be one of {', '.join(CATEGORIES)}")
        for f in it.get("decoders") or []:
            doc = _yaml(d / f)
            if not str(doc.get("name") or "").startswith("decoder/"):
                errors.append(f"{f}: name must look like decoder/<name>/0")
            decoders[f] = doc
        for f in it.get("rules") or []:
            res, e, w = rule_resource(_yaml(d / f), f)
            if res.get("logsource", {}).get("product") not in (None, it.get("title")):
                w.append(f"{f}: logsource.product is not the integration title {it.get('title')!r}")
            rules[f] = res
            errors += e
            warnings += w
    root = man.get("root_decoder")
    if root:
        decoders[root] = _yaml(d / root)
    return {"dir": d, "integrations": ints, "decoders": decoders, "rules": rules, "root_decoder": root,
            "logtest": man.get("logtest") or {}, "errors": errors, "warnings": warnings}


def own_changes(changes: dict, own: set[str]) -> tuple[dict, list[str]]:
    """Split a promote diff into this package's part and the ids that belong to someone else."""
    mine: dict[str, list] = {}
    foreign: list[str] = []
    for kind, items in (changes or {}).items():
        mine[kind] = []
        for x in items or []:
            if kind == "policy" or str(x.get("id")) in own:
                mine[kind].append(x)
            else:
                foreign.append(f"{kind}:{x.get('id')}")
    return mine, foreign


# ---------------------------------------------------------------- the Content Manager (network)
class Client:
    def __init__(self, url: str, user: str, password: str, verify: bool | str = True, timeout: float = 120):
        import httpx
        self.http = httpx.Client(base_url=url.rstrip("/"), auth=(user, password), verify=verify, timeout=timeout)

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        """A Content Manager call (``path`` relative to it); ``raw`` reaches any other indexer API."""
        return self.raw(method, CM + path, body)

    def raw(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        r = self.http.request(method, path, json=body)
        try:
            js = r.json()
        except ValueError:
            js = {"raw": r.text[:300]}
        return r.status_code, js


def _ok(code: int, js: Any, what: str) -> bool:
    good = 200 <= code < 300
    print(f"[{'OK ' if good else 'ERR'}] {code} {what}: {json.dumps(js, ensure_ascii=False)[:300]}")
    return good


def push(pkg: dict, cli: Client, state: dict) -> bool:
    """Create or update every integration, decoder and rule in the draft space, then the draft policy's root
    decoder. Decoders and rules are linked to their integration on the integration itself."""
    ok = True
    for it in pkg["integrations"]:
        ik = "int:" + it["key"]
        meta = {"title": it["title"], "author": str(it.get("author") or ""), "description": str(it.get("description") or ""),
                "documentation": "", "references": []}
        res = {"metadata": meta, "category": it["category"], "enabled": True}
        if ik in state:
            res.update({"decoders": [state[f"dec:{f}"] for f in it.get("decoders") or [] if f"dec:{f}" in state],
                        "rules": [state[f"rule:{f}"] for f in it.get("rules") or [] if f"rule:{f}" in state], "kvdbs": []})
            code, js = cli.call("PUT", f"/integrations/{state[ik]}", {"resource": res})
        else:
            code, js = cli.call("POST", "/integrations", {"resource": res})
            if 200 <= code < 300:
                state[ik] = js["message"]
        ok &= _ok(code, js, f"integration {it['title']}")
        if ik not in state:
            continue
        for kind, files, store in (("decoders", it.get("decoders") or [], pkg["decoders"]),
                                   ("rules", it.get("rules") or [], pkg["rules"])):
            for f in files:
                sk = ("dec:" if kind == "decoders" else "rule:") + f
                if sk in state:
                    code, js = cli.call("PUT", f"/{kind}/{state[sk]}", {"resource": store[f]})
                else:
                    code, js = cli.call("POST", f"/{kind}", {"integration": state[ik], "resource": store[f]})
                    if 200 <= code < 300:
                        state[sk] = js["message"]
                ok &= _ok(code, js, f"{kind[:-1]} {f}")
    root = pkg.get("root_decoder")
    if root:
        # the root decoder lives in the first integration (a decoder always belongs to one)
        sk = "dec:" + root
        first = "int:" + pkg["integrations"][0]["key"]
        if sk not in state and first in state:
            code, js = cli.call("POST", "/decoders", {"integration": state[first], "resource": pkg["decoders"][root]})
            if 200 <= code < 300:
                state[sk] = js["message"]
            ok &= _ok(code, js, f"root decoder {root}")
        elif sk in state:
            ok &= _ok(*cli.call("PUT", f"/decoders/{state[sk]}", {"resource": pkg["decoders"][root]}), f"root decoder {root}")
        if sk in state:
            pol = {"resource": {"metadata": {"title": "Custom space", "author": "Occultera", "description": "",
                                             "documentation": "", "references": []},
                                "root_decoder": state[sk], "enabled": True,
                                "index_unclassified_events": False, "index_discarded_events": False}}
            ok &= _ok(*cli.call("PUT", "/policy/draft", pol), "draft policy root decoder")
    return ok


def preview(cli: Client, state: dict, space: str) -> tuple[dict, list[str]]:
    code, js = cli.call("GET", f"/promote?space={space}")
    if not 200 <= code < 300:
        raise PackageError(f"promote preview of {space}: {code} {js}")
    return own_changes((js or {}).get("changes") or {}, set(state.values()))


def promote(cli: Client, state: dict, space: str, pkg: dict | None = None) -> bool:
    """Promote this package's changes; after test → custom also bring its detectors in step (``detectors``)."""
    mine, foreign = preview(cli, state, space)
    if foreign:
        print(f"[!] left in {space} (not this package): {', '.join(foreign)}")
    ok = True
    if not any(mine.values()):
        print(f"nothing of this package is pending in {space}")
    else:
        ok = _ok(*cli.call("POST", "/promote", {"space": space, "changes": mine}), f"promote {space}")
    if ok and space == "test" and pkg is not None:
        ok = detectors(pkg, cli, state)
    return ok


def _detector_body(title: str, rule_ids: list[str]) -> dict:
    return {"name": title, "detector_type": title, "enabled": True,
            "schedule": {"period": {"interval": DETECTOR_INTERVAL, "unit": "MINUTES"}},
            "inputs": [{"detector_input": {
                "description": "Custom-space rules of an Occultera content package (Wazuh 5.0 creates detectors "
                               "for the standard integrations only)",
                "indices": EVENT_INDICES, "custom_rules": [{"id": i} for i in rule_ids], "pre_packaged_rules": []}}],
            "threat_intel_enabled": False, "triggers": []}


def detectors(pkg: dict, cli: Client, state: dict) -> bool:
    """One Security Analytics detector per integration that has rules, named after the integration and running
    exactly its live rules (content ids). Wazuh 5.0.0 GA does not create detectors for custom-space integrations:
    without this the rules are live and nothing runs them. Re-running is safe (create, update or leave)."""
    code, js = cli.raw("POST", SA + "/detectors/_search", {"size": 500, "query": {"match_all": {}}})
    if not 200 <= code < 300:
        return _ok(code, js, "detector list")
    have = {(h.get("_source") or {}).get("name"): (h["_id"], h.get("_source") or {})
            for h in (js or {}).get("hits", {}).get("hits", [])}
    ok = True
    for it in pkg["integrations"]:
        title = it["title"]
        ids = [state[f"rule:{f}"] for f in it.get("rules") or [] if f"rule:{f}" in state]
        cur = have.get(title)
        if not ids:
            if cur:
                ok &= _ok(*cli.raw("DELETE", f"{SA}/detectors/{cur[0]}"), f"detector {title} (no rules left)")
            continue
        body = _detector_body(title, ids)
        if cur:
            inp = (cur[1].get("inputs") or [{}])[0].get("detector_input") or {}
            if sorted(c.get("id") for c in inp.get("custom_rules") or []) == sorted(ids) and cur[1].get("enabled"):
                print(f"[OK ] detector {title}: up to date ({len(ids)} rules)")
                continue
            ok &= _ok(*cli.raw("PUT", f"{SA}/detectors/{cur[0]}", body), f"detector {title} ({len(ids)} rules)")
        else:
            ok &= _ok(*cli.raw("POST", f"{SA}/detectors", body), f"detector {title} ({len(ids)} rules)")
    return ok


def logtest(pkg: dict, cli: Client, state: dict, events_file: Path, space: str = "test") -> list[dict]:
    """Every line of ``events_file`` through the full pipeline (decoders + rules) of ``space``. Returns
    ``[{"line", "ok", "matched": [titles], "fields": {...}}]``; the raw answers go next to the file."""
    lt = pkg["logtest"]
    ik = state.get("int:" + str(lt.get("integration") or pkg["integrations"][0]["key"]))
    out = []
    lines = [x for x in events_file.read_text(encoding="utf-8").splitlines() if x.strip()]
    for i, ev in enumerate(lines, 1):
        body: dict[str, Any] = {"space": space, "queue": int(lt.get("queue") or 1),
                                "location": str(lt.get("location") or "occultera"), "event": ev,
                                "trace_level": "ASSET_ONLY"}
        if ik:
            body["integration"] = ik
        code, js = cli.call("POST", "/logtest", body)
        m = (js or {}).get("message") if isinstance(js, dict) else None
        m = m if isinstance(m, dict) else {}
        det = m.get("detection") or {}
        norm = (m.get("normalization") or {}).get("output") or {}
        out.append({"line": i, "ok": 200 <= code < 300, "decoders": (norm.get("wazuh") or {}).get("integration", {}).get("decoders"),
                    "matched": [x.get("rule", {}).get("title") for x in det.get("matches") or []],
                    "conditions": [c for x in det.get("matches") or [] for c in x.get("matched_conditions") or []]})
        Path(f"{events_file}.result-{i}.json").write_text(json.dumps(js, ensure_ascii=False, indent=1), encoding="utf-8")
    return out


# ---------------------------------------------------------------- command line
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.wazuh.v5.package", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("check", "push", "preview", "promote", "logtest", "detectors"))
    ap.add_argument("package")
    ap.add_argument("arg", nargs="?", help="space (draft/test) for preview/promote, events file for logtest")
    ap.add_argument("--indexer", default=os.environ.get("OCC_INDEXER_URL", "https://localhost:9200"))
    ap.add_argument("--user", default=os.environ.get("OCC_INDEXER_USER", "admin"))
    ap.add_argument("--ca", help="CA file of the indexer certificate")
    ap.add_argument("--insecure", action="store_true", help="do not verify the indexer certificate (lab only)")
    ap.add_argument("--live", action="store_true", help="required to promote test → custom (live)")
    a = ap.parse_args(argv)
    pkg = load(a.package)
    for w in pkg["warnings"]:
        print("[warn]", w)
    for e in pkg["errors"]:
        print("[error]", e)
    if a.command == "check" or pkg["errors"]:
        print(f"{len(pkg['decoders'])} decoder(s), {len(pkg['rules'])} rule(s), {len(pkg['errors'])} error(s)")
        return 1 if pkg["errors"] else 0
    pw = os.environ.get("OCC_INDEXER_PASSWORD")
    if not pw:
        print("set OCC_INDEXER_PASSWORD", file=sys.stderr)
        return 2
    cli = Client(a.indexer, a.user, pw, verify=False if a.insecure else (a.ca or True))
    sp = Path(a.package) / STATE
    state = json.loads(sp.read_text()) if sp.exists() else {}
    try:
        if a.command == "push":
            return 0 if push(pkg, cli, state) else 1
        if a.command == "preview":
            mine, foreign = preview(cli, state, a.arg or "draft")
            print(json.dumps({"this_package": mine, "not_this_package": foreign}, indent=1))
            return 0
        if a.command == "promote":
            space = a.arg or "draft"
            if space not in ("draft", "test"):
                print("space must be draft or test", file=sys.stderr)
                return 2
            if space == "test" and not a.live:
                print("test → custom puts the package live: add --live", file=sys.stderr)
                return 2
            return 0 if promote(cli, state, space, pkg) else 1
        if a.command == "detectors":
            return 0 if detectors(pkg, cli, state) else 1
        res = logtest(pkg, cli, state, Path(a.package) / (a.arg or ""))
        for r in res:
            print(f"line {r['line']}: {'OK' if r['ok'] else 'ERR'}  decoders={r['decoders']}  matched={r['matched']}")
        return 0 if all(r["ok"] for r in res) else 1
    finally:
        sp.write_text(json.dumps(state, indent=1))


if __name__ == "__main__":
    raise SystemExit(main())
