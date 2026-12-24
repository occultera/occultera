# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Open vulnerabilities of one Wazuh environment, sent to DefectDojo (Generic Findings Import, reimport).

    python -m app.dojo --env prod                      # dry run: counts and samples, nothing is sent
    python -m app.dojo --env prod --out findings.json  # … and write the file DefectDojo would get
    python -m app.dojo --env prod --send               # send it (needs defectdojo.enabled: true)

A reimport closes every finding that is missing from the file, so an incomplete file would close open
vulnerabilities. The export therefore stops, sending nothing, when a shard failed, when fewer documents came back
than were counted, when nothing was found, or when the number dropped by more than ``max_drop_percent``.

DefectDojo matches generic findings by a hash of their content, not by ``unique_id_from_tool``. Title, description
and host are therefore built from identity only (CVE, package, agent, environment): a new package version or a
reworded CVE text must not turn a risk-accepted finding into a new one.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime
from typing import Any

import httpx

from .config import DefectDojoCfg, Environment
from .i18n import t
from .notify import plain_message
from .notify import send as notify_send
from .stale_os import find, split
from .store import now_iso
from .wazuh.schema import VULN_DESC, VULN_PUBLISHED, VULN_REF, VULN_SCORE, VULN_SCORE_VERSION, S, dig

log = logging.getLogger("wdt")

SCAN_TYPE = "Generic Findings Import"
SEVERITIES = ("Critical", "High", "Medium", "Low")
PAGE = 10_000          # index.max_result_window of OpenSearch
STATE = "defectdojo"


class DojoError(RuntimeError):
    """The export stopped; nothing was sent unless the message says otherwise."""


# ------------------------------------------------------------------ read
def wanted(min_severity: str) -> tuple[str, ...]:
    return SEVERITIES[: SEVERITIES.index(min_severity) + 1]


async def _search(ix: Any, index: str, body: dict) -> dict:
    r = await ix.search(index, body)
    failed = int((r.get("_shards") or {}).get("failed") or 0)
    if failed:
        raise DojoError(f"{failed} shard(s) of `{index}` failed; the list would be incomplete")
    return r


async def _agent_docs(ix: Any, index: str, agent: str, sevs: list[str]) -> list[dict]:
    """Every vulnerability of one agent: one query, or one per severity above the result window."""
    r = await _search(ix, index, {
        "size": PAGE, "query": {"bool": {"filter": [{"term": {S.AGENT_NAME: agent}}, {"terms": {S.VULN_SEV: sevs}}]}},
        "_source": [S.AGENT_ID, S.AGENT_NAME, S.PKG_NAME, S.PKG_VERSION, S.VULN_ID, S.VULN_SEV, S.VULN_DETECTED,
                    VULN_DESC, VULN_REF, VULN_SCORE, VULN_SCORE_VERSION, VULN_PUBLISHED]})
    total, hits = int(r["hits"]["total"]["value"]), r["hits"]["hits"]
    if len(hits) == total:
        return [h["_source"] for h in hits]
    if total <= PAGE or len(sevs) == 1:
        raise DojoError(f"agent {agent}: {len(hits)} of {total} vulnerabilities could be read")
    out: list[dict] = []
    for s in sevs:
        out += await _agent_docs(ix, index, agent, [s])
    return out


async def read(ix: Any, index: str, min_severity: str) -> tuple[list[dict], int]:
    """(documents, documents without an agent name). Raises DojoError when the read is not complete."""
    sevs = [x for s in wanted(min_severity) for x in (s, s.lower())]
    r = await _search(ix, index, {"size": 0, "query": {"bool": {"filter": [{"terms": {S.VULN_SEV: sevs}}]}},
                                  "aggs": {"a": {"terms": {"field": S.AGENT_NAME, "size": PAGE}}}})
    agg = r["aggregations"]["a"]
    if agg.get("sum_other_doc_count"):
        raise DojoError(f"more than {PAGE} agents: not supported")
    docs: list[dict] = []
    for b in agg["buckets"]:
        docs += await _agent_docs(ix, index, b["key"], sevs)
    return docs, int(r["hits"]["total"]["value"]) - sum(int(b["doc_count"]) for b in agg["buckets"])


# ------------------------------------------------------------------ findings
def _day(v: Any) -> str | None:
    m = re.match(r"\d{4}-\d{2}-\d{2}", str(v or ""))
    return m.group(0) if m else None


def _host(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "-", name).strip("-.") or "unknown"


def _score(doc: dict) -> float | None:
    """The base score when it is CVSS v3 (DefectDojo has no field for v2)."""
    if not str(dig(doc, VULN_SCORE_VERSION) or "").startswith("3"):
        return None
    try:
        n = float(dig(doc, VULN_SCORE))
    except (TypeError, ValueError):
        return None
    return n if 0 < n <= 10 else None


def findings(env_id: str, docs: list[dict]) -> tuple[list[dict], int]:
    """(DefectDojo findings, documents without a CVE or package). One finding per agent, CVE and package."""
    groups: dict[tuple[str, str, str], list[dict]] = {}
    skipped = 0
    for d in docs:
        agent, cve, pkg = (str(dig(d, f) or "").strip() for f in (S.AGENT_NAME, S.VULN_ID, S.PKG_NAME))
        if agent and cve and pkg:
            groups.setdefault((agent, cve, pkg), []).append(d)
        else:
            skipped += 1
    out = []
    for (agent, cve, pkg), ds in sorted(groups.items()):
        top = min(ds, key=lambda d: SEVERITIES.index(str(dig(d, S.VULN_SEV)).capitalize()))
        versions = sorted({str(dig(d, S.PKG_VERSION)) for d in ds if dig(d, S.PKG_VERSION)})
        f: dict[str, Any] = {
            "title": f"{cve}: {pkg} on {agent}"[:500],
            "severity": str(dig(top, S.VULN_SEV)).capitalize(),
            "description": f"Wazuh reports {cve} in package {pkg} on agent {agent} (environment {env_id}).",
            "unique_id_from_tool": hashlib.sha256("\0".join((env_id, agent, cve, pkg)).encode()).hexdigest(),
            "vuln_id_from_tool": cve,
            "vulnerability_ids": [cve],
            "component_name": pkg,
            "endpoints": [{"host": _host(agent)}],
            "tags": ["wazuh", env_id],
            "active": True,
        }
        seen = [x for x in (_day(dig(d, S.VULN_DETECTED)) for d in ds) if x]
        optional = {
            "date": min(seen) if seen else None,
            "publish_date": _day(dig(top, VULN_PUBLISHED)),
            "impact": str(dig(top, VULN_DESC) or "")[:8000],
            "references": str(dig(top, VULN_REF) or "").replace(", ", "\n")[:4000],
            "cvssv3_score": _score(top),
            "steps_to_reproduce": f"Installed version: {', '.join(versions)}" if versions else None,
        }
        out.append(f | {k: v for k, v in optional.items() if v})
    return out, skipped


# ------------------------------------------------------------------ DefectDojo
class Dojo:
    def __init__(self, cfg: DefectDojoCfg, transport: httpx.AsyncBaseTransport | None = None):
        self.cfg = cfg
        self._c = httpx.AsyncClient(base_url=cfg.url.rstrip("/"), verify=cfg.ca_file or cfg.verify_tls,
                                    timeout=httpx.Timeout(cfg.timeout, connect=10), transport=transport,
                                    headers={"Authorization": f"Token {cfg.token}"})

    async def close(self) -> None:
        await self._c.aclose()

    async def _json(self, method: str, path: str, **kw: Any) -> dict:
        try:
            r = await self._c.request(method, path, **kw)
        except httpx.TimeoutException as e:
            hint = "; the import may still be running, check the test in DefectDojo" if method == "POST" else ""
            raise DojoError(f"DefectDojo did not answer within {self.cfg.timeout:.0f}s{hint}") from e
        except httpx.HTTPError as e:
            raise DojoError(f"cannot reach DefectDojo ({self.cfg.url}): {e}") from e
        if r.status_code >= 300:
            raise DojoError(f"DefectDojo {r.status_code} {method} {path}: {r.text[:300]}")
        try:
            d = r.json()
        except ValueError as e:
            raise DojoError(f"DefectDojo {method} {path}: the answer is not JSON (is the URL right?)") from e
        return d if isinstance(d, dict) else {}

    async def preflight(self) -> str:
        """The product type must exist: creating it silently would hide a typo in its name."""
        d = await self._json("GET", "/api/v2/product_types/", params={"name": self.cfg.product_type})
        if not any(x.get("name") == self.cfg.product_type for x in d.get("results") or []):
            raise DojoError(f"product type {self.cfg.product_type!r} does not exist in DefectDojo, "
                            "or this token may not see it")
        return f"{self.cfg.url} — product type {self.cfg.product_type!r} found"

    async def reimport(self, items: list[dict], product: str, test_title: str) -> dict:
        body = json.dumps({"findings": items}, ensure_ascii=False).encode()
        return await self._json("POST", "/api/v2/reimport-scan/", data={
            "scan_type": SCAN_TYPE, "product_type_name": self.cfg.product_type, "product_name": product,
            "engagement_name": self.cfg.engagement, "test_title": test_title, "auto_create_context": "true",
            "close_old_findings": "true", "do_not_reactivate": "false", "push_to_jira": "false",
            "minimum_severity": "Info"}, files={"file": ("occultera-wazuh.json", body, "application/json")})


def names(env: Environment) -> tuple[str, str]:
    """(product, test title) of an environment."""
    return env.defectdojo.product or f"Wazuh - {env.name}", f"occultera-{env.id}"


def guard(count: int, prev: dict | None, target: str, max_drop: int) -> None:
    before = int(prev.get("count") or 0) if prev and prev.get("target") == target else 0
    if not count:
        raise DojoError("no vulnerabilities found (wrong index, missing read permission or min_severity too high?)")
    if before and count < before * (100 - max_drop) / 100:
        raise DojoError(f"only {count} findings, {before} were sent last time (more than {max_drop}% fewer); "
                        "DefectDojo would close the rest. Check Wazuh, then run once with --allow-drop")


# ------------------------------------------------------------------ runtime
class DojoMixin:
    async def dojo_export(self, env_id: str, send: bool = False, allow_drop: bool = False,
                          transport: httpx.AsyncBaseTransport | None = None) -> dict:
        """Read, build and check the findings; send them only with ``send``."""
        rt = self.get(env_id)                                # type: ignore[attr-defined]
        env: Environment = rt.env
        cfg = env.defectdojo
        if send and not cfg.enabled:
            raise DojoError(f"defectdojo.enabled is false for {env_id}")
        docs, no_agent = await read(rt.ix, env.vuln_index, cfg.min_severity)
        docs, old = split(docs, await find(rt.ix, rt.api, env.vuln_index))   # Windows builds the server no longer runs
        gone = len(findings(env.id, old)[0])
        items, skipped = findings(env.id, docs)
        product, title = names(env)
        target = "|".join((cfg.url.rstrip("/"), product, cfg.engagement, title))
        sev = {s: sum(1 for f in items if f["severity"] == s) for s in wanted(cfg.min_severity)}
        out: dict[str, Any] = {"env": env_id, "documents": len(docs), "count": len(items), "severity": sev,
                               "skipped": no_agent + skipped, "out_of_date": gone, "product": product, "test": title, "sent": False,
                               "problem": None, "defectdojo": None, "findings": items}
        prev = await rt.repo.get_state(STATE)
        try:
            guard(len(items) + gone, prev, target,     # an explained drop is no reason to stop
                  100 if allow_drop else cfg.max_drop_percent)
        except DojoError as e:
            if send:
                raise
            out["problem"] = str(e)
        if not (cfg.url and cfg.token):
            return out
        dojo = Dojo(cfg, transport or self.notify_transport)     # type: ignore[attr-defined]
        try:
            out["defectdojo"] = await dojo.preflight()
            if send:
                r = await dojo.reimport(items, product, title)
                out |= {"sent": True, "test_id": r.get("test_id") or r.get("test"), "statistics": r.get("statistics")}
        except DojoError as e:
            if send:
                raise
            out["problem"] = out["problem"] or str(e)
        finally:
            await dojo.close()
        if out["sent"]:
            await rt.repo.put_state(STATE, {**(prev or {}), "count": len(items), "target": target,
                                            "sent_at": now_iso(), "test_id": out["test_id"], "error": None})
        return out

    async def _dojo_scheduled(self, env_id: str) -> None:
        try:
            r = await self.dojo_export(env_id, send=True)
            log.info("%s: %d findings sent to DefectDojo (test %s)", env_id, r["count"], r.get("test_id"))
        except Exception as e:  # noqa: BLE001 — a silent failure would leave DefectDojo out of date unnoticed
            log.error("%s: DefectDojo export failed: %s", env_id, e)
            env = self.get(env_id).env                       # type: ignore[attr-defined]
            await self._dojo_failed(env_id, e)
            cfg = self.settings.notify_for(env)              # type: ignore[attr-defined]
            if cfg.enabled and cfg.channels:
                lang = self.lang(env)                        # type: ignore[attr-defined]
                await notify_send(cfg, plain_message(t(lang, "dojo.failed", env=env.name), [str(e)[:500]]),
                                  transport=self.notify_transport)  # type: ignore[attr-defined]

    async def _dojo_failed(self, env_id: str, e: Exception) -> None:
        """The Connections page shows the failure until the next successful send."""
        try:
            repo = self.get(env_id).repo                     # type: ignore[attr-defined]
            await repo.put_state(STATE, {**(await repo.get_state(STATE) or {}), "error": str(e)[:500]})
        except Exception as e2:  # noqa: BLE001 — the message below must still go out
            log.warning("%s: the failed DefectDojo export could not be stored: %s", env_id, e2)

    async def _dojo_tick(self) -> None:
        now = datetime.now(self.tz)                          # type: ignore[attr-defined]
        for env_id, rt in self.envs.items():                 # type: ignore[attr-defined]
            cfg = rt.env.defectdojo
            if not (cfg.enabled and cfg.time) or now.strftime("%H:%M") < cfg.time:
                continue
            key, day = f"dojo:{env_id}:{now:%Y-%m-%d}", f"{now:%Y-%m-%d}"
            if key in self._fired:                           # type: ignore[attr-defined]
                continue
            prev = await rt.repo.get_state(STATE) or {}
            self._fired.add(key)                             # type: ignore[attr-defined]
            if prev.get("day") == day:                       # already tried today, before a restart
                continue
            await rt.repo.put_state(STATE, {**prev, "day": day})
            task = asyncio.create_task(self._dojo_scheduled(env_id))
            self._tasks.add(task)                            # type: ignore[attr-defined]
            task.add_done_callback(self._tasks.discard)      # type: ignore[attr-defined]


# ------------------------------------------------------------------ command line
async def _main(a: argparse.Namespace) -> int:
    from .config import config_path, load_settings
    from .runtime import Runtime, demo_enabled
    rt = Runtime(load_settings(config_path(demo_enabled())), demo=demo_enabled())
    try:
        await rt.resolve_wazuh_versions()
        r = await rt.dojo_export(a.env, send=a.send, allow_drop=a.allow_drop)
    except (KeyError, RuntimeError) as e:
        print(f"[ERR] {'unknown environment ' if isinstance(e, KeyError) else ''}{e}", file=sys.stderr)
        return 1
    finally:
        await rt.close()
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"findings": r["findings"]}, fh, ensure_ascii=False, indent=1)
    print(f"{r['env']}: {r['documents']} documents -> {r['count']} findings "
          f"({', '.join(f'{k} {v}' for k, v in r['severity'].items())}), {r['skipped']} skipped")
    if r["out_of_date"]:
        print(f"left out: {r['out_of_date']} findings of a Windows build that is no longer installed")
    print(f"target: product {r['product']!r}, test {r['test']!r}")
    for f in r["findings"][:5]:
        print(f"  [{f['severity']}] {f['title']}")
    if r["defectdojo"]:
        print(f"[OK ] {r['defectdojo']}")
    if r["problem"]:
        print(f"[ERR] {r['problem']}", file=sys.stderr)
        return 1
    print(f"[OK ] sent, test {r['test_id']}" if r["sent"] else "dry run: nothing was sent (--send to send)")
    return 0


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m app.dojo", description="Send open vulnerabilities to DefectDojo")
    p.add_argument("--env", required=True, help="environment id")
    p.add_argument("--send", action="store_true", help="send; without it this is a dry run")
    p.add_argument("--allow-drop", action="store_true", help="accept a large drop once (DefectDojo closes the rest)")
    p.add_argument("--out", help="write the findings file (contains host names)")
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "WARNING"))
    sys.exit(asyncio.run(_main(p.parse_args())))


if __name__ == "__main__":
    main()
