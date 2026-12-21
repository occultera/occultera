# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x: "Add an exception to this rule" — from a finding or the noise map to a live, verified filter.

Suggest (fields from the rule's findings) → what would it do (dropped / kept) → proposal (``rule_exception``,
with logtest events picked automatically) → approve and deploy (draft → test → logtest → custom → detector,
the existing rule updated in place, rolled back on failure) → verify (no new finding for the filtered routine,
the rule's other findings go on). The change itself: ``app/wazuh/v5/exceptions.py``.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from .store import now_iso
from .wazuh.v5 import exceptions as X

if TYPE_CHECKING:
    from .services import EnvRuntime

KIND = "rule_exception"
DAYS = 14
_OWNERS: dict[str, Any] = {}      # environment id → the Runtime that serves it (for the AI tools)


def register(runtime: Any) -> None:
    for env_id in getattr(runtime, "envs", {}):
        _OWNERS[env_id] = runtime


def owner(env_id: str) -> Any:
    return _OWNERS.get(env_id)


class RuleExceptionMixin:
    def _x_reader(self, rt: EnvRuntime) -> Any:
        """Who reads Content Manager / Security Analytics: the deploy user when configured (the read-only user
        usually cannot), the demo stand-in in the demo."""
        from .wazuh.indexer import Indexer
        from .wazuh.v5.adapt import raw_indexer
        if getattr(self, "demo", False):
            return raw_indexer(rt.ix).content
        cfg = rt.env.rule_deploy
        if cfg.username:
            return Indexer(rt.env.indexer.model_copy(update={"username": cfg.username, "password": cfg.password}))
        return raw_indexer(rt.ix)

    async def _x_close(self, ix: Any, rt: EnvRuntime) -> None:
        from .wazuh.v5.adapt import raw_indexer
        if ix is not raw_indexer(rt.ix) and not getattr(self, "demo", False):
            await ix.close()

    async def _x_target(self, rt: EnvRuntime, rule_id: str) -> dict:
        ix = self._x_reader(rt)
        try:
            t = await X.resolve(ix, rule_id, rt.env.rule_deploy.package_dir)
        finally:
            await self._x_close(ix, rt)
        if not t["custom"] or not t.get("resource"):
            raise X.ExceptionError(f"{rule_id} is not a live custom rule — on Wazuh 5.x standard rules are "
                                   "read-only: use a baseline, or a quieter copy (rule draft with replaces)")
        if not t.get("sa_ids", {}).get("custom"):
            raise X.ExceptionError("the rule is not in Security Analytics (custom space) — check its detector")
        return t

    @staticmethod
    def _narrow(sample: list[dict], where: dict | None) -> list[dict]:
        return [f for f in sample if X.matches(where, f)] if where else sample

    async def exception_suggest(self, env_id: str, rule_id: str, where: dict | None = None) -> dict:
        """The rule (all its ids, live filters) and the fields its findings have in common."""
        from .wazuh.v5.adapt import raw_indexer
        rt = self.get(env_id)  # type: ignore[attr-defined]
        t = await self._x_target(rt, rule_id)
        total, sample = await X.findings_of(raw_indexer(rt.ix), t["sa_ids"]["custom"], DAYS, 500)
        picked = self._narrow(sample, where)
        return {"target": {k: v for k, v in t.items() if k != "resource"}, "days": DAYS, "total": total,
                "selected": len(picked), "fields": X.suggest(picked), "rule": X.as_yaml(t["resource"])}

    async def exception_whatif(self, env_id: str, rule_id: str, selection: dict) -> dict:
        from .wazuh.v5.adapt import raw_indexer
        rt = self.get(env_id)  # type: ignore[attr-defined]
        t = await self._x_target(rt, rule_id)
        X.add_filter(t["resource"], "preview", selection)            # same checks as the real change
        total, sample = await X.findings_of(raw_indexer(rt.ix), t["sa_ids"]["custom"], DAYS)
        return X.whatif(total, sample, selection, DAYS)

    async def exception_propose(self, env_id: str, rule_id: str, name: str, selection: dict, actor: str,
                                body: str = "", source_run: str | None = None) -> dict:
        """Store a ``rule_exception`` proposal; refused (ExceptionError) with the reason when it cannot work."""
        from .wazuh.v5.adapt import raw_indexer
        rt = self.get(env_id)  # type: ignore[attr-defined]
        t = await self._x_target(rt, rule_id)
        after = X.add_filter(t["resource"], name, selection)
        key = "filter_" + str(name).strip().lower()
        unknown = await X.unknown_fields(raw_indexer(rt.ix), list(selection))
        if unknown:
            raise X.ExceptionError("fields not in the event mapping: " + ", ".join(
                f"{f}" + (f" (did you mean {n}?)" if n else "") for f, n in unknown.items()))
        total, sample = await X.findings_of(raw_indexer(rt.ix), t["sa_ids"]["custom"], DAYS)
        wi = X.whatif(total, sample, selection, DAYS)
        if not wi["dropped"]:
            raise X.ExceptionError(f"the filter matches none of the rule's findings of the last {DAYS} days — "
                                   "check the fields and values")
        tests = X.auto_tests(sample, selection)
        title = f"{t['title'] or t['content_id']}: exception {key}"
        text = (body.strip() + "\n\n" if body.strip() else "") + (
            f"Adds {key} to the live custom rule (condition: … and not {key}). Last {DAYS} days: "
            f"{wi['dropped']} of {wi['total']} findings would be dropped ({wi['per_day']}/day), "
            f"{wi['dropped_high']} of them high/critical." + (" Warnings: " + "; ".join(wi["warnings"])
                                                               if wi["warnings"] else ""))
        target = {k: v for k, v in t.items() if k not in ("resource",)}
        return await rt.repo.add_knowledge(KIND, title, text, status="proposed", created_by=actor,
                                           rule_ids=[t["sa_ids"]["custom"]], source_run=source_run, extra={
            "target": target, "filter_name": key, "filter": selection, "resource_before": t["resource"],
            "resource_after": after, "rule": X.as_yaml(after), "tests": tests, "whatif": wi})

    # ------------------------------------------------------------ deployment (called from RuleDeploy5Mixin)
    async def exception_check_live(self, rt: EnvRuntime, d: dict, remove: bool) -> None:
        """The live rule must still be what the proposal was made from (or, for a removal, what it deployed)."""
        if remove and (d.get("deploy") or {}).get("state") in ("failed_dirty", "interrupted"):
            return          # a clean-up puts the version before back, whatever is live now
        t = await self._x_target(rt, d["target"]["content_id"])
        want = d["resource_after"] if remove else d["resource_before"]
        if (d.get("deploy") or {}).get("state") == "deployed" and not remove:
            want = d["resource_after"]
        if X.digest(t["resource"]) != X.digest(want):
            raise ValueError("the live rule changed since this exception was proposed (someone edited or "
                             "redeployed it) — create the exception again from the current rule")

    async def verify_exception(self, rt: EnvRuntime, d: dict) -> dict | None:
        """After deployment: no new finding for the filtered routine, the rule's other findings go on."""
        from .wazuh.v5.adapt import raw_indexer
        dep = d.get("deploy") or {}
        if dep.get("state") != "deployed" or not dep.get("sa_id"):
            return None
        since = dep.get("finished_at") or dep.get("at")
        rows = await X.findings_since(raw_indexer(rt.ix), dep["sa_id"], since)
        leaked = [f for f in rows if X.matches(d.get("filter") or {}, f)]
        v = {"checked_at": now_iso(), "since": since, "ids": [dep["sa_id"]], "kind": KIND,
             "filtered_new": len(leaked), "other_new": len(rows) - len(leaked),
             "state": "failed" if leaked else ("seen" if rows else "waiting"),
             "seen": {dep["sa_id"]: {"n": len(rows) - len(leaked)}} if rows and not leaked else {}}
        if v["state"] == "waiting":
            v["waiting_days"] = (datetime.now(UTC) - datetime.fromisoformat(str(since).replace("Z", "+00:00"))).days
        await rt.repo.update_knowledge(d["id"], verify=v)
        return {"id": d["id"], **v}
