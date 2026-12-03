# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Rule drafts on Wazuh 5.x: analysis and one-click deployment through the indexer Content Manager.

The 5.x counterpart of the XML path in ``ruledeploy.py`` (which stays as it is for 4.x). A 5.x draft carries a
Sigma-style YAML rule in ``rule`` instead of ``xml``; ``rule_deploy.username/password`` are an indexer user
with the Content Manager and Security Analytics permissions (docs/rule-deployment.md).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from . import deploylock
from .store import now_iso
from .wazuh.schema import schema_for

if TYPE_CHECKING:
    from .config import Environment
    from .services import EnvRuntime

log = logging.getLogger("wdt")


def rule_text(d: dict) -> str:
    return str(d.get("rule") or "")


class RuleDeploy5Mixin:
    """Mixed into ``RuleDeployMixin``; every method expects a 5.x environment."""

    @staticmethod
    def is_v5(env: Environment) -> bool:
        return schema_for(env).version == 5

    def _content_manager(self, rt: EnvRuntime, kid: str) -> Any:
        """Content Manager client as the deployment user, for the integration of draft ``kid``."""
        from .wazuh.indexer import Indexer
        from .wazuh.v5.content import ContentManager, integration_title
        if getattr(self, "demo", False):                   # demo: the in-memory Content Manager (app/demo5_cm.py)
            from .wazuh.v5.adapt import raw_indexer
            return ContentManager(raw_indexer(rt.ix).content, integration_title(kid))
        cfg = rt.env.rule_deploy
        ep = rt.env.indexer.model_copy(update={"username": cfg.username, "password": cfg.password,
                                               "timeout": max(rt.env.indexer.timeout, 60)})
        return ContentManager(Indexer(ep), integration_title(kid))

    async def rule_view_v5(self, rt: EnvRuntime, d: dict) -> dict:
        from .wazuh.v5 import sigma
        from .wazuh.v5.content import integration_title
        an = sigma.analyse(rule_text(d))
        title = integration_title(d["id"])
        commands = (f"# Wazuh 5.x — what one-click deployment does, through the indexer Content Manager\n"
                    f"# (as an indexer user with the content manager role; docs/wazuh5-schema.md)\n"
                    f"POST /_plugins/_content_manager/integrations   resource.metadata.title = {title}\n"
                    f"POST /_plugins/_content_manager/rules          integration = <id above>, resource = the rule "
                    f"below (logsource.product = {title})\n"
                    f"GET  /_plugins/_content_manager/promote?space=draft   then POST /promote with that diff\n"
                    f"POST /_plugins/_content_manager/logtest/detection   space = test, one call per test event\n"
                    f"GET  /_plugins/_content_manager/promote?space=test    then POST /promote with that diff\n"
                    f"POST /_plugins/_security_analytics/detectors   name = detector_type = {title}, "
                    f"custom_rules = [<rule id>], indices = wazuh-events-v5-*, interval 2 min\n\n"
                    + rule_text(d))
        return {"analysis": an, "deploy_enabled": self.deploy_ready(rt.env),  # type: ignore[attr-defined]
                "file": "Content Manager · " + title, "deploy": d.get("deploy"), "commands": commands,
                "format": "sigma"}

    def prepare_v5(self, rt: EnvRuntime, d: dict, remove: bool) -> dict:
        from .wazuh.v5 import sigma
        text = rule_text(d)
        an = sigma.analyse(text)
        if not remove:
            if not an["ok"]:
                raise ValueError("; ".join(an["errors"]))
            if rt.env.rule_deploy.require_tests and not d.get("tests"):
                raise ValueError("deployment policy requires test events (rule_deploy.require_tests) — add at "
                                 "least one event the rule must match and one it must not; see "
                                 "docs/rule-deployment.md")
        return {"xml": text, "analysis": an, "confirm": ""}

    async def deploy_v5(self, rt: EnvRuntime, kid: str, actor: str, remove: bool, prep: dict,
                        on_step=None) -> dict:
        from .rules import DeployError
        from .wazuh.v5.content import integration_title
        from .wazuh.v5.deploy import apply
        if rt.deploy_lock.locked():
            raise RuntimeError("another deployment is in progress")
        # in-process lock first (cheap), then the one shared with other replicas / environments on the target
        async with rt.deploy_lock, deploylock.held(rt.store, f"content-manager:{rt.env.indexer.url}", rt.env.id, kid, actor):
            d = await self._rule_entry(rt, kid)  # type: ignore[attr-defined]
            if rule_text(d) != prep["xml"]:   # edited between the check and the start: check again
                prep = self.prepare_v5(rt, d, remove)
            an = prep["analysis"]
            last = d.get("deploy") or {}
            previous = last if last.get("state") == "deployed" else (last if last.get("rule_id") else None)
            rec: dict = {"state": "running", "action": "remove" if remove else "deploy", "at": now_iso(),
                         "by": actor, "file": "Content Manager · " + integration_title(kid), "ids": [], "risky": False}
            if previous and previous.get("rule_id"):
                rec["rule_id"] = previous["rule_id"]
            if previous and previous.get("resource"):
                # what is live now: a failed update rolls back to it, so the record keeps it — otherwise the next
                # failed update would find a rule id without a resource and roll back by removing the live rule
                rec["resource"], rec["sa_id"] = previous["resource"], previous.get("sa_id")
                rec["ids"] = list(previous.get("ids") or [])
            await self._save_deploy(rt, kid, rec, previous=True)  # type: ignore[attr-defined]
            cm = self._content_manager(rt, kid)
            try:
                steps, out = await apply(cm, kid, an.get("resource"), d.get("tests"), previous=previous,
                                         remove=remove, on_step=on_step)
                rec["steps"] = steps
                if out.get("rule_id"):
                    rec["rule_id"] = out["rule_id"]
                if out.get("sa_id"):
                    rec["sa_id"] = out["sa_id"]
                    rec["ids"] = [out["sa_id"]]
                if out.get("resource"):
                    rec["resource"] = out["resource"]
                rec["state"] = "removed" if remove else "deployed"
                rec["rollback_state"] = "not_needed"
            except DeployError as e:
                rec.update(state="failed", error=str(e)[:500], steps=getattr(e, "steps", None),
                           rollback_state=getattr(e, "rollback", "not_needed"))
                if rec["rollback_state"] == "failed":
                    log.critical("%s: rule %s could not be rolled back after a failed deployment — check the "
                                 "Content Manager (draft/test/custom) now", rt.env.id, kid)
            except RuntimeError as e:   # IndexerError: e.g. wrong deploy credentials before anything was written
                rec.update(state="failed", error=f"{e}"[:500], rollback_state="not_needed",
                           steps=[{"step": "connect as " + (rt.env.rule_deploy.username or "?"), "ok": False,
                                   "detail": "nothing was changed"}])
            except BaseException as e:
                rec.update(state="interrupted", error=f"{type(e).__name__}: {e}"[:500], rollback_state="unknown")
                log.critical("%s: deployment of rule %s was interrupted (%s) — check the Content Manager",
                             rt.env.id, kid, type(e).__name__)
                await self._save_deploy(rt, kid, rec)  # type: ignore[attr-defined]
                raise
            finally:
                await cm.ix.close()
            rec["finished_at"] = now_iso()
            d = await self._save_deploy(rt, kid, rec)  # type: ignore[attr-defined]
            log.info("rule %s %s by %s: %s", kid, rec["action"], actor, rec["state"])
            await self._notify_rule(rt, d, rec, transport=self.notify_transport)  # type: ignore[attr-defined]
            return rec
