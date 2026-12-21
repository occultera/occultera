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


DIRTY = ("failed_dirty", "interrupted")    # states in which this draft may have left content behind


def cleanup_commands(title: str) -> str:
    return ("# CLEAN-UP — a failed deployment left content of this draft behind (\"Clean up\" does this):\n"
            f"POST /_plugins/_security_analytics/detectors/_search   name = {title} → DELETE it\n"
            f"GET  wazuh-threatintel-integrations-a  document.metadata.title = {title} → its rules in each space\n"
            "DELETE /_plugins/_content_manager/rules/<id>   (draft) and the integration, then\n"
            "GET/POST /_plugins/_content_manager/promote?space=draft and space=test with only these ids,\n"
            "until the rule and the integration are gone from draft, test and custom\n\n")


def rule_text(d: dict) -> str:
    return str(d.get("rule") or "")


class RuleDeploy5Mixin:
    """Mixed into ``RuleDeployMixin``; every method expects a 5.x environment."""

    @staticmethod
    def is_v5(env: Environment) -> bool:
        return schema_for(env).version == 5

    def _content_manager(self, rt: EnvRuntime, kid: str, title: str | None = None) -> Any:
        """Content Manager client as the deployment user, for the integration of draft ``kid`` (or ``title``:
        the integration of an existing rule an exception changes)."""
        from .wazuh.indexer import Indexer
        from .wazuh.v5.content import ContentManager, integration_title
        if getattr(self, "demo", False):                   # demo: the in-memory Content Manager (app/demo5_cm.py)
            from .wazuh.v5.adapt import raw_indexer
            return ContentManager(raw_indexer(rt.ix).content, title or integration_title(kid))
        cfg = rt.env.rule_deploy
        ep = rt.env.indexer.model_copy(update={"username": cfg.username, "password": cfg.password,
                                               "timeout": max(rt.env.indexer.timeout, 60)})
        return ContentManager(Indexer(ep), title or integration_title(kid))

    @staticmethod
    def exception_analysis(d: dict) -> dict:
        wi = d.get("whatif") or {}
        key = d.get("filter_name") or ""
        risky = [f"adds {key} to the live rule {(d.get('target') or {}).get('title', '')}: about {wi.get('dropped', '?')}"
                 f" of {wi.get('total', '?')} findings of the last {wi.get('days', 14)} days would not be raised "
                 f"({wi.get('dropped_high', 0)} of them high/critical)", *wi.get("warnings", [])]
        return {"ok": True, "errors": [], "warnings": [], "risky": risky, "ids": [key], "title": d.get("title", ""),
                "resource": d.get("resource_after")}

    def exception_view(self, rt: EnvRuntime, d: dict) -> dict:
        import json as _json
        t = d.get("target") or {}
        dirty = (d.get("deploy") or {}).get("state") in DIRTY
        ids = "\n".join(f"#   {k}: {v}" for k, v in (("Content Manager id", t.get("content_id")),
                                                       ("Sigma id", t.get("sigma_id")),
                                                       ("integration", t.get("integration")),
                                                       ("package file", t.get("file")),
                                                       *((f"Security Analytics id ({sp})", i)
                                                         for sp, i in (t.get("sa_ids") or {}).items())) if v)
        commands = ((cleanup_commands(t.get("integration") or "") if dirty else "")
                    + "# Wazuh 5.x — exception on an existing custom rule (the rule is updated, not replaced)\n"
                    + ids + "\n"
                    + f"PUT  /_plugins/_content_manager/rules/{t.get('content_id')}   integration = the rule's own, "
                      "resource = the rule below\n"
                    "GET/POST /_plugins/_content_manager/promote?space=draft (only this rule), logtest in the test "
                    "space, then space=test\n"
                    "check: the custom copy carries the filter and an enabled detector runs the rule\n\n"
                    + (d.get("rule") or "") + "\n# filter\n" + _json.dumps(d.get("filter"), ensure_ascii=False))
        return {"analysis": self.exception_analysis(d), "deploy_enabled": self.deploy_ready(rt.env),  # type: ignore[attr-defined]
                "file": "Content Manager · " + str(t.get("integration")), "deploy": d.get("deploy"),
                "commands": commands, "format": "sigma", "target": t, "whatif": d.get("whatif")}

    async def rule_view_v5(self, rt: EnvRuntime, d: dict) -> dict:
        if d.get("kind") == "rule_exception":
            return self.exception_view(rt, d)
        from .wazuh.v5 import sigma
        from .wazuh.v5.content import integration_title
        from .wazuh.v5.drafts import manual_steps
        an = sigma.analyse(rule_text(d))
        replaces = [str(i) for i in d.get("replaces") or []]
        if replaces:
            an["warnings"] = [*an.get("warnings", []),
                              f"replaces standard rule(s) {', '.join(replaces)}: deployment adds this rule only — "
                              "switch the standard rule(s) off by hand in their detector (see the commands)"]
        title = integration_title(d["id"])
        dirty = (d.get("deploy") or {}).get("state") in DIRTY
        commands = ((cleanup_commands(integration_title(d["id"])) if dirty else "")
                    + manual_steps(replaces) + f"# Wazuh 5.x — what one-click deployment does, through the indexer Content Manager\n"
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
                "format": "sigma", "replaces": replaces, "manual_steps": manual_steps(replaces)}

    def prepare_v5(self, rt: EnvRuntime, d: dict, remove: bool, confirm: str = "") -> dict:
        from .wazuh.v5 import sigma
        if d.get("kind") == "rule_exception":
            an = self.exception_analysis(d)
            if not remove and confirm.strip() != d.get("filter_name"):
                raise PermissionError("this exception silences findings; type the filter name to confirm: "
                                      + str(d.get("filter_name")))
            return {"xml": rule_text(d), "analysis": an, "confirm": confirm}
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
            cleanup = remove and last.get("state") in DIRTY
            if cleanup:      # never roll back to a half-deployed resource; the draft keeps its status afterwards
                previous = {"rule_id": last.get("rule_id")}
            rec: dict = {"state": "running", "action": "remove" if remove else "deploy", "at": now_iso(),
                         "by": actor, "file": "Content Manager · " + integration_title(kid), "ids": [], "risky": False}
            if cleanup:
                rec["cleanup"] = True
            if previous and previous.get("rule_id"):
                rec["rule_id"] = previous["rule_id"]
            if previous and previous.get("resource"):
                # what is live now: a failed update rolls back to it, so the record keeps it — otherwise the next
                # failed update would find a rule id without a resource and roll back by removing the live rule
                rec["resource"], rec["sa_id"] = previous["resource"], previous.get("sa_id")
                rec["ids"] = list(previous.get("ids") or [])
            exc = d.get("kind") == "rule_exception"
            if exc:     # an existing rule: update it in place (forward), or put the version before back (remove)
                await self.exception_check_live(rt, d, remove)  # type: ignore[attr-defined]
                t = d["target"]
                rec["file"] = "Content Manager · " + str(t.get("integration"))
                rec["rule_id"] = t["content_id"]
                if remove:
                    previous = {"rule_id": t["content_id"], "resource": d["resource_after"]}
                else:
                    previous = {"rule_id": t["content_id"], "resource": d["resource_before"]}
            await self._save_deploy(rt, kid, rec, previous=True)  # type: ignore[attr-defined]
            cm = self._content_manager(rt, kid, d["target"].get("integration") if exc else None)
            try:
                if exc:
                    steps, out = await apply(cm, kid, d["resource_before"] if remove else d["resource_after"],
                                             None if remove else d.get("tests"), previous=previous,
                                             on_step=on_step, existing=True,
                                             expect_filters=None if remove else [d["filter_name"]])
                else:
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
                if exc:
                    rec["resource"] = d["resource_before"] if remove else d["resource_after"]
            except DeployError as e:
                rec.update(state="failed", error=str(e)[:500], steps=getattr(e, "steps", None),
                           rollback_state=getattr(e, "rollback", "not_needed"))
                if getattr(e, "rule_id", None):
                    rec["rule_id"] = str(e.rule_id)
                if rec["rollback_state"] == "failed" or (remove and rec.get("rule_id")):
                    # something of this draft may still be in draft/test/custom: the card offers "Clean up"
                    rec["state"] = "failed_dirty"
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
