# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The AI's Wazuh 5.x rule tools: validate_rule, rule_info (live custom rule), simulate_exception, and the
``rule_exception`` proposal (the 5.x counterparts of validate_rule_xml / simulate_rule / rule_info)."""
from __future__ import annotations

from ..wazuh.schema import schema_for


class RuleToolsV5:
    # ------------------------------------------------------------- Wazuh 5.x rules
    def _owner(self):
        from ..ruleexception import owner
        rt = owner(self.env.id)
        if rt is None:
            raise RuntimeError("rule tools are not available in this context")
        return rt

    async def validate_rule(self, a):
        from ..wazuh.v5.adapt import raw_indexer
        from ..wazuh.v5.exceptions import unknown_fields
        from ..wazuh.v5.sigma import analyse
        an = analyse(str(a.get("rule") or ""))
        unknown = await unknown_fields(raw_indexer(self.ix), an.get("fields") or [])
        return {"ok": an["ok"] and not unknown, "errors": an["errors"] + [
            f"field {f} is not in the event mapping" + (f" — use {n}" if n else "") for f, n in unknown.items()],
            "warnings": an["warnings"], "title": an["title"], "level": an["level"], "fields": an["fields"]}

    async def rule_info_v5(self, a):
        """The live custom rule behind a finding's rule id: all its ids, detection, filters, drift."""
        from ..wazuh.v5.exceptions import ExceptionError, as_yaml
        rt = self._owner()
        out = []
        for rid in [str(x) for x in a.get("rule_ids") or []][:5]:
            try:
                t = await rt._x_target(rt.get(self.env.id), rid)
            except ExceptionError as e:
                out.append({"id": rid, "custom": False, "note": str(e)})
                continue
            drift = await rt.drift_for(self.env.id, t)
            out.append({"id": rid, "custom": True, "title": t["title"], "content_id": t["content_id"],
                        "sigma_id": t["sigma_id"], "integration": t["integration"], "file": t["file"],
                        "filters": t["filters"], "rule": as_yaml(t["resource"]), "drift": drift})
        return out

    async def simulate_exception(self, a):
        rt = self._owner()
        return await rt.exception_whatif(self.env.id, str(a["rule_id"]), a.get("filter") or {})

    async def propose_exception(self, a):
        if schema_for(self.env).version != 5:
            return {"error": "rule_exception is for Wazuh 5.x custom rules; on 4.x propose a rule_draft"}
        from ..wazuh.v5.exceptions import ExceptionError
        try:
            doc = await self._owner().exception_propose(
                self.env.id, str(a.get("rule_id") or (a.get("rule_ids") or [""])[0]), str(a.get("filter_name") or ""),
                a.get("filter") or {}, "ai", body=a.get("body", ""), source_run=self.run_id)
        except ExceptionError as e:
            return {"error": f"rule exception refused: {e}"}
        self.proposals.append(doc)
        return {"ok": True, "id": doc["id"], "status": "proposed", "whatif": doc.get("whatif"),
                "note": "No effect until the user approves and deploys it in the UI."}
