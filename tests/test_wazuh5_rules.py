# SPDX-License-Identifier: AGPL-3.0-only
"""Wazuh 5.x rule drafts: the Sigma-style checks and the draft → test → logtest → custom → detector flow."""
import copy
import itertools

import pytest

from app.rules import DeployError
from app.wazuh.v5 import sigma
from app.wazuh.v5.content import ContentError
from app.wazuh.v5.deploy import apply

RULE = """
title: Sudo command reading a credential file - {{user.name}}
description: sudo reads a credential file
logsource: {category: authentication, product: wazuh-generic-1}
detection:
  selection: {event.action: sudo, event.category|contains: authentication}
  credential_file:
    process.command_line|contains: [/credentials/, /etc/shadow]
  condition: selection and credential_file
level: high
tags: [attack.credential-access, attack.t1552.001, high]
"""
POS = {"event": {"event": {"action": "sudo"}, "process": {"command_line": "/usr/bin/cat /etc/shadow"}}, "expect": "match"}
NEG = {"event": {"event": {"action": "sudo"}, "process": {"command_line": "/usr/bin/docker ps -q"}}, "expect": "no_match"}


# ------------------------------------------------------------------ the draft checks
def test_a_good_rule_becomes_a_content_manager_resource():
    an = sigma.analyse(RULE)
    assert an["ok"] and not an["errors"]
    r = an["resource"]
    assert r["metadata"]["title"].startswith("Sudo command reading") and r["level"] == "high"
    assert r["logsource"] == {"category": "authentication", "product": sigma.INTEGRATION}   # forced
    assert an["warnings"]                                                                  # …and said so
    assert r["tags"] == ["attack.credential-access", "attack.t1552.001"]                  # system tags dropped
    assert r["mitre"] == {"technique": {"id": ["T1552"]}, "subtechnique": {"id": ["T1552.001"]}}
    assert r["status"] == "experimental" and r["enabled"] is True


@pytest.mark.parametrize("change,error", [
    (lambda d: d.replace("level: high", "level: 12"), "level must be one of"),
    (lambda d: d.replace("attack.t1552.001, high]", "attack.t1552.001, credential]"), "tags must be dotted"),
    (lambda d: d.replace("process.command_line|contains", "data.command|contains"), "Wazuh 4.x field names"),
    (lambda d: d.replace("selection and credential_file", "selection and missing_one"), "undefined selection"),
    (lambda d: d.replace("title: Sudo", "titel: Sudo"), "title is required"),
    (lambda d: "- not: a mapping", "YAML mapping"),
    (lambda d: "a: [unclosed", "not valid YAML"),
])
def test_bad_drafts_are_refused_before_anything_is_sent(change, error):
    an = sigma.analyse(change(RULE))
    assert not an["ok"] and an["resource"] is None
    assert any(error in e for e in an["errors"]), an["errors"]


# ------------------------------------------------------------------ the flow, against an in-memory Content Manager
class FakeCM:
    """Spaces, promotes, Security Analytics ids, logtest and the detector — plus RC2's silent sync failure."""

    integration_title = sigma.INTEGRATION + "-k1"

    def __init__(self, sync_fails: str | None = None, logtest_hits=None):
        self.spaces = {s: {} for s in ("draft", "test", "custom")}
        self.integrations = {s: False for s in ("draft", "test", "custom")}
        self.integration = None
        self.detector_ids = None
        self.sync_fails = sync_fails            # space whose promote "succeeds" without reaching it
        self.logtest_hits = logtest_hits or (lambda ev: "shadow" in ev["process"]["command_line"])
        self.ids = itertools.count(1)
        self.calls = []

    async def ensure_integration(self):
        self.integration = self.integration or "int-1"
        self.integrations["draft"] = True
        return self.integration

    async def has_integration(self, space):
        return self.integrations[space]

    async def delete_integration(self):
        self.integrations["draft"] = False
        self.calls.append(("delete integration",))

    async def has_rule(self, rid, space):
        return rid in self.spaces[space]

    async def rules_in(self, space):
        return list(self.spaces[space])

    async def sa_rule_id(self, rid, space):
        return f"sa-{space}-{rid}" if rid in self.spaces[space] else None

    async def create_rule(self, integration, resource):
        rid = f"r{next(self.ids)}"
        self.spaces["draft"][rid] = copy.deepcopy(resource)
        self.calls.append(("create", rid))
        return rid

    async def update_rule(self, rid, integration, resource):
        self.spaces["draft"][rid] = copy.deepcopy(resource)
        self.calls.append(("update", rid))

    async def delete_rule(self, rid):
        self.spaces["draft"].pop(rid, None)
        self.calls.append(("delete", rid))

    def claim(self, *ids):
        pass

    async def foreign_pending(self, spaces=("draft", "test")):
        return list(getattr(self, "foreign", []))

    async def promote(self, space):
        nxt = {"draft": "test", "test": "custom"}[space]
        self.calls.append(("promote", space))
        if self.sync_fails == nxt:
            return 1                                     # "Promotion completed successfully" — but nothing arrived
        self.spaces[nxt] = copy.deepcopy(self.spaces[space])
        self.integrations[nxt] = self.integrations[space]
        return 1

    async def logtest(self, integration, event, space="test"):
        hit = [r for r in self.spaces[space]] if self.logtest_hits(event) else []
        return {"matched": hit, "conditions": ["process.command_line matched '*/etc/shadow*'"] if hit else []}

    async def sync_detector(self, rule_ids):
        self.detector_ids = list(rule_ids) or None
        return "det-1" if rule_ids else None

    async def detector_rules(self):
        return list(self.detector_ids or [])


def resource():
    return sigma.analyse(RULE)["resource"]


async def test_new_rule_goes_live_with_detector_and_ids():
    cm = FakeCM()
    steps, rec = await apply(cm, "k1", resource(), [POS, NEG])
    rid = rec["rule_id"]
    assert all(s["ok"] for s in steps), steps
    assert rid in cm.spaces["custom"] and cm.detector_ids == [rid]
    assert rec["sa_id"] == f"sa-custom-{rid}" and rec["resource"]["level"] == "high"
    assert [s["step"] for s in steps] == ["integration occultera-custom-k1", "create in draft",
                                          "promote draft → test", "logtest", "promote test → custom",
                                          "detector occultera-custom-k1"]
    assert rec["integration"] == "occultera-custom-k1"
    assert cm.spaces["custom"][rid]["logsource"]["product"] == "occultera-custom-k1"   # filed under its own
    assert next(s for s in steps if s["step"] == "logtest")["state"] == "passed"


async def test_a_failed_expectation_never_goes_live_and_is_rolled_back():
    cm = FakeCM(logtest_hits=lambda ev: True)              # the rule also matches the "no_match" event
    with pytest.raises(DeployError) as e:
        await apply(cm, "k1", resource(), [POS, NEG])
    assert e.value.rollback == "done"
    assert not cm.spaces["draft"] and not cm.spaces["test"] and not cm.spaces["custom"]
    assert not any(cm.integrations.values()) and cm.detector_ids is None
    assert ("promote", "test") in cm.calls and not cm.spaces["custom"]   # the cleanup promote; nothing went live


async def test_silent_sync_failure_is_caught_and_rolled_back():
    cm = FakeCM(sync_fails="custom")
    with pytest.raises(DeployError) as e:
        await apply(cm, "k1", resource(), [POS])
    assert "custom space" in str(e.value) and e.value.rollback == "done"
    assert not cm.spaces["draft"] and not cm.spaces["custom"] and not any(cm.integrations.values())


async def test_a_rollback_that_does_not_take_is_reported_as_failed():
    cm = FakeCM(logtest_hits=lambda ev: True)
    real = cm.promote

    async def stuck(space):                    # removals never arrive (the RC2 log type failure)
        if not cm.spaces["draft"]:
            return 1
        return await real(space)
    cm.promote = stuck
    with pytest.raises(DeployError) as e:
        await apply(cm, "k1", resource(), [POS, NEG])
    assert e.value.rollback == "failed" and "rollback FAILED" in str(e.value)
    assert any("rule in test" in s["detail"] for s in e.value.steps if not s["ok"])


async def test_refused_draft_changes_nothing():
    cm = FakeCM()

    async def refuse(*a):
        raise ContentError("Error in Security Analytics. Index 1 out of bounds for length 1")
    cm.create_rule = refuse
    with pytest.raises(DeployError) as e:
        await apply(cm, "k1", resource(), [POS])
    assert e.value.rollback == "not_needed" and "refused" in str(e.value)
    assert any(s["step"] == "nothing was changed" for s in e.value.steps)
    assert not cm.integrations["draft"]                          # the empty integration was taken back


async def test_update_rolls_back_to_the_previous_resource():
    cm = FakeCM()
    _, first = await apply(cm, "k1", resource(), [POS])
    changed = resource()
    changed["level"] = "critical"
    cm.logtest_hits = lambda ev: False                          # the new version stops matching the sample
    with pytest.raises(DeployError):
        await apply(cm, "k1", changed, [POS], previous=first)
    rid = first["rule_id"]
    assert cm.spaces["draft"][rid]["level"] == "high" and cm.spaces["custom"][rid]["level"] == "high"
    assert cm.detector_ids == [rid]                             # still live, unchanged


async def test_remove_takes_detector_rule_and_integration_out_together():
    cm = FakeCM()
    _, rec = await apply(cm, "k1", resource(), [POS])
    steps, out = await apply(cm, "k1", None, previous=rec, remove=True)
    assert out == {"rule_id": rec["rule_id"]} and steps[-1]["step"] == "removed"
    assert not any(cm.spaces.values()) and not any(cm.integrations.values()) and cm.detector_ids is None
    order = [c[0] for c in cm.calls]
    assert order.index("delete") < order.index("delete integration") < len(order) - order[::-1].index("promote")
    steps, out = await apply(cm, "k1", None, previous=rec, remove=True)
    assert out == {} and steps[-1]["step"] == "nothing to remove"


async def test_no_tests_is_recorded_not_passed():
    cm = FakeCM()
    steps, _ = await apply(cm, "k1", resource(), None)
    assert next(s for s in steps if s["step"] == "logtest")["state"] == "not_run"


async def test_security_analytics_id_is_the_copy_of_the_requested_space():
    """Shape of 5.0.0-rc2's answer: one copy per space, the space at the top level, draft listed first. Taking
    the first copy recorded the draft id, so findings of the live rule were never matched."""
    from app.wazuh.v5.content import ContentManager

    class Ix:
        async def request(self, method, path, body=None, params=None):
            assert path.endswith("/rules/_search") and params == {"pre_packaged": "false"}
            mk = lambda _id, sp, doc: {"_id": _id, "_source": {"space": sp, "document": {"id": doc},  # noqa: E731
                                                              "metadata": {"title": "t"}}}
            return {"hits": {"hits": [mk("sa-draft", "draft", "r1"), mk("sa-test", "test", "r1"),
                                      mk("other", "custom", "r2"), mk("sa-custom", "custom", "r1")]}}

    cm = ContentManager(Ix(), "occultera-custom-k1")
    assert await cm.sa_rule_id("r1", "custom") == "sa-custom"
    assert await cm.sa_rule_id("r1", "test") == "sa-test"
    assert await cm.sa_rule_id("r3", "custom") is None


async def test_pending_content_of_others_stops_the_deployment_before_any_write():
    """A Dashboard user's unfinished draft must never go live because Occultera promoted the space."""
    cm = FakeCM()
    cm.foreign = ["draft: rule x9 (add)"]
    with pytest.raises(DeployError) as e:
        await apply(cm, "k1", resource(), [POS])
    assert "pending changes that are not this rule's" in str(e.value) and e.value.rollback == "not_needed"
    assert not [c for c in cm.calls if c[0] in ("create", "update", "promote")]


async def test_promote_sends_only_this_rules_changes():
    """The real client filters the promote diff to its own integration and rule ids."""
    from app.wazuh.v5.content import ContentManager
    sent = []

    class Ix:
        def __init__(self):
            self.pending = {"integrations": [{"operation": "add", "id": "i-own"}, {"operation": "add", "id": "i-x"}],
                            "rules": [{"operation": "add", "id": "r-own"}, {"operation": "update", "id": "r-x"}]}

        async def search(self, index, body):
            return {"hits": {"hits": [{"_source": {"document": {"id": "i-own", "rules": ["r-own"]}}}]}}

        async def request(self, method, path, body=None, params=None):
            if method == "GET":
                return {"changes": self.pending}
            sent.append(body)
            ids = {c["id"] for v in body["changes"].values() for c in v}
            self.pending = {k: [c for c in v if c["id"] not in ids] for k, v in self.pending.items()}
            return {"status": 200, "message": "ok"}

    cm = ContentManager(Ix(), "occultera-custom-k1")
    assert await cm.promote("draft") == 1
    assert sent == [{"space": "draft", "changes": {"integrations": [{"operation": "add", "id": "i-own"}],
                                                   "rules": [{"operation": "add", "id": "r-own"}]}}]
    assert await cm.foreign_pending(("draft",)) == ["draft: integration i-x (add)", "draft: rule r-x (update)"]
