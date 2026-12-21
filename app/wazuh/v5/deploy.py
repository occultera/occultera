# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Deploy (or remove) one rule draft on Wazuh 5.x: draft → test → logtest → custom → detector.

Same contract as the 4.x ``rules_apply.apply``: a list of ``{step, ok, detail[, state]}`` steps, ``on_step``
for live progress, and ``DeployError`` (with ``steps`` and ``rollback``) on failure. Nothing reaches the live
(custom) space before every logtest expectation passed.

Every rule has an integration (and a detector) of its own (``content.integration_title``): 5.0.0-rc2 cannot
promote a change to an integration that is already in test/custom, so integrations are only ever added and
removed, together with their rule. Every promote and every rollback is checked against the indices, because a
promote reports success even when its Security Analytics sync failed.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ...rules import DeployError
from .content import DETECTOR_INTERVAL, ContentError, ContentManager


def _event(t: dict) -> dict:
    ev = t.get("event")
    if isinstance(ev, str):
        try:
            ev = json.loads(ev)
        except ValueError as e:
            raise ContentError("a 5.x test event must be the JSON of a normalised event "
                               "(a document from wazuh-events-v5-*)") from e
    if not isinstance(ev, dict) or not ev:
        raise ContentError("a 5.x test event must be the JSON of a normalised event")
    return ev


async def _gone(cm: ContentManager, rule_id: str) -> list[str]:
    """Where the rule or its integration still is (empty: removed everywhere)."""
    left = []
    for sp in ("draft", "test", "custom"):
        if await cm.has_rule(rule_id, sp):
            left.append(f"rule in {sp}")
        if await cm.has_integration(sp):
            left.append(f"integration in {sp}")
    return left


async def leftovers(cm: ContentManager, rule_id: str | None) -> list[str]:
    """Content ids of this draft's rules in any space: the recorded one and those its integration lists (a
    failed deployment may not have recorded the id of the rule it created)."""
    ids = [str(rule_id)] if rule_id else []
    for sp in ("draft", "test", "custom"):
        ids += [i for i in await cm.rules_in(sp) if i and i not in ids]
    return ids


async def remove_all(cm: ContentManager, rule_id: str | None) -> list[str]:
    """Detector, rules and integration out of every space (detector first: the plugin refuses a promote that
    would leave a detector empty). Returns what is still there — empty when the removal was verified in draft,
    test and custom."""
    ids = await leftovers(cm, rule_id)
    cm.claim(*ids)
    await cm.sync_detector([])
    for i in ids:
        if await cm.has_rule(i, "draft"):
            await cm.delete_rule(i)
    if await cm.has_integration("draft"):
        await cm.delete_integration()
    await cm.promote("draft")
    await cm.promote("test")
    left: list[str] = []
    for i in ids:
        left += [f"{x} ({i})" for x in await _gone(cm, i) if x.startswith("rule")]
    for sp in ("draft", "test", "custom"):
        if await cm.has_integration(sp):
            left.append(f"integration in {sp}")
    return left


async def apply(cm: ContentManager, kid: str, resource: dict | None, tests: list[dict] | None = None,
                previous: dict | None = None, remove: bool = False,
                on_step: Callable[[dict], None] | None = None, existing: bool = False,
                expect_filters: list[str] | None = None) -> tuple[list[dict], dict]:
    """Returns ``(steps, record)``; ``record`` holds ``rule_id`` (content id), ``sa_id`` (the id findings carry),
    ``integration`` and ``resource`` (what was deployed, so the next update can be rolled back to it).

    ``previous`` is the record of the last successful deployment of this draft (``None`` for a new rule).

    ``existing``: the change of a custom rule that is not Occultera's own (an exception, ``rule_exception``): its
    integration and logsource stay as they are, the detector that runs it is only checked, never rewritten (it
    runs the integration's other rules too), and ``expect_filters`` must be in the live copy afterwards."""
    steps: list[dict] = []
    prev = previous or {}
    rule_id: str | None = prev.get("rule_id")

    def step(name: str, ok: bool = True, detail: Any = "", state: str = "") -> None:
        d = {"step": name, "ok": ok, "detail": str(detail)[:500]}
        if state:
            d["state"] = state
        steps.append(d)
        if on_step:
            on_step(d)

    def fail(msg: str, rollback: str = "not_needed") -> DeployError:
        e = DeployError(msg)
        e.steps, e.rollback = steps, rollback
        e.rule_id = rule_id          # what a later clean-up must look for (set before the rule is created, too)
        return e

    cm.claim(rule_id)
    existed = bool(rule_id) and await cm.has_rule(str(rule_id), "draft")

    # A promote carries a whole space on some builds: never start while content that is not this rule's waits
    # in draft or test (a Dashboard user's unfinished draft, another environment on the same indexer).
    foreign = await cm.foreign_pending()
    if foreign:
        step("pending content of others", False, "; ".join(foreign[:8]) + (" …" if len(foreign) > 8 else ""))
        step("nothing was changed", True, "draft, test and custom spaces are untouched")
        raise fail("the Content Manager has pending changes that are not this rule's (" + ", ".join(foreign[:3])
                   + (" …" if len(foreign) > 3 else "") + ") — promote or discard them in the Dashboard first, "
                   "otherwise they could go live together with this rule")

    if remove and existing:
        raise fail("an existing rule is not removed; deploy its previous version instead")
    if existing and not existed:
        raise fail("the rule is not in the draft space of its integration " + cm.integration_title)
    if remove:
        if not ([x for i in await leftovers(cm, rule_id) for x in await _gone(cm, i)]
                or [sp for sp in ("draft", "test", "custom") if await cm.has_integration(sp)]):
            step("nothing to remove", True, "nothing of this draft in draft, test or custom")
            return steps, {}
        left = await remove_all(cm, rule_id)
        if left:
            step("remove", False, "still there: " + ", ".join(left))
            raise fail("the rule could not be removed everywhere (" + ", ".join(left) + ") — check the Content "
                       "Manager (draft / test / custom)")
        step("removed", True, f"detector, rule and integration {cm.integration_title} gone from draft, test and "
                              "custom (verified)")
        return steps, {"rule_id": rule_id}

    assert resource is not None
    if not existing:
        resource = {**resource, "logsource": {**(resource.get("logsource") or {}), "product": cm.integration_title}}

    async def detector_ok(rid: str) -> bool:
        if existing:
            return bool(await cm.detectors_running(rid))
        await cm.sync_detector([rid])
        return rid in await cm.detector_rules()

    async def rollback(reason: str) -> bool:
        """Back to the state before this deployment, verified in the indices."""
        step("rollback", True, reason)
        try:
            if existed and prev.get("resource"):
                integ = await cm.ensure_integration()
                await cm.update_rule(str(rule_id), integ, prev["resource"])
                await cm.promote("draft")
                await cm.promote("test")
                ok = await cm.has_rule(str(rule_id), "custom") and await detector_ok(str(rule_id))
                left = [] if ok else ["previous version not live"]
            elif existing:    # never remove a rule that is not Occultera's own
                left = ["the previous version of this existing rule is unknown — restore it by hand"]
            else:
                left = await remove_all(cm, rule_id)
            if left:
                step("rollback FAILED — check the Content Manager now", False, "still there: " + ", ".join(left))
                return False
            step("rollback done", True, "previous rule restored" if existed else "new rule removed again (verified)")
            return True
        except (ContentError, OSError, RuntimeError) as e:
            step("rollback FAILED — check the Content Manager now", False, e)
            return False

    def failed(e: Exception, ok: bool) -> DeployError:
        return fail(str(e) + ("" if ok else "; rollback FAILED"), "done" if ok else "failed")

    # 1. draft: the rule's own integration, then the rule
    try:
        integration = await cm.ensure_integration()
        step("integration " + cm.integration_title, True, integration)
        if existed:
            await cm.update_rule(str(rule_id), integration, resource)
            step("update draft", True, rule_id)
        else:
            rule_id = await cm.create_rule(integration, resource)
            step("create in draft", True, rule_id)
    except (ContentError, RuntimeError) as e:
        step("write draft", False, e)
        if not existed:   # an integration created just now has no rule and is not promoted: take it back
            try:
                await cm.delete_integration()
            except (ContentError, RuntimeError):
                pass
        step("nothing was changed", True, "test and custom spaces are untouched")
        raise fail(f"the Content Manager refused the rule: {e}") from e
    rid = str(rule_id)

    # 2. test space + logtest (nothing live yet)
    try:
        await cm.promote("draft")
        if not await cm.has_rule(rid, "test") or not await cm.sa_rule_id(rid, "test"):
            raise ContentError("the rule did not reach the test space / Security Analytics (the promote reported "
                               "success; see the indexer log for 'Failed to sync')")
        step("promote draft → test", True, "verified in the indices")
        if tests:
            res = []
            for t in tests:
                got = await cm.logtest(integration, _event(t), "test")
                hit = rid in got["matched"]
                want = (t.get("expect") or "match") == "match"
                res.append({"expect": "match" if want else "no_match", "ok": hit == want})
            bad = [r for r in res if not r["ok"]]
            step("logtest", not bad, "; ".join(f"{'✓' if r['ok'] else '✗'} {r['expect']}" for r in res),
                 state="failed" if bad else "passed")
            if bad:
                raise failed(ContentError("logtest expectations not met"),
                             await rollback("logtest expectations not met"))
        else:
            step("logtest", True, "no test events in the draft", state="not_run")
    except DeployError:
        raise
    except (ContentError, RuntimeError) as e:
        step("test space", False, e)
        raise failed(e, await rollback(str(e)[:200])) from e

    # 3. live
    try:
        await cm.promote("test")
        sa_id = await cm.sa_rule_id(rid, "custom")
        if not await cm.has_rule(rid, "custom") or not sa_id:
            raise ContentError("the rule did not reach the custom space / Security Analytics")
        step("promote test → custom", True, f"live; findings carry rule id {sa_id}")
        if expect_filters:
            live = await cm.rule_doc(rid, "custom") or {}
            gone = [f for f in expect_filters if f not in (live.get("detection") or {})]
            if gone:
                raise ContentError("the live copy does not carry " + ", ".join(gone))
            step("live copy", True, "carries " + ", ".join(expect_filters))
        if not await detector_ok(rid):
            raise ContentError("no enabled detector runs the rule")
        step("detector " + (", ".join(await cm.detectors_running(rid)) if existing else cm.integration_title), True,
             f"every {DETECTOR_INTERVAL} minutes")
    except (ContentError, RuntimeError) as e:
        step("go live", False, e)
        raise failed(e, await rollback(str(e)[:200])) from e
    return steps, {"rule_id": rid, "sa_id": sa_id, "integration": cm.integration_title, "resource": resource}
