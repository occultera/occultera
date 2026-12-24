"""The Today page's lists (app/worklist.py)."""
from datetime import UTC, datetime, timedelta

from app import worklist as w


def _k(kind, status, **kw):
    return {"id": kind + status, "kind": kind, "status": status, "updated_at": "2026-12-24T10:00:00Z", **kw}


def test_rules_that_still_need_someone():
    kb = [_k("rule_draft", "proposed"), _k("rule_draft", "active", deploy={"state": "deployed"}),
          _k("rule_exception", "active", deploy={"state": "failed_dirty"}), _k("rule_draft", "active", title="approved"),
          _k("rule_draft", "active", promoted={"by": "x"}), _k("baseline", "proposed"), _k("baseline", "active"),
          _k("request", "active"), _k("open_item", "active"), _k("open_item", "proposed")]
    rules, proposals, items = w.split_knowledge(kb, can_deploy=True)
    assert [r.get("deploy", {}).get("state") for r in rules] == ["failed_dirty", None, None]      # broken first
    assert {p["kind"] for p in proposals} == {"baseline", "open_item"} and len(items) == 2
    # without deployment, an approved draft is the operator's to install by hand: it does not wait here for ever
    assert len(w.split_knowledge(kb, can_deploy=False)[0]) == 2


def test_health_flags_are_not_work_items_and_keep_their_inbox_index():
    inbox = [{"finding": {"title": "Low", "severity": "low"}}, {"finding": {"title": "Disk full", "severity": "high"}},
             {"finding": {"title": "Brute force", "severity": "high"}}]
    work, health = w.split_health(inbox, [{"message": "disk full ", "severity": "critical"}])
    assert [(x["finding"]["title"], x["idx"]) for x in work] == [("Brute force", 2), ("Low", 0)]
    assert health[0]["item"]["idx"] == 1


def test_recent_events_leave_out_old_and_muted():
    now = datetime.now(UTC)
    ts = [(now - timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ") for h in (1, 2, 30)]
    ev = [{"created_at": ts[0], "status": "notified"}, {"created_at": ts[1], "status": "muted"},
          {"created_at": ts[2], "status": "notified"}]
    assert w.recent(ev) == ev[:1]
