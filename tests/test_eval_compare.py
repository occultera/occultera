"""python -m app.eval: model comparison, Markdown report, cases from the decisions people made."""
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))


async def test_cases_from_history_use_decisions_and_rule_ids_only():
    os.environ.setdefault("WDT_DEMO", "true")
    from app import demo_seed
    from app import eval_compare as EC
    from app.config import load_settings
    from app.runtime import Runtime
    rt = Runtime(load_settings(os.path.join(ROOT, "config/demo.yaml")), demo=True)
    await rt.load_all_settings()
    await rt.resolve_wazuh_versions()
    await demo_seed.seed_demo(rt)
    assert await EC.cases_from_history(rt, "demo") == []                       # nobody decided anything yet
    items = await rt.inbox("demo")
    with_rules = [i for i in items if i["finding"].get("rule_ids")]
    await rt.inbox_act("demo", with_rules[0]["refs"], "acknowledged", None)
    await rt.inbox_act("demo", with_rules[1]["refs"], "false_positive", "scanner")
    cases = await EC.cases_from_history(rt, "demo")
    assert len(cases) == 1
    c = cases[0]
    assert c["expect"][0]["rules"] == [str(r) for r in with_rules[0]["finding"]["rule_ids"]]
    assert c["forbid"][0]["rules"] == [str(r) for r in with_rules[1]["finding"]["rule_ids"]]
    assert set(c) == {"name", "env", "from", "to", "expect", "forbid"}
    assert all(set(x) == {"id", "rules"} for x in c["expect"] + c["forbid"])     # no agent names, no text


def test_model_list_is_checked(monkeypatch):
    from app import eval_compare as EC
    with pytest.raises(ValueError, match="list"):
        EC.load_models("name: x")
    with pytest.raises(ValueError, match="duplicate"):
        EC.load_models("- {name: a}\n- {name: a}")
    with pytest.raises(ValueError, match="NOPE_KEY"):
        EC.load_models("- {name: a, api_key_env: NOPE_KEY}")
    monkeypatch.setenv("SOME_KEY", "k")
    m = EC.load_models("- {name: a, provider: openai, model: m, api_key_env: SOME_KEY}")
    assert EC.llm_update(m[0]) == {"provider": "openai", "model": "m", "api_key": "k"}


def test_summary_and_markdown():
    from app import eval_compare as EC
    models = [{"name": "a", "model": "big", "price_in": 3, "price_out": 15}, {"name": "b", "provider": "openai"}]
    res = [{"config": "a", "recall": 1.0, "noise_violations": [], "submitted": True, "findings": 4, "steps": 6,
            "seconds": 30, "input_tokens": 1_000_000, "output_tokens": 100_000},
           {"config": "a", "recall": 0.5, "noise_violations": [{"id": "x"}], "submitted": True, "findings": 2,
            "steps": 4, "seconds": 10, "input_tokens": 0, "output_tokens": 0},
           {"config": "b", "error": "boom"}]
    rows = EC.summarize(res, models)
    a, b = rows
    assert a["recall"] == 0.75 and a["noise"] == 1 and a["cost"] == round((3 + 1.5) / 2, 4) and a["steps"] == 5.0
    assert b["errors"] == 1 and b["recall"] is None and b["model"] == "openai"
    md = EC.markdown(rows, cases=1, repeat=2)
    assert "| a (`big`) | 0.75 | 1 | 2/2 |" in md and "| b (`openai`) | — |" in md
