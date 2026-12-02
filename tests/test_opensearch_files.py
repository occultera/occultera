"""deploy/opensearch: the shard template and the ISM retention policy generator."""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(__file__))
D = os.path.join(ROOT, "deploy", "opensearch")


def _gen():
    spec = importlib.util.spec_from_file_location("ism_policy", os.path.join(D, "ism_policy.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_template_wins_over_the_wazuh_template():
    t = json.load(open(os.path.join(D, "wazuh-alerts-1-shard.template.json")))
    assert t["order"] > 0 and t["settings"]["index.number_of_shards"] == 1
    assert all(p.startswith("wazuh-") for p in t["index_patterns"])


def test_policy_matches_the_checked_in_file_and_refuses_occultera_indices(capsys):
    m = _gen()
    assert m.policy(180, m.DEFAULT_PATTERNS) == json.load(open(os.path.join(D, "wazuh-retention-180d.policy.json")))
    p = m.policy(30, ["wazuh-archives-4.x-*"])["policy"]
    assert p["states"][0]["transitions"][0]["conditions"]["min_index_age"] == "30d"
    for bad in ("*", "daily-triage-*", "*-knowledge", "occultera-*"):
        assert m.main(["--pattern", bad]) == 2
    import pytest
    with pytest.raises(SystemExit):
        m.main(["--days", "0"])
