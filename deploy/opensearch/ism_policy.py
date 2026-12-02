#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Print an OpenSearch ISM policy that deletes daily Wazuh indices after N days.

    python3 deploy/opensearch/ism_policy.py --days 180 > wazuh-retention.policy.json
    python3 deploy/opensearch/ism_policy.py --days 90 --pattern "wazuh-archives-4.x-*"

Refuses patterns that would match Occultera's own indices: they are not split by date, so a delete-after-N-days
policy would delete the whole knowledge base once the index is N days old (see app/store.py).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import sys

DEFAULT_PATTERNS = ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"]
# examples of Occultera's indices (<storage_prefix>-runs|knowledge|events|settings, default prefix "daily-triage")
PROTECTED = ["daily-triage-knowledge", "daily-triage-runs", "occultera-knowledge", "occultera-runs"]


def policy(days: int, patterns: list[str], priority: int = 100) -> dict:
    return {"policy": {
        "description": f"Occultera retention: delete {', '.join(patterns)} after {days} days",
        "default_state": "hot",
        "states": [
            {"name": "hot", "actions": [],
             "transitions": [{"state_name": "delete", "conditions": {"min_index_age": f"{days}d"}}]},
            {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
        ],
        "ism_template": [{"index_patterns": patterns, "priority": priority}],
    }}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", type=int, default=180, help="age in days after which an index is deleted (default 180)")
    ap.add_argument("--pattern", action="append", help=f"index pattern, repeatable (default {DEFAULT_PATTERNS})")
    ap.add_argument("--priority", type=int, default=100)
    a = ap.parse_args(argv)
    pats = a.pattern or DEFAULT_PATTERNS
    if a.days < 1:
        ap.error("--days must be at least 1")
    bad = [p for p in pats if p in ("*", "") or any(fnmatch.fnmatchcase(x, p) for x in PROTECTED)]
    if bad:
        print(f"refused: {bad} would also match Occultera's own indices (the only copy of its knowledge base)",
              file=sys.stderr)
        return 2
    json.dump(policy(a.days, pats, a.priority), sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
