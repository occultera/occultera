# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Which Wazuh major version an environment talks to.

The server API says it outright (``GET /`` → ``api_version``). Without an API the index patterns tell:
``wazuh-alerts-4.x-*`` holds documents on 4.x, ``wazuh-findings-v5-*`` on 5.x. ``GET /`` still answers on 5.x
(``/manager/info`` is gone there). ``wazuh/resolve.py`` turns the answer into the binding for ``auto``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

V5_FINDINGS = "wazuh-findings-v5-*"
_VER = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class Detection:
    major: int | None       # None: could not tell
    version: str            # full version when the API answered, else ""
    source: str             # "api", "indices" or "none"


def major_of(version: str | None) -> int | None:
    m = _VER.match(str(version or "").strip())
    return int(m.group(1)) if m else None


async def detect(api: Any, ix: Any, alerts_index: str) -> Detection:
    if api is not None:
        try:
            v = str((await api.info()).get("api_version") or "")
            if major_of(v):
                return Detection(major_of(v), v.lstrip("v"), "api")
        except Exception:  # noqa: BLE001 - fall back to the indices
            pass
    # 5.x first: a server upgraded from 4.x may still keep its old wazuh-alerts-4.x-* indices, while a 4.x server
    # never has wazuh-findings-v5-*
    for pattern, major in ((V5_FINDINGS, 5), (alerts_index, 4)):
        if major == 4 and pattern.startswith(V5_FINDINGS.rstrip("*")):
            continue  # a 5.x environment's alerts pattern is not evidence of 4.x
        try:
            if await ix.count(pattern, {"match_all": {}}) > 0:
                return Detection(major, "", "indices")
        except Exception:  # noqa: BLE001 - a missing pattern is not an answer
            continue
    return Detection(None, "", "none")


def verdict(configured: str, d: Detection) -> tuple[bool, str]:
    """(ok, detail) for the connection test."""
    seen = f"Wazuh {d.version or str(d.major) + '.x'} (from the {d.source})" if d.major else "version unknown"
    if d.major == 5 and str(configured) == "5":
        return True, f"{seen}; schema 5.x (preview)"
    if d.major == 5 and configured in ("auto", "", None):
        return True, f"{seen}; schema 5.x (auto, preview)"
    if configured not in ("auto", "", None) and d.major and str(d.major) != str(configured):
        return False, f"{seen}, but wazuh_version is {configured}"
    if d.major is None and str(configured) == "5":
        return True, f"{seen}; using the 5.x schema from wazuh_version"
    if d.major is None:
        return True, f"{seen}; assuming 4.x (set wazuh_version to be explicit)"
    return True, f"{seen}; schema {d.major}.x"
