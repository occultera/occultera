# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""The indexer user that deploys rules on Wazuh 5.x: its role, how to create it and how to check it.

One definition (``ROLE``) used by the setup command (``python -m app.setup deploy-user``), the connection test and
docs/rule-deployment.md. Checked on 5.0.0 GA: creating a detector for a custom integration needs
``cluster:admin/wazuh/securityanalytics/logtype/write`` (403 without it), so both Security Analytics action
namespaces are granted.
"""
from __future__ import annotations

from typing import Any

ROLE_NAME = "occultera_deploy"
CLUSTER = ["cluster:admin/content_manager/*", "cluster:monitor/content_manager/*",
           "cluster:admin/opensearch/securityanalytics/*", "cluster:admin/wazuh/securityanalytics/*",
           "cluster_composite_ops", "indices:data/read/scroll", "indices:data/read/scroll/clear"]
CONTENT = ["read", "crud", "create_index", "indices:admin/exists", "indices:admin/get", "indices:admin/mapping/put",
           "indices:admin/refresh*", "indices:admin/aliases/get"]
EVENTS = ["read", "indices:admin/mappings/get", "indices:admin/resolve/index"]
ROLE: dict = {"cluster_permissions": CLUSTER, "index_permissions": [
    {"index_patterns": ["wazuh-threatintel-*", ".opensearch-sap-*"], "allowed_actions": CONTENT},
    {"index_patterns": ["wazuh-events-v5-*"], "allowed_actions": EVENTS}]}
SEC = "/_plugins/_security"


def missing(role: dict) -> list[str]:
    """What ``role`` (a Security API role document) lacks compared with ``ROLE``, by name."""
    have_c = set(role.get("cluster_permissions") or [])
    out = [f"cluster: {p}" for p in CLUSTER if p not in have_c]
    for want in ROLE["index_permissions"]:
        for pat in want["index_patterns"]:
            acts: set[str] = set()
            for ip in role.get("index_permissions") or []:
                if pat in (ip.get("index_patterns") or []):
                    acts |= set(ip.get("allowed_actions") or [])
            out += [f"{pat}: {a}" for a in want["allowed_actions"] if a not in acts]
    return out


async def create(admin: Any, username: str, password: str, role: str = ROLE_NAME) -> list[str]:
    """Create or update the role, the user and the mapping with an admin ``Indexer``; returns what was done."""
    done = []
    await admin.request("PUT", f"{SEC}/api/roles/{role}", ROLE)
    done.append(f"role {role}")
    await admin.request("PUT", f"{SEC}/api/internalusers/{username}",
                        {"password": password, "description": "Occultera rule deployment (Wazuh 5.x)"})
    done.append(f"user {username}")
    cur = await admin.request("GET", f"{SEC}/api/rolesmapping/{role}", ok_404=True) or {}
    users = sorted(set((cur.get(role) or {}).get("users") or []) | {username})
    await admin.request("PUT", f"{SEC}/api/rolesmapping/{role}", {"users": users})
    done.append(f"mapping {role} → {', '.join(users)}")
    return done


async def check(user_ix: Any, admin: Any | None = None, role: str = ROLE_NAME) -> str:
    """The connection test's "rule deploy" line: who the deploy user is (authinfo) and, when the role can be
    read (by the user itself or an admin), which permission is missing. Raises with the missing names."""
    info = await user_ix.request("GET", f"{SEC}/authinfo")
    roles = list(info.get("roles") or [])
    name = info.get("user_name") or "?"
    if role not in roles:
        raise RuntimeError(f"user {name} does not have the role {role} (roles: {', '.join(roles) or 'none'}) — "
                           "run: python -m app.setup deploy-user")
    doc = None
    for ix in (user_ix, admin):
        if ix is None:
            continue
        try:
            doc = (await ix.request("GET", f"{SEC}/api/roles/{role}", ok_404=True) or {}).get(role)
            break
        except RuntimeError:
            continue
    if doc is None:
        return f"{name} has {role} (role content not readable; permissions not compared)"
    gap = missing(doc)
    if gap:
        raise RuntimeError(f"role {role} lacks: {'; '.join(gap)} — run: python -m app.setup deploy-user")
    return f"{name} has {role}, all {len(CLUSTER)} cluster and index permissions present"
