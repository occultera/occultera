# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Field policy for what the AI reads: per field ``allow``, ``anonymize`` or ``never``.

The value scan in ``privacy.py`` finds personal data by its shape (e-mail, phone, national id …) wherever it is.
This adds a decision per *field*, as the Wazuh 5.x AI Assistant does: host, user and IP identities become
reversible pseudonyms (``<host:…>``), a field set to ``never`` is not sent at all, ``allow`` keeps the value (the
value scan still runs on it).

How it is applied:

* ``apply`` walks the structured data before it becomes text (tool results, the collected period): it drops
  ``never`` fields and *registers* the values of ``anonymize`` fields — also where Occultera's own structures carry
  them as keys or items (``agents``, ``srcips`` …) — with the environment's pseudonym of each;
* ``Masker.mask`` replaces every registered value in all text that leaves for a model (``scrub``), so a host name
  is masked in a log line or a count table as much as in its own field; tool calls map the pseudonyms back.

Off by default (``MaskProfile.fields_on``): with it off nothing changes. The defaults below are Occultera's own
decisions over the field names of the 4.x alerts (what Occultera sends) and of the Wazuh Common Schema.
"""
from __future__ import annotations

import re
import threading
from typing import Any

from .wazuh.vocabulary import SENT, WCS
from .wazuh.vocabulary import STRUCT_KEYS as _STRUCT

ACTIONS = ("allow", "anonymize", "never")
KINDS = ("host", "ip", "user", "val")
MIN_LEN = 3                  # shorter values are never scrubbed from text (too many false hits)
MAX_KNOWN = 20000            # registered values per environment
# built-in accounts are not personal data, and "ran as root" is what an analysis needs to see
SYSTEM_ACCOUNTS = frozenset({"root", "nobody", "daemon", "system", "local service", "network service",
                             "www-data", "sshd", "systemd-network", "systemd-resolve", "messagebus", "syslog"})

_HOST = re.compile(r"(^|\.)(hostname|system_name|node)$|^(agent|wazuh\.agent)\.name$|^host\.name$|^manager\.name$")
_IP = re.compile(r"(^|\.)(ip|srcip|dstip|gateway)$")
_USER = re.compile(r"(^|\.)user\.name$|^user\.(effective|target)\.name$|^data\.(srcuser|dstuser|user|user\.username)$"
                   r"|^file\.owner$|^group\.users$")


def recommended(field: str) -> tuple[str, str]:
    """Occultera's default ``(action, kind)`` for a field: identities are pseudonymised, everything else allowed."""
    if _HOST.search(field):
        return "anonymize", "host"
    if _IP.search(field):
        return "anonymize", "ip"
    if _USER.search(field):
        return "anonymize", "user"
    return "allow", "val"


def catalogue() -> list[dict]:
    """Every field of the policy table: name, the 4.x name it also governs, whether Occultera sends it, default."""
    from .wazuh.schema import to_logical
    from .wazuh.v5.schema import V5
    out, seen = [], set()
    for f in SENT + WCS:
        if f in seen:
            continue
        seen.add(f)
        alias = "" if f in SENT else to_logical(f, V5)
        alias = alias if alias != f and alias in SENT else ""
        act, kind = recommended(alias or f)
        out.append({"field": f, "alias": alias, "sent": f in SENT or bool(alias), "default": act, "kind": kind})
    return out


def effective(overrides: dict[str, str] | None) -> dict[str, tuple[str, str]]:
    """The policy in force: defaults with the profile's overrides; a 5.x name's setting also governs its 4.x name
    unless that one is set itself."""
    ov = dict(overrides or {})
    pol: dict[str, tuple[str, str]] = {}
    for row in catalogue():
        act = ov.get(row["field"], row["default"])
        kind = row["kind"] if row["kind"] != "val" or act != "anonymize" else "val"
        pol[row["field"]] = (act, kind)
        if row["alias"] and row["alias"] not in ov:
            pol[row["alias"]] = (act, kind if kind != "val" else recommended(row["alias"])[1])
    return pol


# ------------------------------------------------------------------ per-environment state
_LOCK = threading.Lock()
POLICIES: dict[str, dict[str, tuple[str, str]]] = {}
KNOWN: dict[str, dict[str, str]] = {}          # env id -> value -> pseudonym
_RX: dict[str, tuple[int, re.Pattern | None]] = {}


def set_policy(env_id: str, profile: Any, privacy_on: bool = True) -> None:
    """Called whenever an environment's settings are loaded or saved."""
    if privacy_on and profile is not None and getattr(profile, "fields_on", False):
        POLICIES[env_id] = effective(getattr(profile, "fields", None))
    else:
        POLICIES.pop(env_id, None)


def register(env_id: str, kind: str, value: Any) -> None:
    from .privacy import Masker
    v = str(value).strip()
    if len(v) < MIN_LEN or v.startswith("<") or env_id not in POLICIES:
        return
    if kind == "user" and v.lower() in SYSTEM_ACCOUNTS:
        return
    known = KNOWN.setdefault(env_id, {})
    if v in known or len(known) >= MAX_KNOWN:
        return
    with _LOCK:
        known[v] = Masker(scope=env_id)._tok(kind, v)


def apply(env_id: str, obj: Any) -> Any:
    """Drop ``never`` fields and register ``anonymize`` values (``scrub`` then replaces them in the text)."""
    pol = POLICIES.get(env_id)
    if not pol or obj is None:
        return obj

    def rule(path: str) -> tuple[str, str] | None:
        """The policy of a field reached through ``path``: the whole path or its tail, so a field nested in
        Occultera's own structures (``high_level.sample.data.srcuser``) is found as ``data.srcuser``."""
        parts = path.split(".")
        for i in range(len(parts)):
            tail = ".".join(parts[i:])
            if tail in pol:
                return pol[tail]
            for k, v in pol.items():
                if k.endswith(".*") and tail.startswith(k[:-1]):
                    return v
        return None

    def values(o: Any, kind: str) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                register(env_id, kind, k)
                if isinstance(v, dict | list):
                    values(v, kind)
                elif isinstance(v, str) and k in ("name", "agent", "ip"):
                    register(env_id, kind, v)
        elif isinstance(o, list):
            for x in o:
                if isinstance(x, dict):
                    for key in ("name", "agent", "ip"):
                        if isinstance(x.get(key), str):
                            register(env_id, kind, x[key])
                else:
                    values(x, kind)
        elif o is not None and not isinstance(o, bool):
            register(env_id, kind, o)

    def walk(o: Any, prefix: str) -> Any:
        if isinstance(o, list):
            return [walk(x, prefix) for x in o]
        if not isinstance(o, dict):
            return o
        # an aggregation result names its field once: {"field": <field>, "buckets": [{"key": <value>} …]}
        agg = rule(str(o.get("field"))) if isinstance(o.get("field"), str) and "buckets" in o else None
        if agg and agg[0] == "anonymize":
            for b in o.get("buckets") or []:
                if isinstance(b, dict):
                    register(env_id, agg[1], b.get("key"))
        out = {}
        for k, v in o.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            r = rule(path) or (rule(str(k)) if "." in str(k) else None)
            if r and r[0] == "never":
                continue
            if r and r[0] == "anonymize":
                values(v, r[1])
            elif str(k) in _STRUCT and (pol.get(_STRUCT[str(k)]) or ("", ""))[0] == "anonymize":
                values(v, pol[_STRUCT[str(k)]][1])
            out[k] = walk(v, path)
        return out

    return walk(obj, "")


def scrub(env_id: str, text: str) -> str:
    """Replace every registered value of the environment in ``text`` with its pseudonym."""
    known = KNOWN.get(env_id)
    if not known or not text or env_id not in POLICIES:
        return text
    size, rx = _RX.get(env_id, (-1, None))
    if size != len(known):
        alts = "|".join(re.escape(v) for v in sorted(known, key=len, reverse=True))
        rx = re.compile(rf"(?<![\w.\-@])(?:{alts})(?![\w\-@])")      # also inside paths (/home/<user>/…)
        _RX[env_id] = (len(known), rx)
    assert rx is not None
    return rx.sub(lambda m: known.get(m.group(0), m.group(0)), text)
