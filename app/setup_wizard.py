# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""New environment wizard: test a Wazuh connection with the credentials an administrator types, before anything
is written, and hand back the configuration to paste.

Nothing is stored: the passwords are used for the probe and dropped; the result names the variables to put them in
(``<ID>_INDEXER_PASSWORD``), never the values. Connections and credentials stay in the configuration file and the
environment (the config directory is mounted read-only in the shipped Compose file and Kubernetes manifests), so the
wizard writes no file either: it checks, explains and generates.

Checks: indexer reachable, which account it is (an admin account is flagged: the documented read-only roles are
enough), Wazuh version, alerts and vulnerabilities readable, the results indices, the server API login and its role,
and on 5.x the schema drift check. Each check is ``ok``, ``warn`` (works, but not as recommended), ``fail`` or
``skip``.
"""
from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config.models import Endpoint
from .wazuh.detect import detect
from .wazuh.indexer import Indexer
from .wazuh.schema import V4
from .wazuh.v5.schema import V5

ID_RX = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
PEM_RX = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
MAX_PEM = 64 * 1024
V4_ALERTS, V4_VULNS = V4.alerts_index, V4.vuln_index
ADMIN_ROLES = {"all_access", "admin", "security_manager"}


@dataclass
class Target:
    id: str
    name: str
    indexer_url: str
    indexer_user: str = ""
    indexer_password: str = ""
    verify_tls: bool = True
    ca_file: str = ""            # a path the container can read, e.g. /app/config/certs/root-ca.pem
    ca_pem: str = ""             # or the certificate itself, used for the probe only
    api_url: str = ""
    api_user: str = ""
    api_password: str = ""
    storage_prefix: str = "daily-triage"
    steps: list[dict] = field(default_factory=list)


def check_url(url: str) -> str:
    """http(s) URL without credentials or fragments; raises ValueError with the reason."""
    u = urlsplit((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("the URL must start with https:// (or http://) and name a host")
    if u.username or u.password:
        raise ValueError("put the user name and password in their own fields, not in the URL")
    if u.query or u.fragment:
        raise ValueError("the URL takes no query or fragment")
    return f"{u.scheme}://{u.netloc}{u.path.rstrip('/')}"


def blocked_host(url: str) -> bool:
    """Link-local and metadata addresses are never probed (a wizard must not become a way to reach them)."""
    host = urlsplit(url).hostname or ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.lower() in ("metadata.google.internal", "metadata")
    return ip.is_link_local or ip.is_multicast or ip.is_unspecified


def env_prefix(env_id: str) -> str:
    return env_id.upper().replace("-", "_")


def validate(t: Target) -> None:
    if not ID_RX.match(t.id or ""):
        raise ValueError("id: lowercase letters, digits and -, starting with a letter (used in URLs)")
    if not (t.name or "").strip():
        raise ValueError("name is required")
    t.indexer_url = check_url(t.indexer_url)
    if t.api_url:
        t.api_url = check_url(t.api_url)
    for u in (t.indexer_url, t.api_url):
        if u and blocked_host(u):
            raise ValueError("this address is not allowed (link-local or metadata)")
    if t.ca_pem and (len(t.ca_pem) > MAX_PEM or not PEM_RX.search(t.ca_pem)):
        raise ValueError("the CA certificate must be PEM text (-----BEGIN CERTIFICATE----- …)")
    if t.ca_file and not t.ca_file.startswith("/"):
        raise ValueError("ca_file must be an absolute path inside the container, e.g. /app/config/certs/root-ca.pem")
    if not re.match(r"^[a-z][a-z0-9_-]{0,40}$", t.storage_prefix or ""):
        raise ValueError("storage_prefix: lowercase letters, digits, - and _")


def _add(t: Target, key: str, status: str, detail: str, advice: str = "", **args: Any) -> None:
    t.steps.append({"key": key, "status": status, "detail": detail, "advice": advice, "args": args})


async def probe(t: Target, transport: httpx.AsyncBaseTransport | None = None,
                api_transport: httpx.AsyncBaseTransport | None = None) -> Target:
    """Run every check; ``t.steps`` gets the results. Never raises for a failed check."""
    validate(t)
    ca_tmp = None
    if t.ca_pem:
        fd, ca_tmp = tempfile.mkstemp(prefix="occ-ca-", suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii", errors="ignore") as f:
            f.write(t.ca_pem)
    verify_ca = ca_tmp or (t.ca_file or None)
    ep = Endpoint(url=t.indexer_url, username=t.indexer_user, password=t.indexer_password,
                  verify_tls=t.verify_tls, ca_file=verify_ca, timeout=15)
    ix = Indexer(ep, transport=transport)
    api = None
    try:
        try:
            h = await ix.cluster_health()
            _add(t, "indexer", "ok", f"cluster {h.get('cluster_name', '?')}, status {h.get('status')}")
        except Exception as e:  # noqa: BLE001
            _add(t, "indexer", "fail", _short(e), "wiz.adv.indexer")
            return t
        await _account(t, ix)
        if t.api_url:
            from .wazuh.api import WazuhAPI
            api = WazuhAPI(Endpoint(url=t.api_url, username=t.api_user, password=t.api_password,
                                    verify_tls=t.verify_tls, ca_file=verify_ca, timeout=15), transport=api_transport)
        d = await detect(api, ix, V4_ALERTS)
        major = d.major
        _add(t, "version", "ok" if major else "warn",
             f"Wazuh {d.version or (str(major) + '.x' if major else '?')} ({d.source})",
             "" if major else "wiz.adv.version")
        sch = V5 if major == 5 else V4
        alerts, vulns = sch.alerts_index, sch.vuln_index
        try:
            n = await ix.count(alerts, {"range": {sch.TS: {"gte": "now-24h"}}})
            _add(t, "alerts", "ok" if n else "warn", f"{n:,} in {alerts} (24 h)", "" if n else "wiz.adv.alerts",
                 index=alerts)
        except Exception as e:  # noqa: BLE001
            _add(t, "alerts", "fail", _short(e), "wiz.adv.alerts_perm", index=alerts)
        try:
            n = await ix.count(vulns, {"match_all": {}})
            _add(t, "vulns", "ok" if n else "skip", f"{n:,} in {vulns}", "" if n else "wiz.adv.vulns")
        except Exception as e:  # noqa: BLE001
            _add(t, "vulns", "warn", _short(e), "wiz.adv.vulns")
        await _storage(t, ix)
        if api is not None:
            await _api(t, api)
        else:
            _add(t, "api", "skip", "", "wiz.adv.api_none")
        if major == 5:
            await _drift(t, ix, alerts, vulns)
        t.steps.append({"key": "_detected", "major": major, "alerts_index": alerts, "vuln_index": vulns})
        return t
    finally:
        await ix.close()
        if api is not None:
            await api.close()
        if ca_tmp:
            os.unlink(ca_tmp)


async def _account(t: Target, ix: Indexer) -> None:
    try:
        info = await ix.request("GET", "/_plugins/_security/authinfo", ok_404=True)
    except Exception as e:  # noqa: BLE001
        _add(t, "account", "warn", _short(e))
        return
    if not info:
        _add(t, "account", "skip", "security plugin not enabled")
        return
    roles = set(info.get("roles") or []) | set(info.get("backend_roles") or [])
    user = info.get("user_name") or t.indexer_user
    if roles & ADMIN_ROLES or user == "admin":
        _add(t, "account", "warn", f"{user}: {', '.join(sorted(roles)) or '-'}", "wiz.adv.admin")
    else:
        _add(t, "account", "ok", f"{user}: {', '.join(sorted(roles)) or '-'}")


async def _storage(t: Target, ix: Indexer) -> None:
    idx = f"{t.storage_prefix}-knowledge"
    try:
        exists = await ix.index_exists(idx)
    except Exception as e:  # noqa: BLE001
        _add(t, "storage", "warn", _short(e), "wiz.adv.storage", prefix=t.storage_prefix)
        return
    if not exists:
        _add(t, "storage", "skip", f"{t.storage_prefix}-* not created yet", "wiz.adv.storage_new",
             prefix=t.storage_prefix)
        return
    probe_id = f"_wizard_probe_{t.id}"
    try:
        await ix.put_doc(idx, probe_id, {"id": probe_id, "env": "__meta__", "kind": "probe", "status": "closed",
                                         "title": "probe"})
        await ix.request("DELETE", f"/{idx}/_doc/{probe_id}", ok_404=True)
        _add(t, "storage", "ok", f"{t.storage_prefix}-* writable (existing installation)")
    except Exception as e:  # noqa: BLE001
        _add(t, "storage", "fail", _short(e), "wiz.adv.storage", prefix=t.storage_prefix)


async def _api(t: Target, api: Any) -> None:
    try:
        info = await api.info()
    except Exception as e:  # noqa: BLE001
        _add(t, "api", "fail", _short(e), "wiz.adv.api")
        return
    roles: list[str] = []
    try:
        me = await api.get("/security/users/me")
        items = ((me.get("data") or {}).get("affected_items") or [{}])
        roles = [str(r.get("name") or r.get("id")) if isinstance(r, dict) else str(r)    # 5.x: objects; 4.x: ids
                 for r in items[0].get("roles") or []]
    except Exception:  # noqa: BLE001 - the role is a recommendation, not a requirement
        pass
    detail = f"Wazuh {info.get('api_version', '?')}" + (f", roles {', '.join(roles)}" if roles else "")
    admin = any(r in ("1", "administrator") for r in roles) or t.api_user in ("wazuh", "wazuh-wui")
    _add(t, "api", "warn" if admin else "ok", detail, "wiz.adv.api_admin" if admin else "")


async def _drift(t: Target, ix: Indexer, alerts: str, vulns: str) -> None:
    from .wazuh import drift
    env = type("E", (), {"alerts_index": alerts, "vuln_index": vulns})()
    try:
        found = await drift.check(ix, env)
    except Exception as e:  # noqa: BLE001
        _add(t, "schema", "warn", _short(e))
        return
    if not found:
        _add(t, "schema", "ok", f"as in Wazuh {drift.REFERENCE_RELEASE()}")
    else:
        bad = any(x["severity"] == "critical" for x in found)
        _add(t, "schema", "fail" if bad else "warn", drift.summary(found), "wiz.adv.schema")


def _short(e: Exception) -> str:
    s = f"{type(e).__name__}: {e}"
    return s if len(s) <= 300 else s[:297] + "…"


def config(t: Target) -> dict[str, str]:
    """The YAML block for environments.yaml and the .env lines; secrets as variable names only."""
    det = next((s for s in t.steps if s.get("key") == "_detected"), {})
    p = env_prefix(t.id)
    tls = ["      verify_tls: true" if t.verify_tls else "      verify_tls: false    # prefer ca_file"]
    ca = t.ca_file or ("/app/config/certs/" + t.id + "-root-ca.pem" if t.ca_pem else "")
    if ca:
        tls.append(f"      ca_file: {ca}")
    lines = [f"  - id: {t.id}", f"    name: {_yaml_str(t.name)}", "    indexer:", f"      url: {t.indexer_url}",
             f"      username: ${{{p}_INDEXER_USER}}", f"      password: ${{{p}_INDEXER_PASSWORD}}", *tls]
    if t.api_url:
        lines += ["    api:", f"      url: {t.api_url}", f"      username: ${{{p}_API_USER}}",
                  f"      password: ${{{p}_API_PASSWORD}}", *tls]
    lines += ["    wazuh_version: auto", f"    alerts_index: {det.get('alerts_index') or V4_ALERTS}",
              f"    vuln_index: {det.get('vuln_index') or V4_VULNS}", f"    storage_prefix: {t.storage_prefix}"]
    env = [f"{p}_INDEXER_USER={t.indexer_user}", f"{p}_INDEXER_PASSWORD="]
    if t.api_url:
        env += [f"{p}_API_USER={t.api_user}", f"{p}_API_PASSWORD="]
    out = {"yaml": "environments:\n" + "\n".join(lines) + "\n", "env": "\n".join(env) + "\n"}
    if t.ca_pem:
        out["ca"] = ca
    return out


def _yaml_str(s: str) -> str:
    s = s.strip().replace("\n", " ")
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
