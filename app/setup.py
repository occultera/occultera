# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Setup commands.

    python -m app.setup deploy-user --env prod     # Wazuh 5.x: create the rule deployment user and role

The indexer admin is read from OCCULTERA_INDEXER_ADMIN_USER / OCCULTERA_INDEXER_ADMIN_PASSWORD; the deployment
user and its password are the environment's ``rule_deploy.username`` / ``password``. No secret is printed.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

from .config import load_settings
from .runtime import Runtime, demo_enabled


async def deploy_user(env_id: str) -> int:
    from .wazuh.indexer import Indexer
    from .wazuh.schema import schema_for
    from .wazuh.v5 import deployuser
    rt = Runtime(load_settings(os.environ.get("WDT_CONFIG") or "config/environments.yaml"), demo=demo_enabled())
    try:
        await rt.resolve_wazuh_versions()
        env = rt.get(env_id).env
        if schema_for(env).version != 5:
            print(f"{env_id} is not a Wazuh 5.x environment; see docs/rule-deployment.md for 4.x", file=sys.stderr)
            return 2
        cfg = env.rule_deploy
        if not cfg.username or not cfg.password:
            print(f"set rule_deploy.username and rule_deploy.password for {env_id} first", file=sys.stderr)
            return 2
        au, ap = os.environ.get("OCCULTERA_INDEXER_ADMIN_USER"), os.environ.get("OCCULTERA_INDEXER_ADMIN_PASSWORD")
        if not au or not ap:
            print("set OCCULTERA_INDEXER_ADMIN_USER and OCCULTERA_INDEXER_ADMIN_PASSWORD", file=sys.stderr)
            return 2
        admin = Indexer(env.indexer.model_copy(update={"username": au, "password": ap}))
        user = Indexer(env.indexer.model_copy(update={"username": cfg.username, "password": cfg.password}))
        try:
            for line in await deployuser.create(admin, cfg.username, cfg.password):
                print("[OK ] " + line)
            print("[OK ] " + await deployuser.check(user, admin))
        except RuntimeError as e:
            print(f"[ERR] {e}", file=sys.stderr)
            return 1
        finally:
            await admin.close()
            await user.close()
        return 0
    finally:
        await rt.close()


def main():
    p = argparse.ArgumentParser(prog="python -m app.setup", description="Occultera setup commands")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("deploy-user", help="Wazuh 5.x: create the indexer user and role for rule deployment")
    d.add_argument("--env", required=True, help="environment id")
    a = p.parse_args()
    sys.exit(asyncio.run(deploy_user(a.env)))


if __name__ == "__main__":
    main()
