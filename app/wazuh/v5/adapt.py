# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Give an environment runtime the clients its bound schema needs: the 5.x adapters on 5.x, the plain 4.x
clients otherwise (same objects, so 4.x environments are untouched)."""
from __future__ import annotations

from typing import Any

from ..schema import schema_for
from .api import V5WazuhAPI
from .indexer import V5Indexer


def raw_indexer(ix: Any) -> Any:
    return ix.raw if isinstance(ix, V5Indexer) else ix


def raw_api(api: Any) -> Any:
    return api.raw if isinstance(api, V5WazuhAPI) else api


def adapt(rt: Any) -> None:
    five = schema_for(rt.env).version == 5
    ix, api = raw_indexer(rt.ix), raw_api(rt.api)
    rt.ix = V5Indexer(ix) if five else ix
    rt.api = V5WazuhAPI(api) if five and api is not None else api
