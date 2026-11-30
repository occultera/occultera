# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Wazuh 5.x adapter (preview). The 4.x path in ``app/wazuh`` does not import from here; ``schema.SCHEMAS``
registers ``V5`` so environments with ``wazuh_version: 5`` bind it while 4.x environments keep ``V4``."""
