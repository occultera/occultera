# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Regular expressions that come from a rule (a person or the AI wrote them), matched on event text.

RE2 matches in time linear in the text, so no pattern can stall the application (``re`` backtracks: ``(a+)+$``
or ``x.*x.*x.*y`` run for minutes on a long log line). RE2 has no look-around and no back-references; the Lucene
regexps of Wazuh 5.x have neither.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import re2

MAX_PATTERN = 2000      # converted OS_Regex patterns are long (\p becomes a character class)


class PatternError(ValueError):
    """The pattern is not valid, or uses something RE2 does not have."""


def _clean(text: str) -> str:
    """RE2 works on UTF-8; a broken log line can carry a lone surrogate, which has no UTF-8 form."""
    return text if text.isascii() else text.encode("utf-8", "replace").decode("utf-8")


@lru_cache(maxsize=512)
def compile_pattern(pattern: str) -> Any:
    if len(pattern) > MAX_PATTERN:
        raise PatternError(f"the regular expression is longer than {MAX_PATTERN} characters")
    pattern = _clean(pattern)
    opts = re2.Options()
    opts.log_errors = False
    try:
        return re2.compile(pattern, opts)
    except re2.error as e:
        msg = e.args[0] if e.args else e
        msg = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else msg
        raise PatternError(f"regular expression not supported: {msg}") from e


def search(pattern: str, text: str) -> bool:
    return compile_pattern(pattern).search(_clean(text)) is not None
