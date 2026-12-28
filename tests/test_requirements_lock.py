# SPDX-License-Identifier: AGPL-3.0-only
"""The container installs requirements.lock, the tests requirements.txt: the lock must satisfy the ranges."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _v(s):
    return tuple(int(x) for x in re.findall(r"\d+", s))


def test_lock_satisfies_requirements():
    lock = dict(re.findall(r"^([a-z0-9-]+)==([0-9.]+)", (ROOT / "requirements.lock").read_text(encoding="utf-8"), re.M))
    bad = []
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"([A-Za-z0-9-]+)>=([0-9.]+)(?:,<([0-9.]+))?$", line.split("#")[0].strip())
        if not line.split("#")[0].strip():
            continue
        assert m, f"unexpected line in requirements.txt: {line}"
        name, low, high = m.group(1).lower(), m.group(2), m.group(3)
        have = lock.get(name)
        if not have or _v(have) < _v(low) or (high and _v(have) >= _v(high)):
            bad.append(f"{name}: {line} but locked {have}")
    assert not bad, "run tools/update-lock.sh:\n" + "\n".join(bad)
