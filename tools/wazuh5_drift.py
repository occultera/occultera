#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Rüstem Duru
"""Compare a Wazuh 5.x discovery dump with the fields Occultera relies on (schema drift).

    python tools/wazuh5_drift.py /path/to/discovery-dir            # report, exit 1 when a field is missing
    python tools/wazuh5_drift.py /path/to/discovery-dir --write-reference --release 5.0.0

The directory is what the discovery script writes: ``mapping-wazuh-findings-v5-.json`` and
``mapping-wazuh-states-.json`` (``GET <pattern>/_mapping``). Run it on the day a new Wazuh 5 release is out, before
switching the live check's reference with ``--write-reference``.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.wazuh import drift  # noqa: E402
from app.wazuh import schema as _schema  # noqa: E402,F401 - import order of the schema package
from app.wazuh.v5.schema import V5  # noqa: E402

FILES = {"findings": ("mapping-wazuh-findings-v5-.json", None),
         "vulnerabilities": ("mapping-wazuh-states-.json", "vulnerabilities")}


def load(d: Path) -> tuple[dict[str, set[str]], set[str]]:
    out, objects = {}, set()
    for kind, (name, only) in FILES.items():
        m = json.loads((d / name).read_text(encoding="utf-8"))
        if only:
            m = {k: v for k, v in m.items() if only in k}
        out[kind] = drift.mapping_fields(m)
        objects |= drift.mapping_objects(m)
    return out, objects


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dir", type=Path)
    ap.add_argument("--write-reference", action="store_true", help="make this dump the new reference")
    ap.add_argument("--release", default="", help="the Wazuh release of the dump (for --write-reference)")
    a = ap.parse_args(argv)
    fields, objects = load(a.dir)
    if a.write_reference:
        if not a.release:
            ap.error("--release is required with --write-reference")
        data = drift.build_reference(V5, fields, a.release, objects)
        drift.REFERENCE_FILE.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        print(f"wrote {drift.REFERENCE_FILE} ({', '.join(f'{k}: {len(data[k])}' for k in fields)})")
        return 0
    found = [x for kind, present in fields.items() for x in drift.compare(kind, present)]
    ref = drift.reference()
    print(f"reference: {json.loads(drift.REFERENCE_FILE.read_text())['_release']} · "
          + ", ".join(f"{k} {len(ref.get(k, []))} fields" for k in fields))
    if not found:
        print("no drift: every reference field is still mapped")
        return 0
    for x in found:
        print(f"{x['severity']:8} {x['kind']:15} {x['field']:40} {('→ ' + x['hint'] + '?') if x['hint'] else ''}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
