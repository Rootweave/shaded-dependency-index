"""Recomputes the advisories of every embedded library in an index from OSV (advisories change daily; scans do not).

Usage: python3 -I scripts/refresh_advisories.py INDEX.jsonl

An identified version gets the advisories of its artifact and of the name it also stands for ("also_as"); a tie
gets those common to all candidates; too little evidence (no version, no candidates) gets none. Fails without writing
when OSV cannot be read (the index then keeps yesterday's advisories)."""

from __future__ import annotations

import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osvquery import osv_batch  # noqa: E402


def names(e: dict) -> list[str]:
    return list(dict.fromkeys([f"{e['group']}:{e['artifact']}"] + ([e["also_as"]] if e.get("also_as") else [])))


def refresh(records: list[dict], query=osv_batch) -> int:
    pairs = []
    for r in records:
        for e in r["embedded"]:
            versions = [e["version"]] if e.get("version") else list(e.get("candidates") or [])
            pairs += [(n, v) for n in names(e) for v in versions]
    adv = query(pairs) if pairs else {}
    changed = 0
    for r in records:
        for e in r["embedded"]:
            if e.get("version"):
                new = sorted(set().union(*(adv[(n, e["version"])] for n in names(e))))
            elif e.get("candidates"):
                sets = [set().union(*(adv[(n, v)] for n in names(e))) for v in e["candidates"]]
                new = sorted(set.intersection(*sets))
            else:
                new = []
            if new != e.get("advisories"):
                changed += 1
                e["advisories"] = new
    return changed


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    path = argv[0]
    records = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    changed = refresh(records)
    today = datetime.date.today().isoformat()
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        for r in records:
            r["advisories_checked"] = today
            f.write(json.dumps(r, sort_keys=True) + "\n")
    os.replace(path + ".tmp", path)
    print(f"{len(records)} records, {changed} embedded libraries with changed advisories")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
