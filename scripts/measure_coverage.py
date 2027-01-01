"""What SBOM-based scanners already see: for each indexed artifact version whose embedded libraries have advisories,
the advisories OSV lists for the artifact's own coordinates, and how many of the embedded libraries' advisories (by id
or alias) are among them. Usage: python3 -I scripts/measure_coverage.py INDEX.jsonl"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osvquery import UA, osv_batch  # noqa: E402


def aliases(ids: set[str]) -> dict[str, set[str]]:
    out = {}
    for i in sorted(ids):
        with urllib.request.urlopen(urllib.request.Request(f"https://api.osv.dev/v1/vulns/{i}", headers=UA), timeout=60) as r:
            v = json.loads(r.read())
        out[i] = {i, *v.get("aliases", []), *v.get("upstream", [])}
    return out


def main(argv: list[str]) -> int:
    recs = [json.loads(line) for line in open(argv[0], encoding="utf-8") if line.strip()]
    recs = [r for r in recs if any(e["advisories"] for e in r["embedded"])]
    own = osv_batch([(f"{r['group']}:{r['artifact']}", r["version"]) for r in recs])
    own_ids = set().union(*own.values()) if own else set()
    al = aliases(own_ids)
    total = covered = 0
    with_own = 0
    for r in recs:
        mine = own[(f"{r['group']}:{r['artifact']}", r["version"])]
        with_own += bool(mine)
        mine_all = set().union(*(al[i] for i in mine)) if mine else set()
        emb = {a for e in r["embedded"] for a in e["advisories"]}
        total += len(emb)
        covered += len(emb & mine_all)
    print(f"{len(recs)} artifact versions embed libraries with advisories; {with_own} have advisories of their own in OSV; "
          f"embedded advisories (distinct per artifact version): {total}, of which {covered} are among the artifact's own "
          f"advisories ({covered / total:.1%})" if total else "nothing to measure")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
