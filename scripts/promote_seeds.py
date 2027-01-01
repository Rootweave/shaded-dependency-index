"""From discovery to seeds.

Usage:
  python3 -I scripts/promote_seeds.py targets DISCOVERED.tsv TARGETS.tsv [--top N] [--index INDEX.jsonl]
      the latest version of the N most-depended-upon candidates (default all) as build targets; with --index, only
      candidates of which no version is indexed yet (so a daily run takes the next N)
  python3 -I scripts/promote_seeds.py seeds INDEX.jsonl DISCOVERED.tsv data/seeds.tsv
      appends the candidates whose scanned version embeds at least one library and that are not seeds yet

DISCOVERED.tsv (scripts/discover.py): group, artifact, classifier, latest version, dependents."""

from __future__ import annotations

import datetime
import json
import sys


def discovered(path: str) -> list[tuple[str, str, str, str, int]]:
    out = []
    for line in open(path, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) == 5:
            out.append((parts[0], parts[1], parts[2], parts[3], int(parts[4])))
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    if argv[0] == "targets":
        top = int(argv[argv.index("--top") + 1]) if "--top" in argv else None
        known: set[tuple[str, str, str]] = set()
        if "--index" in argv:
            for line in open(argv[argv.index("--index") + 1], encoding="utf-8"):
                if line.strip():
                    o = json.loads(line)
                    known.add((o["group"], o["artifact"], o.get("classifier", "")))
        rows = [r for r in discovered(argv[1]) if (r[0], r[1], r[2]) not in known][:top]
        with open(argv[2], "w", encoding="utf-8") as f:
            for g, a, c, v, _ in rows:
                f.write("\t".join([g, a, v] + ([c] if c else [])) + "\n")
        print(f"{len(rows)} targets -> {argv[2]}")
        return 0
    if argv[0] == "seeds" and len(argv) == 4:
        index, disc, seeds = argv[1], argv[2], argv[3]
        embeds = set()
        for line in open(index, encoding="utf-8"):
            if line.strip():
                o = json.loads(line)
                if o["embedded"]:
                    embeds.add((o["group"], o["artifact"], o.get("classifier", "")))
        have = set()
        for line in open(seeds, encoding="utf-8"):
            if line.strip() and not line.startswith("#"):
                p = line.rstrip("\n").split("\t")
                have.add((p[0], p[1], p[2] if len(p) > 2 else ""))
        new = [(g, a, c, n) for g, a, c, _, n in discovered(disc) if (g, a, c) in embeds and (g, a, c) not in have]
        if new:
            with open(seeds, "a", encoding="utf-8") as f:
                f.write(f"# Discovered {datetime.date.today().isoformat()} (scripts/discover.py; their latest release embeds libraries):\n")
                for g, a, c, _ in new:
                    f.write("\t".join([g, a] + ([c] if c else [])) + "\n")
        print(f"{len(new)} seeds added")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
