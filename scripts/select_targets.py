"""Target artifact versions for the index: the latest releases of each seed artifact.

Usage: python3 -I scripts/select_targets.py SEEDS.tsv TARGETS.tsv [--latest N] [--backfill K] [--index INDEX.jsonl]

SEEDS.tsv: group<TAB>artifact[<TAB>classifier] (# comments). For each, maven-metadata.xml's releases (pre-releases left
out by version token, as shaded-jar-audit does), the latest N (default 3) and up to K older ones (newest first) - minus
those already in INDEX.jsonl."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request

CENTRAL = "https://repo1.maven.org/maven2"
UA = {"User-Agent": "shaded-dependency-index-build"}
PRE = re.compile(r"(?i)[.-](?:alpha|beta|rc|cr|m|pr|pre|preview|ea|snapshot|b)\d*(?:[.-]|$)")
NAME = re.compile(r"[A-Za-z0-9_.\-]+")


def releases(group: str, artifact: str) -> list[str]:
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/maven-metadata.xml"
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        text = r.read(8 * 1024 * 1024).decode("utf-8", "replace")
    found = re.findall(r"<version>([^<]{1,80})</version>", text)
    return [v for v in found if not PRE.search(v) and NAME.fullmatch(v)]


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    seeds, out = argv[0], argv[1]
    latest = int(argv[argv.index("--latest") + 1]) if "--latest" in argv else 3
    backfill = int(argv[argv.index("--backfill") + 1]) if "--backfill" in argv else 0
    have: set[tuple[str, str, str, str]] = set()
    if "--index" in argv and os.path.exists(argv[argv.index("--index") + 1]):
        for line in open(argv[argv.index("--index") + 1], encoding="utf-8"):
            if line.strip():
                o = json.loads(line)
                have.add((o["group"], o["artifact"], o["version"], o.get("classifier", "")))
    rows = []
    failures = 0
    for line in open(seeds, encoding="utf-8"):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        g, a = parts[0], parts[1]
        c = parts[2] if len(parts) > 2 else ""
        if not all(NAME.fullmatch(x) for x in (g, a)) or (c and not NAME.fullmatch(c)):
            continue
        try:
            vs = releases(g, a)
        except Exception as e:  # noqa: BLE001 - reported, the other seeds go on
            failures += 1
            print(f"FAILED {g}:{a}: {e}", file=sys.stderr)
            continue
        newest = vs[-latest:] if latest > 0 else []
        picked = [v for v in newest if (g, a, v, c) not in have]
        # Older releases, newest first, a few per run: the index grows backwards over the days.
        older = [v for v in reversed(vs[:len(vs) - len(newest)]) if (g, a, v, c) not in have][:backfill]
        for v in picked + older:
            rows.append("\t".join([g, a, v] + ([c] if c else [])))
    with open(out, "w", encoding="utf-8") as f:
        f.write("".join(r + "\n" for r in rows))
    print(f"{len(rows)} targets, {failures} seeds failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
