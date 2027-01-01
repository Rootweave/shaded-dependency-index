"""Candidate artifacts for the index: Maven Central artifacts that look like fat jars, kept when other projects depend
on them (deps.dev's dependent count of the latest version), most-depended-upon first.

Usage: python3 -I scripts/discover.py OUT.tsv [--min-dependents N] [--pages P]

Sources (search.maven.org): artifacts found by the words "shaded", "standalone", "bundle", "uber", "all-in-one"
(artifact level, latest version), and artifact versions published with the classifiers shaded, all, standalone, uber,
jar-with-dependencies (latest version per artifact and classifier). OUT.tsv: group, artifact, classifier,
latest version, dependents - the input for scanning the latest version and adding the artifacts that embed libraries
to data/seeds.tsv."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "shaded-dependency-index-build"}
SEARCH = "https://search.maven.org/solrsearch/select"
WORDS = ["shaded", "standalone", "bundle", "uber", "all-in-one"]
CLASSIFIERS = ["shaded", "all", "standalone", "uber", "jar-with-dependencies"]


def get(url: str) -> dict:
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, TimeoutError, ValueError):
            if attempt == 2:
                raise
            time.sleep(5 * (attempt + 1))
    raise AssertionError


def candidates(pages: int) -> dict[tuple[str, str, str], str]:
    """(group, artifact, classifier) -> latest version."""
    out: dict[tuple[str, str, str], tuple[str, int]] = {}
    for word in WORDS:
        for p in range(pages):
            docs = get(f"{SEARCH}?q={urllib.parse.quote(word)}&core=ga&rows=200&start={p * 200}&wt=json")["response"]["docs"]
            for d in docs:
                # The word in the coordinates, not only in tags or descriptions.
                if word.replace("-", "") in (d["g"] + d["a"]).replace("-", "").lower() and d.get("p", "jar") == "jar":
                    out[(d["g"], d["a"], "")] = (d["latestVersion"], d.get("timestamp", 0))
            if len(docs) < 200:
                break
            time.sleep(1)
    for cls in CLASSIFIERS:
        for p in range(pages):
            docs = get(f"{SEARCH}?q={urllib.parse.quote('l:' + cls)}&rows=200&start={p * 200}&wt=json")["response"]["docs"]
            for d in docs:
                key = (d["g"], d["a"], cls)
                if key not in out or d.get("timestamp", 0) > out[key][1]:
                    out[key] = (d["v"], d.get("timestamp", 0))
            if len(docs) < 200:
                break
            time.sleep(1)
    return {k: v for k, (v, _) in out.items()}


def dependents(group: str, artifact: str, version: str) -> int:
    name = urllib.parse.quote(f"{group}:{artifact}", safe="")
    url = f"https://api.deps.dev/v3alpha/systems/maven/packages/{name}/versions/{urllib.parse.quote(version, safe='')}:dependents"
    try:
        return int(get(url).get("dependentCount") or 0)
    except urllib.error.HTTPError:
        return 0


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    minimum = int(argv[argv.index("--min-dependents") + 1]) if "--min-dependents" in argv else 1
    pages = int(argv[argv.index("--pages") + 1]) if "--pages" in argv else 10
    found = candidates(pages)
    print(f"{len(found)} candidates", flush=True)
    rows = []
    # Dependents are counted for the artifact (the classifier variant has no separate count).
    counts: dict[tuple[str, str, str], int] = {}
    for (g, a, c), v in sorted(found.items()):
        key = (g, a, v)
        if key not in counts:
            counts[key] = dependents(g, a, v)
            time.sleep(0.1)
        if counts[key] >= minimum:
            rows.append((counts[key], g, a, c, v))
    rows.sort(key=lambda r: (-r[0], r[1], r[2], r[3]))
    with open(argv[0], "w", encoding="utf-8") as f:
        for n, g, a, c, v in rows:
            f.write(f"{g}\t{a}\t{c}\t{v}\t{n}\n")
    print(f"{len(rows)} with at least {minimum} dependents -> {argv[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
