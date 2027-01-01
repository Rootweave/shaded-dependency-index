"""Candidate artifacts for the index: Maven Central artifacts that look like fat jars, kept when other projects depend
on them (deps.dev's dependent count of the latest version), most-depended-upon first.

Usage: python3 -I scripts/discover.py OUT.tsv [--min-dependents N] [--pages P]

Sources (search.maven.org): artifacts found by the words "shaded", "standalone", "bundle", "uber", "all-in-one"
(artifact level, latest version), and artifact versions published with the classifiers shaded, all, standalone, uber,
jar-with-dependencies (latest version per artifact and classifier). OUT.tsv: group, artifact, classifier,
latest version, dependents - the input for scanning the latest version and adding the artifacts that embed libraries
to data/seeds.tsv."""

from __future__ import annotations

import http.client
import json
import os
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


class DepsDev:
    """deps.dev's dependents count over one kept-alive HTTPS connection, backing off on HTTP 429."""

    def __init__(self) -> None:
        self.conn = http.client.HTTPSConnection("api.deps.dev", timeout=60)

    def dependents(self, group: str, artifact: str, version: str) -> int:
        name = urllib.parse.quote(f"{group}:{artifact}", safe="")
        path = f"/v3alpha/systems/maven/packages/{name}/versions/{urllib.parse.quote(version, safe='')}:dependents"
        for attempt in range(6):
            try:
                self.conn.request("GET", path, headers=UA)
                r = self.conn.getresponse()
                body = r.read()
            except (OSError, http.client.HTTPException):
                self.conn.close()
                self.conn = http.client.HTTPSConnection("api.deps.dev", timeout=60)
                time.sleep(2 * (attempt + 1))
                continue
            if r.status == 200:
                return int(json.loads(body).get("dependentCount") or 0)
            if r.status in (429, 500, 502, 503):
                time.sleep(min(60, 5 * 2 ** attempt))
                continue
            return 0  # 404: unknown to deps.dev
        return -1  # not answered: reported, not counted


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    minimum = int(argv[argv.index("--min-dependents") + 1]) if "--min-dependents" in argv else 1
    pages = int(argv[argv.index("--pages") + 1]) if "--pages" in argv else 10
    cand_path = argv[0] + ".candidates"
    if os.path.exists(cand_path):
        found = {}
        for line in open(cand_path, encoding="utf-8"):
            g, a, c, v = line.rstrip("\n").split("\t")
            found[(g, a, c)] = v
    else:
        found = candidates(pages)
        with open(cand_path, "w", encoding="utf-8") as f:
            for (g, a, c), v in sorted(found.items()):
                f.write(f"{g}\t{a}\t{c}\t{v}\n")
    print(f"{len(found)} candidates (saved in {cand_path})", flush=True)
    api = DepsDev()
    rows = []
    unanswered = 0
    # Dependents are counted for the artifact (the classifier variant has no separate count).
    counts: dict[tuple[str, str, str], int] = {}
    for k, ((g, a, c), v) in enumerate(sorted(found.items())):
        key = (g, a, v)
        if key not in counts:
            counts[key] = api.dependents(g, a, v)
            unanswered += counts[key] < 0
        if counts[key] >= minimum:
            rows.append((counts[key], g, a, c, v))
        if k % 250 == 0:
            print(f"{k}/{len(found)} looked up, {len(rows)} kept, {unanswered} unanswered", flush=True)
    rows.sort(key=lambda r: (-r[0], r[1], r[2], r[3]))
    with open(argv[0], "w", encoding="utf-8") as f:
        for n, g, a, c, v in rows:
            f.write(f"{g}\t{a}\t{c}\t{v}\t{n}\n")
    print(f"{len(rows)} with at least {minimum} dependents -> {argv[0]} ({unanswered} not answered by deps.dev)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
