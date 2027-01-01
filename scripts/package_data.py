"""Checks an index and writes the copy shipped in the package.

Usage: python3 -I scripts/package_data.py data/index.jsonl src/shaded_dependency_index/data/index.jsonl.gz

Every line must be a record the package can read (group, artifact, version, embedded entries with group/artifact);
the gzip file is deterministic (no timestamp), so it only changes with the content."""

from __future__ import annotations

import gzip
import json
import re
import sys

NAME = re.compile(r"[A-Za-z0-9_.\-]+")
VERSION = re.compile(r"[A-Za-z0-9_.\-+]+")
PREFIX = re.compile(r"[A-Za-z0-9_$/.\-]*")
ADVISORY = re.compile(r"[A-Za-z0-9\-:.]+")
TEXT = re.compile(r"[ -~]*")  # printable ASCII (notes, tool labels, warnings)
GA = re.compile(r"[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+")


def check(line: str, n: int) -> None:
    """Every field of a record against a strict pattern: the commit job trusts only what passes (strings come from
    names inside third-party jars)."""
    o = json.loads(line)

    def bad(what: str) -> ValueError:
        return ValueError(f"line {n}: bad {what}")

    if not isinstance(o, dict):
        raise bad("record")
    for k, pat in (("group", NAME), ("artifact", NAME), ("version", VERSION)):
        if not isinstance(o.get(k), str) or not pat.fullmatch(o[k]):
            raise bad(k)
    if not isinstance(o.get("classifier", ""), str) or (o.get("classifier") and not NAME.fullmatch(o["classifier"])):
        raise bad("classifier")
    for k in ("sha1", "scanned", "tool"):
        if k in o and (not isinstance(o[k], str) or not TEXT.fullmatch(o[k])):
            raise bad(k)
    if not all(isinstance(w, str) and TEXT.fullmatch(w) for w in o.get("warnings") or []):
        raise bad("warnings")
    if not isinstance(o.get("embedded"), list):
        raise bad("embedded list")
    for e in o["embedded"]:
        if not isinstance(e, dict):
            raise bad("embedded entry")
        if not (isinstance(e.get("group"), str) and NAME.fullmatch(e["group"]) and isinstance(e.get("artifact"), str) and NAME.fullmatch(e["artifact"])):
            raise bad("embedded group/artifact")
        if e.get("version") is not None and not (isinstance(e["version"], str) and VERSION.fullmatch(e["version"])):
            raise bad("embedded version")
        if not all(isinstance(v, str) and VERSION.fullmatch(v) for v in e.get("candidates") or []):
            raise bad("embedded candidates")
        if not (isinstance(e.get("relocated_under", ""), str) and PREFIX.fullmatch(e.get("relocated_under", ""))):
            raise bad("relocated_under")
        for k in ("classes", "identical"):
            if not isinstance(e.get(k, 0), int) or e.get(k, 0) < 0:
                raise bad(k)
        if not all(isinstance(a, str) and ADVISORY.fullmatch(a) for a in e.get("advisories") or []):
            raise bad("advisory id")
        also = e.get("also_as") or []
        if not all(isinstance(x, str) and GA.fullmatch(x) for x in ([also] if isinstance(also, str) else also)):
            raise bad("also_as")
        for k in ("version_from", "note"):
            if k in e and (not isinstance(e[k], str) or not TEXT.fullmatch(e[k])):
                raise bad(k)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    lines = [line for line in open(argv[0], encoding="utf-8").read().splitlines() if line.strip()]
    for n, line in enumerate(lines, 1):
        check(line, n)
    data = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    with open(argv[1], "wb") as f:
        f.write(gzip.compress(data, compresslevel=9, mtime=0))
    print(f"{len(lines)} records -> {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
