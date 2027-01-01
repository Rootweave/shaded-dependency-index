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


def check(line: str, n: int) -> None:
    o = json.loads(line)
    for k in ("group", "artifact", "version"):
        if not isinstance(o.get(k), str) or not NAME.fullmatch(o[k].replace("+", "")):
            raise ValueError(f"line {n}: bad {k}")
    if not isinstance(o.get("embedded"), list):
        raise ValueError(f"line {n}: no embedded list")
    for e in o["embedded"]:
        if not (isinstance(e.get("group"), str) and isinstance(e.get("artifact"), str)):
            raise ValueError(f"line {n}: embedded entry without group/artifact")
        if e.get("version") is not None and not isinstance(e["version"], str):
            raise ValueError(f"line {n}: embedded version not a string")
        if not all(isinstance(a, str) and re.fullmatch(r"[A-Za-z0-9\-:.]+", a) for a in e.get("advisories") or []):
            raise ValueError(f"line {n}: bad advisory id")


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
