"""Merges index files: records of later files replace those of earlier ones with the same coordinate.

Usage: python3 -I scripts/merge_index.py OUT.jsonl IN.jsonl...  (OUT may be one of the inputs)"""

from __future__ import annotations

import json
import os
import sys


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    out, inputs = argv[0], argv[1:]
    merged: dict[tuple[str, str, str, str], dict] = {}
    for path in inputs:
        for line in open(path, encoding="utf-8"):
            if line.strip():
                o = json.loads(line)
                merged[(o["group"], o["artifact"], o["version"], o.get("classifier", ""))] = o
    with open(out + ".tmp", "w", encoding="utf-8") as f:
        for key in sorted(merged):
            f.write(json.dumps(merged[key], sort_keys=True) + "\n")
    os.replace(out + ".tmp", out)
    print(f"{len(merged)} records -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
