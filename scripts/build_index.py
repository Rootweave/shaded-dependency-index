"""Scans Maven artifact versions with shaded-jar-audit and writes index records.

Usage: python3 -I scripts/build_index.py TARGETS.tsv INDEX.jsonl [--jars DIR] [--sja "COMMAND"] [--jobs N] [--keep-jars] [--budget-minutes M] [--tool LABEL]

TARGETS.tsv: group<TAB>artifact<TAB>version[<TAB>classifier] per line. Each jar is downloaded from Maven Central
(checked against its .sha1), scanned with `COMMAND --json --unrelocated JAR` (default: shaded-jar-audit, 0.2 or later), and its record replaces
any earlier record of the same coordinate in INDEX.jsonl (other records are kept). Advisories as refresh_advisories.py
computes them (ties: those of every candidate)."""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from refresh_advisories import refresh  # noqa: E402

CENTRAL = "https://repo1.maven.org/maven2"
UA = {"User-Agent": "shaded-dependency-index-build"}
MAX_JAR = 400 * 1024 * 1024
KEEP_JARS = False  # --keep-jars
TOOL = ""  # --tool LABEL (e.g. shaded-jar-audit@COMMIT), else "shaded-jar-audit VERSION"


def fetch(url: str, timeout: int = 300) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        data = r.read(MAX_JAR + 1)
    if len(data) > MAX_JAR:
        raise ValueError("too large")
    return data


#: Fewest identical classes for a version (or tie) to be recorded: a module of one or two classes matches many
#: releases by chance (a netty-codec-xml "copy" of 1 class tied 4.2.x releases inside a Netty 4.1 copy).
MIN_IDENTICAL = 5


def records_from_sja(rows: list[dict]) -> list[dict]:
    """shaded-jar-audit --json rows -> embedded entries (modules of multi-artifact libraries one by one; modules that
    resolve to the same artifact and version under the same prefix merged)."""
    out = _units(rows)
    merged: dict[tuple, dict] = {}
    for e in out:
        key = (e["group"], e["artifact"], e["version"], tuple(e["candidates"]), e["relocated_under"])
        if key in merged:
            m = merged[key]
            m["classes"] += e["classes"]
            m["identical"] += e["identical"]
            m["advisories"] = sorted(set(m["advisories"]) | set(e["advisories"]))
            m["also_as"] = sorted(set(m["also_as"]) | set(e["also_as"]))
            m["metadata"] = m["metadata"] or e["metadata"]
            # A merged version came from elsewhere only if every part's did.
            if "version_from" not in e:
                m.pop("version_from", None)
        else:
            merged[key] = dict(e)
    result = []
    for e in merged.values():
        if not e["also_as"]:
            del e["also_as"]
        if e["identical"] < MIN_IDENTICAL:
            e.update(version=None, candidates=[], advisories=[], note="too few identical classes to identify")
            e.pop("version_from", None)
        result.append(e)
    return result


def _units(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        units = r.get("modules") or [r]
        for u in units:
            name = (u.get("artifact") or u["library"]) if u is r else u["library"]
            if ":" not in name or name.endswith(":*"):
                continue
            group, artifact = name.split(":", 1)
            version = u.get("version")
            scores = u.get("scores") or []
            identical = next((n for v, n in scores if v == version), scores[0][1] if scores else 0)
            # The name advisories may also be filed under (okhttp for okhttp-jvm, netty-codec-compression for netty-codec).
            other = (r["library"] if u.get("artifact") else None) if u is r else u.get("module")
            out.append({
                "also_as": [other] if other and other != name and not other.endswith(":*") else [],
                "group": group, "artifact": artifact, "version": version,
                "candidates": [] if version else list(u.get("candidates") or []),
                "relocated_under": r["prefix"], "classes": u.get("classes", r["classes"]), "identical": identical,
                "metadata": bool(version and version in (r.get("metadata_versions") or [])),
                "advisories": sorted(u.get("advisories") or []) if version else [],
                **({"version_from": str(u["from"])} if u.get("from") else {}),
            })
    return out


def scan(group: str, artifact: str, version: str, classifier: str, jars: str, sja: list[str]) -> dict:
    name = f"{artifact}-{version}" + (f"-{classifier}" if classifier else "") + ".jar"
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{name}"
    path = os.path.join(jars, name)
    if not os.path.exists(path):
        time.sleep(1)  # a polite pace towards Maven Central
        data = fetch(url)
        expected = fetch(url + ".sha1", 60).decode().split()[0].strip().lower()
        if hashlib.sha1(data).hexdigest() != expected:
            raise ValueError(f"{url}: sha1 mismatch")
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.replace(path + ".tmp", path)
    sha1 = hashlib.sha1(open(path, "rb").read()).hexdigest()
    proc = subprocess.run([*sja, "--json", "--unrelocated", path], capture_output=True, text=True, timeout=3600)
    warnings = [line[len("warning: "):] for line in proc.stderr.splitlines() if line.startswith("warning: ")]
    # Exit 2: failed lookups (Maven Central, OSV: "warning: https://...") make the result incomplete - no record;
    # unreadable entries inside the jar (nested jars too deep, corrupt entries) are kept as the record's warnings.
    lookups_failed = any(w.startswith("https://") for w in warnings)
    if proc.returncode == 2 and (lookups_failed or not proc.stdout.strip().startswith("[")):
        raise RuntimeError(f"shaded-jar-audit failed on {name}: {proc.stderr.strip()[-500:]}")
    rows = json.loads(proc.stdout)
    if not KEEP_JARS:
        os.remove(path)
    label = TOOL or "shaded-jar-audit " + subprocess.run([*sja, "--version"], capture_output=True, text=True).stdout.strip()
    return {"group": group, "artifact": artifact, "version": version, "classifier": classifier, "sha1": sha1,
            "scanned": datetime.date.today().isoformat(), "tool": label,
            **({"warnings": [w[:300] for w in warnings[:20]]} if warnings else {}),
            # Not the artifact itself (its own classes are found as an unrelocated copy when it is a library).
            "embedded": [e for e in records_from_sja(rows) if (e["group"], e["artifact"]) != (group, artifact)]}


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    targets, index_path = argv[0], argv[1]
    jars = argv[argv.index("--jars") + 1] if "--jars" in argv else "work/jars"
    sja = shlex.split(argv[argv.index("--sja") + 1]) if "--sja" in argv else ["shaded-jar-audit"]
    os.makedirs(jars, exist_ok=True)
    existing: dict[tuple[str, str, str, str], dict] = {}
    if os.path.exists(index_path):
        for line in open(index_path, encoding="utf-8"):
            if line.strip():
                o = json.loads(line)
                existing[(o["group"], o["artifact"], o["version"], o.get("classifier", ""))] = o
    jobs = int(argv[argv.index("--jobs") + 1]) if "--jobs" in argv else 1
    global KEEP_JARS, TOOL
    KEEP_JARS = "--keep-jars" in argv
    TOOL = argv[argv.index("--tool") + 1] if "--tool" in argv else ""
    todo = []
    for line in open(targets, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3 or line.startswith("#"):
            continue
        todo.append((parts[0], parts[1], parts[2], parts[3] if len(parts) > 3 else ""))

    budget = float(argv[argv.index("--budget-minutes") + 1]) * 60 if "--budget-minutes" in argv else None
    started = time.monotonic()
    skipped = 0

    stop = threading.Event()  # set at the first HTTP 429: Maven Central asks us to slow down

    def one(t: tuple[str, str, str, str]) -> dict | None:
        nonlocal skipped
        g, a, v, c = t
        if stop.is_set() or (budget is not None and time.monotonic() - started > budget):
            skipped += 1  # left for the next run (not a failure)
            return {}
        try:
            rec = scan(g, a, v, c, jars, sja)
            print(f"scanned {g}:{a}:{v}{':' + c if c else ''}", flush=True)
            return rec
        except urllib.error.HTTPError as e:
            if e.code == 429:
                stop.set()
                print(f"STOPPING at {g}:{a}:{v}: Maven Central answered 429 (too many requests); the rest waits for the next run", file=sys.stderr, flush=True)
                skipped += 1
                return {}
            if e.code == 404:  # no such jar (e.g. a classifier that later releases do not publish): not a failure
                print(f"skipped {g}:{a}:{v}{':' + c if c else ''}: no jar on Maven Central", flush=True)
                skipped += 1
                return {}
            print(f"FAILED {g}:{a}:{v}{':' + c if c else ''}: {e}", file=sys.stderr, flush=True)
            return None
        except Exception as e:  # noqa: BLE001 - one artifact's failure must not stop the build; reported and counted
            if "HTTP 429" in str(e):  # inside shaded-jar-audit's lookups
                stop.set()
                print(f"STOPPING at {g}:{a}:{v}: Maven Central answered 429 during the scan", file=sys.stderr, flush=True)
            print(f"FAILED {g}:{a}:{v}{':' + c if c else ''}: {e}", file=sys.stderr, flush=True)
            return None

    def save() -> None:
        with open(index_path + ".tmp", "w", encoding="utf-8") as f:
            for key in sorted(existing):
                f.write(json.dumps(existing[key], sort_keys=True) + "\n")
        os.replace(index_path + ".tmp", index_path)

    new: list[dict] = []
    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for fut in concurrent.futures.as_completed([pool.submit(one, t) for t in todo]):
            rec = fut.result()
            if rec is None:
                failures += 1
                continue
            if not rec:
                continue
            refresh([rec])
            new.append(rec)
            existing[(rec["group"], rec["artifact"], rec["version"], rec["classifier"])] = rec
            # Progress survives a time limit: written every 10 records.
            if len(new) % 10 == 0:
                save()
    save()
    print(f"{len(new)} scanned, {failures} failed, {skipped} skipped (time budget or no jar), {len(existing)} records in {index_path}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
