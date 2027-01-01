"""Scans Maven artifact versions with shaded-jar-audit and writes index records.

Usage: python3 -I scripts/build_index.py TARGETS.tsv INDEX.jsonl [--jars DIR] [--sja "COMMAND"] [--jobs N] [--keep-jars]

TARGETS.tsv: group<TAB>artifact<TAB>version[<TAB>classifier] per line. Each jar is downloaded from Maven Central
(checked against its .sha1), scanned with `COMMAND --json --unrelocated JAR` (default: shaded-jar-audit, 0.2 or later), and its record replaces
any earlier record of the same coordinate in INDEX.jsonl (other records are kept). Ties between releases get the
advisories that apply to every candidate (OSV querybatch)."""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys
import urllib.request

CENTRAL = "https://repo1.maven.org/maven2"
UA = {"User-Agent": "shaded-dependency-index-build"}
MAX_JAR = 400 * 1024 * 1024
KEEP_JARS = False  # --keep-jars


def fetch(url: str, timeout: int = 300) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        data = r.read(MAX_JAR + 1)
    if len(data) > MAX_JAR:
        raise ValueError("too large")
    return data


def osv_batch(pairs: list[tuple[str, str]]) -> dict[tuple[str, str], set[str]]:
    """(group:artifact, version) -> advisory ids (raises on failure: a build must not record "no advisories" wrongly)."""
    out: dict[tuple[str, str], set[str]] = {}
    unique = sorted(set(pairs))
    for k in range(0, len(unique), 500):
        chunk = unique[k:k + 500]
        body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "Maven"}, "version": v} for n, v in chunk]}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body, headers={"content-type": "application/json", **UA})
        with urllib.request.urlopen(req, timeout=120) as r:
            results = json.loads(r.read())["results"]
        if len(results) != len(chunk):
            raise ValueError("OSV answer of the wrong length")
        for pair, res in zip(chunk, results):
            out[pair] = {v["id"] for v in res.get("vulns") or []}
    return out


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
        else:
            merged[key] = dict(e)
    result = []
    for e in merged.values():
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
            out.append({
                "group": group, "artifact": artifact, "version": version,
                "candidates": [] if version else list(u.get("candidates") or []),
                "relocated_under": r["prefix"], "classes": u.get("classes", r["classes"]), "identical": identical,
                "metadata": bool(version and version in (r.get("metadata_versions") or [])),
                "advisories": sorted(u.get("advisories") or []) if version else [],
                **({"version_from": "the library's other modules"} if u.get("from") else {}),
            })
    return out


def scan(group: str, artifact: str, version: str, classifier: str, jars: str, sja: list[str]) -> dict:
    name = f"{artifact}-{version}" + (f"-{classifier}" if classifier else "") + ".jar"
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{name}"
    path = os.path.join(jars, name)
    if not os.path.exists(path):
        data = fetch(url)
        expected = fetch(url + ".sha1", 60).decode().split()[0].strip().lower()
        if hashlib.sha1(data).hexdigest() != expected:
            raise ValueError(f"{url}: sha1 mismatch")
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.replace(path + ".tmp", path)
    sha1 = hashlib.sha1(open(path, "rb").read()).hexdigest()
    proc = subprocess.run([*sja, "--json", "--unrelocated", path], capture_output=True, text=True, timeout=3600)
    if proc.returncode == 2:
        raise RuntimeError(f"shaded-jar-audit failed on {name}: {proc.stderr.strip()[-500:]}")
    rows = json.loads(proc.stdout)
    if not KEEP_JARS:
        os.remove(path)
    version_out = subprocess.run([*sja, "--version"], capture_output=True, text=True).stdout.strip()
    return {"group": group, "artifact": artifact, "version": version, "classifier": classifier, "sha1": sha1,
            "scanned": datetime.date.today().isoformat(), "tool": f"shaded-jar-audit {version_out}",
            # Not the artifact itself (its own classes are found as an unrelocated copy when it is a library).
            "embedded": [e for e in records_from_sja(rows) if (e["group"], e["artifact"]) != (group, artifact)]}


def tie_advisories(records: list[dict]) -> None:
    """For embedded copies without a version but with candidates: the advisories common to all candidates."""
    pairs = [(f"{e['group']}:{e['artifact']}", v) for r in records for e in r["embedded"] if not e["version"] for v in e["candidates"]]
    if not pairs:
        return
    adv = osv_batch(pairs)
    for r in records:
        for e in r["embedded"]:
            if not e["version"] and e["candidates"]:
                sets = [adv[(f"{e['group']}:{e['artifact']}", v)] for v in e["candidates"]]
                e["advisories"] = sorted(set.intersection(*sets)) if sets else []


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
    global KEEP_JARS
    KEEP_JARS = "--keep-jars" in argv
    todo = []
    for line in open(targets, encoding="utf-8"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 3 or line.startswith("#"):
            continue
        todo.append((parts[0], parts[1], parts[2], parts[3] if len(parts) > 3 else ""))

    def one(t: tuple[str, str, str, str]) -> dict | None:
        g, a, v, c = t
        try:
            rec = scan(g, a, v, c, jars, sja)
            print(f"scanned {g}:{a}:{v}{':' + c if c else ''}", flush=True)
            return rec
        except Exception as e:  # noqa: BLE001 - one artifact's failure must not stop the build; reported and counted
            print(f"FAILED {g}:{a}:{v}{':' + c if c else ''}: {e}", file=sys.stderr, flush=True)
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(one, todo))
    new = [r for r in results if r is not None]
    failures = len(results) - len(new)
    tie_advisories(new)
    for r in new:
        existing[(r["group"], r["artifact"], r["version"], r["classifier"])] = r
    with open(index_path + ".tmp", "w", encoding="utf-8") as f:
        for key in sorted(existing):
            f.write(json.dumps(existing[key], sort_keys=True) + "\n")
    os.replace(index_path + ".tmp", index_path)
    print(f"{len(new)} scanned, {failures} failed, {len(existing)} records in {index_path}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
