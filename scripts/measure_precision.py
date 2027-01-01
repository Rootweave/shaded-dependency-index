"""Precision of the index against the SBOMs projects publish on Maven Central (ARTIFACT-VERSION-cyclonedx.json next to
the jar): for each indexed artifact version that has one, each embedded library with an identified version is
- "agrees": one copy, and the SBOM lists the same group:artifact with its version,
- "differs": one copy, and the SBOM lists the group:artifact with other versions only,
- "several copies, SBOM version (not) among them": the jar has several copies of the library (its own and ones inside
  shaded third-party dependencies, which those dependencies' SBOMs list),
- "not in SBOM": the SBOM does not list the group:artifact at all (SBOMs list declared dependencies; relocated copies
  inside other dependencies, e.g. Avatica's Jackson inside hive-exec, are not in them).

Usage: python3 -I scripts/measure_precision.py INDEX.jsonl OUT.jsonl"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

CENTRAL = "https://repo1.maven.org/maven2"
UA = {"User-Agent": "shaded-dependency-index-build"}


def sbom(group: str, artifact: str, version: str) -> dict | None:
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}-cyclonedx.json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return json.loads(r.read(64 * 1024 * 1024))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def components(doc: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}

    def walk(cs: object) -> None:
        for c in cs if isinstance(cs, list) else []:
            if isinstance(c, dict):
                if c.get("group") and c.get("name") and c.get("version"):
                    out.setdefault(f"{c['group']}:{c['name']}", set()).add(str(c["version"]))
                walk(c.get("components"))

    walk(doc.get("components"))
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    counts: dict[str, int] = {"agrees": 0, "differs": 0, "not in SBOM": 0}
    with_sbom = 0
    rows = []
    for line in open(argv[0], encoding="utf-8"):
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("classifier"):
            continue  # published SBOMs describe the main artifact
        doc = sbom(r["group"], r["artifact"], r["version"])
        if doc is None:
            continue
        with_sbom += 1
        comps = components(doc)
        by_name: dict[str, list[dict]] = {}
        for e in r["embedded"]:
            if e.get("version"):
                by_name.setdefault(f"{e['group']}:{e['artifact']}", []).append(e)
        for name, copies in by_name.items():
            also = copies[0].get("also_as") or []
            names = [name] + ([also] if isinstance(also, str) else list(also))
            listed = set().union(*(comps.get(n, set()) for n in names))
            versions = {e["version"] for e in copies}
            if not listed:
                verdict = "not in SBOM"
            elif len(copies) == 1:
                verdict = "agrees" if copies[0]["version"] in listed else "differs"
            else:
                # Several copies (e.g. the project's own and one inside a shaded third-party dependency, whose SBOM
                # lists it): the SBOM's version must be one of them.
                verdict = "several copies, SBOM version among them" if listed & versions else "several copies, SBOM version not among them"
            counts[verdict] = counts.get(verdict, 0) + 1
            rows.append({"artifact": f"{r['group']}:{r['artifact']}:{r['version']}", "library": name, "versions": sorted(versions),
                         "sbom_versions": sorted(listed), "verdict": verdict,
                         "copies": [{"relocated_under": e["relocated_under"], "version": e["version"], "identical": e["identical"],
                                     "classes": e["classes"], "version_from": e.get("version_from")} for e in copies]})
    with open(argv[1], "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(x) + "\n" for x in rows))
    judged = counts["agrees"] + counts["differs"]
    print(f"{with_sbom} indexed artifact versions with a published SBOM; embedded libraries (identified): {counts}; "
          f"single copies the SBOM lists: {counts['agrees']}/{judged} agree" + (f" ({counts['agrees'] / judged:.1%})" if judged else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
