"""shaded-dependency-index FILE... [--json] [--all] [--cyclonedx OUT] [--index PATH]

The libraries that the Maven artifacts in FILE embed (shaded jars, fat jars, -all jars), from the index shipped with
this package, and their advisories. FILE: a CycloneDX or SPDX JSON SBOM, a Gradle lockfile, `mvn dependency:list`
or `mvn dependency:tree` output, or a list of purls / group:artifact:version lines ("-" reads standard input).

  --json          machine-readable output
  --all           list every embedded library (default: those with advisories)
  --cyclonedx OUT write the CycloneDX SBOM given as FILE with the embedded libraries added (nested components with
                  purls, and their advisories as vulnerabilities)
  --flat          with --cyclonedx: embedded libraries as top-level components with a dependency from the jar that
                  embeds them, instead of nested components (for tools that read only top-level components: Trivy)
  --index PATH    use another index file (index.jsonl[.gz])
  --latest-index  download the index as last rebuilt (daily) from the project's repository instead of the snapshot
                  shipped with this version (kept in ~/.cache/shaded-dependency-index; used when a later download
                  fails)

Exit status: 0 no embedded library with advisories, 1 some, 2 a file could not be read or wrong usage."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .augment import augment
from .index import Index, cached_latest, fetch_latest
from .inputs import parse

HELP = __doc__ or ""
MAX_INPUT = 512 * 1024 * 1024


def _safe(text: object) -> str:
    """Printable text only (index fields come from names inside third-party jars)."""
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in str(text))


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--help" in args or "-h" in args:
        print(HELP.strip())
        return 0
    if "--version" in args:
        print(__version__)
        return 0
    opts: dict[str, str] = {}
    files: list[str] = []
    flags = set()
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--cyclonedx", "--index"):
            if i + 1 >= len(args):
                return _usage(f"{a} needs a value")
            opts[a] = args[i + 1]
            i += 2
            continue
        if a in ("--json", "--all", "--latest-index", "--flat"):
            flags.add(a)
        elif a.startswith("-") and a != "-":
            return _usage(f"unknown option {a}")
        else:
            files.append(a)
        i += 1
    if not files:
        return _usage("no file given")
    if "--cyclonedx" in opts and len(files) != 1:
        return _usage("--cyclonedx takes exactly one CycloneDX input file")
    try:
        if "--latest-index" in flags and "--index" not in opts:
            try:
                opts["--index"] = str(fetch_latest(minimum=max(1, len(Index.load()) // 2)))
            except (OSError, ValueError, EOFError) as e:
                cached = cached_latest()
                if cached is None:
                    raise
                print(f"shaded-dependency-index: could not download the latest index ({e}); using the copy downloaded earlier", file=sys.stderr)
                opts["--index"] = str(cached)
        index = Index.load(opts.get("--index"))
    except (OSError, ValueError, EOFError) as e:
        print(f"shaded-dependency-index: cannot read the index: {e}", file=sys.stderr)
        return 2
    failed = False
    report: list[dict[str, Any]] = []
    texts: dict[str, str] = {}
    for f in files:
        try:
            if f == "-":
                text = sys.stdin.read(MAX_INPUT + 1)
            else:
                with open(f, "rb") as fb:
                    raw = fb.read(MAX_INPUT + 1)
                # UTF-16 with a byte order mark (Windows PowerShell 5 writes it), else UTF-8 (with or without one).
                text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig")
            if len(text) > MAX_INPUT:
                raise ValueError(f"larger than {MAX_INPUT // (1024 * 1024)} MB")
        except (OSError, UnicodeDecodeError, ValueError) as e:
            print(f"shaded-dependency-index: {f}: {e}", file=sys.stderr)
            failed = True
            continue
        texts[f] = text
        kind, coords = parse(text)
        if kind == "unknown" or (kind == "list" and not coords):
            print(f"shaded-dependency-index: {f}: not a recognized SBOM, lockfile or coordinate list" + ("" if text.strip() else " (empty)"), file=sys.stderr)
            failed = True
            continue
        if not coords:
            print(f"shaded-dependency-index: {f}: no Maven components found in this {kind}", file=sys.stderr)
        for c in coords:
            entry = index.get(c)
            report.append({"file": f, "input": kind, "coordinate": str(c), "purl": c.purl,
                           "indexed": entry is not None,
                           "other_versions_indexed": entry is None and index.knows_artifact(c),
                           "classifier_variants_indexed": [] if entry is not None else sorted(
                               v.coordinate.classifier or "(none)" for v in index.classifier_variants(c)
                               if any(e.advisories for e in v.embedded)),
                           "embedded": [] if entry is None else [
                               {"library": emb.name, "version": emb.version, "candidates": list(emb.candidates),
                                "relocated_under": emb.relocated_under, "classes": emb.classes, "identical": emb.identical,
                                "maven_metadata_in_jar": emb.metadata, "advisories": list(emb.advisories),
                                "version_from": emb.version_from or None}
                               for emb in entry.embedded]})
    if "--cyclonedx" in opts and not failed:
        f = files[0]
        try:
            doc = json.loads(texts[f])
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
            print(f"shaded-dependency-index: --cyclonedx: {f} is not a CycloneDX JSON SBOM", file=sys.stderr)
            return 2
        new, added = augment(doc, index, flat="--flat" in flags)
        try:
            with open(opts["--cyclonedx"], "w", encoding="utf-8") as out:
                json.dump(new, out, indent=2)
                out.write("\n")
        except OSError as e:
            print(f"shaded-dependency-index: {opts['--cyclonedx']}: {e}", file=sys.stderr)
            return 2
        print(f"{opts['--cyclonedx']}: {added} embedded components added", file=sys.stderr)
    with_adv = [r for r in report if any(e["advisories"] for e in r["embedded"])]
    if "--json" in flags:
        print(json.dumps(report, indent=1))
    else:
        for r in report:
            shown = [x for x in r["embedded"] if "--all" in flags or x["advisories"]]
            if not shown:
                continue
            print(f"{_safe(r['coordinate'])} embeds:")
            for x in shown:
                version = x["version"] or ("one of " + ", ".join(x["candidates"][:4]) + (" ..." if len(x["candidates"]) > 4 else "") if x["candidates"] else "(version not identified)")
                where = f"relocated under {x['relocated_under']}" if x["relocated_under"] else "not relocated"
                if x["version_from"]:
                    where = f"version from {x['version_from']}, " + where
                meta = "" if x["maven_metadata_in_jar"] else ", no Maven metadata in the jar"
                ids = f": {', '.join(x['advisories'])}" if x["advisories"] else ""
                print(_safe(f"  {x['library']} {version} ({where}, {x['identical']}/{x['classes']} classes identical{meta}){ids}"))
        total = len(report)
        indexed = sum(1 for r in report if r["indexed"])
        pending = sum(1 for r in report if r["other_versions_indexed"])
        variants = [r for r in report if r["classifier_variants_indexed"]]
        for r in variants:
            print(_safe(f"{r['coordinate']}: not in the index without a classifier, but its {', '.join(r['classifier_variants_indexed'])} jar is and embeds libraries with advisories (if you use that jar, give it as group:artifact:jar:CLASSIFIER:version or a purl with ?classifier=)"))
        print(f"{total} Maven components; {indexed} in the index ({len(index)} artifact versions); {len(with_adv)} embed libraries with advisories."
              + (f" {pending} more are versions of indexed artifacts that are not indexed yet." if pending else ""))
    if failed:
        return 2
    return 1 if with_adv else 0


def _usage(msg: str) -> int:
    print(f"shaded-dependency-index: {msg} (see --help)", file=sys.stderr)
    return 2


def run() -> int:
    try:
        return main()
    except Exception as e:  # noqa: BLE001 - last line of defence; exit 1 means findings
        print(f"shaded-dependency-index: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(run())
