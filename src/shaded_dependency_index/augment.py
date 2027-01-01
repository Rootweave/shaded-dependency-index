"""Adds the embedded libraries to a CycloneDX JSON SBOM: as components nested under the component that embeds them
(CycloneDX's assembly: `components` inside a component), with their purl, so SBOM tools match them by their own
coordinates, and the advisories as `vulnerabilities` entries affecting them."""

from __future__ import annotations

import copy
from typing import Any

from .index import Embedded, Index
from .inputs import Coordinate, from_purl

PROPERTY = "rootweave:shaded-dependency-index"


def _component(parent_ref: str, e: Embedded) -> dict[str, Any]:
    assert e.version is not None
    c = Coordinate(e.group, e.artifact, e.version)
    props = [{"name": f"{PROPERTY}:identical-classes", "value": f"{e.identical}/{e.classes}"},
             {"name": f"{PROPERTY}:maven-metadata-in-jar", "value": "true" if e.metadata else "false"}]
    if e.relocated_under:
        props.insert(0, {"name": f"{PROPERTY}:relocated-under", "value": e.relocated_under})
    return {"type": "library", "bom-ref": f"{parent_ref}#embedded:{c.purl}", "group": e.group, "name": e.artifact,
            "version": e.version, "purl": c.purl, "properties": props}


def _spec_at_least(doc: dict[str, Any], major: int, minor: int) -> bool:
    try:
        ma, mi = (int(x) for x in str(doc.get("specVersion", "")).split(".")[:2])
    except ValueError:
        return False
    return (ma, mi) >= (major, minor)


def augment(doc: dict[str, Any], index: Index) -> tuple[dict[str, Any], int]:
    """A copy of the SBOM with the embedded libraries (identified versions only) and their advisories added; and the
    number of components added. Components already nested with the same purl are not added twice; the components added
    are not looked up again (an embedded library that is itself indexed would repeat the outer jar's findings).
    Advisories of ties (no version, all candidates affected) are attached to the component that embeds the copy.
    `vulnerabilities` need CycloneDX 1.4: older SBOMs get the components only."""
    out = copy.deepcopy(doc)
    vulns: dict[str, list[str]] = {}
    tie_notes: dict[tuple[str, str], str] = {}
    added = 0
    # Iterative walk (SBOMs from untrusted sources can nest deeply): (components list, path).
    stack: list[tuple[Any, str]] = [(out.get("components"), "components")]
    while stack:
        components, path = stack.pop()
        if not isinstance(components, list):
            continue
        for i, comp in enumerate(list(components)):
            if not isinstance(comp, dict):
                continue
            original_nested = comp.get("components")
            stack.append((list(original_nested) if isinstance(original_nested, list) else None, f"{path}/{i}"))
            purl = comp.get("purl")
            coord = from_purl(purl) if isinstance(purl, str) else None
            entry = index.get(coord) if coord else None
            if not entry:
                continue
            given = comp.get("bom-ref")
            ref = given if isinstance(given, str) else f"{path}/{i}:{purl}"
            comp.setdefault("bom-ref", ref)
            nested = comp.setdefault("components", [])
            if not isinstance(nested, list):
                continue
            have = {n.get("purl") for n in nested if isinstance(n, dict)}
            for e in entry.embedded:
                if e.version is None:
                    for adv in e.advisories:
                        vulns.setdefault(adv, []).append(ref)
                        tie_notes[(adv, ref)] = f"{e.name}, one of {', '.join(e.candidates)}"
                    continue
                new = _component(ref, e)
                if new["purl"] in have:
                    continue
                nested.append(new)
                have.add(new["purl"])
                added += 1
                for adv in e.advisories:
                    vulns.setdefault(adv, []).append(new["bom-ref"])
    if vulns and _spec_at_least(out, 1, 4):
        existing = out.setdefault("vulnerabilities", [])
        if isinstance(existing, list):
            for adv, refs in sorted(vulns.items()):
                v: dict[str, Any] = {"id": adv, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{adv}"},
                                     "affects": [{"ref": r} for r in dict.fromkeys(refs)]}
                notes = [f"{r}: {tie_notes[(adv, r)]}" for r in dict.fromkeys(refs) if (adv, r) in tie_notes]
                if notes:
                    v["properties"] = [{"name": f"{PROPERTY}:embedded-copy-with-undecided-version", "value": n} for n in notes]
                existing.append(v)
    return out, added
