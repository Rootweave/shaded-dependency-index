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


def augment(doc: dict[str, Any], index: Index) -> tuple[dict[str, Any], int]:
    """A copy of the SBOM with the embedded libraries (identified versions only) and their advisories added; and the
    number of components added. Components already nested with the same purl are not added twice."""
    out = copy.deepcopy(doc)
    vulns: dict[str, list[str]] = {}
    added = 0

    def walk(components: Any, path: str) -> None:
        nonlocal added
        if not isinstance(components, list):
            return
        for i, comp in enumerate(components):
            if not isinstance(comp, dict):
                continue
            purl = comp.get("purl")
            coord = from_purl(purl) if isinstance(purl, str) else None
            entry = index.get(coord) if coord else None
            if entry:
                given = comp.get("bom-ref")
                ref = given if isinstance(given, str) else f"{path}/{i}:{purl}"
                comp.setdefault("bom-ref", ref)
                nested = comp.setdefault("components", [])
                if isinstance(nested, list):
                    have = {n.get("purl") for n in nested if isinstance(n, dict)}
                    for e in entry.embedded:
                        if e.version is None:
                            continue
                        new = _component(ref, e)
                        if new["purl"] in have:
                            continue
                        nested.append(new)
                        have.add(new["purl"])
                        added += 1
                        for adv in e.advisories:
                            vulns.setdefault(adv, []).append(new["bom-ref"])
            walk(comp.get("components"), f"{path}/{i}")

    walk(out.get("components"), "components")
    if vulns:
        existing = out.setdefault("vulnerabilities", [])
        if isinstance(existing, list):
            for adv, refs in sorted(vulns.items()):
                existing.append({"id": adv, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{adv}"},
                                 "affects": [{"ref": r} for r in refs]})
    return out, added
