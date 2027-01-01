"""Adds the embedded libraries to a CycloneDX JSON SBOM: as components nested under the component that embeds them
(CycloneDX's assembly: `components` inside a component), with their purl, so SBOM tools match them by their own
coordinates, and the advisories as `vulnerabilities` entries affecting them."""

from __future__ import annotations

import json
from typing import Any

from .index import Embedded, Index
from .inputs import Coordinate, from_purl

PROPERTY = "rootweave:shaded-dependency-index"


def _component(parent_ref: str, e: Embedded, properties: bool = True) -> dict[str, Any]:
    assert e.version is not None
    c = Coordinate(e.group, e.artifact, e.version)
    props = [{"name": f"{PROPERTY}:identical-classes", "value": f"{e.identical}/{e.classes}"},
             {"name": f"{PROPERTY}:maven-metadata-in-jar", "value": "true" if e.metadata else "false"}]
    if e.relocated_under:
        props.insert(0, {"name": f"{PROPERTY}:relocated-under", "value": e.relocated_under})
    comp: dict[str, Any] = {"type": "library", "bom-ref": f"{parent_ref}#embedded:{c.purl}", "group": e.group, "name": e.artifact,
            "version": e.version, "purl": c.purl}
    if properties:  # component properties exist from CycloneDX 1.3 on
        comp["properties"] = props
    return comp


def _spec_at_least(doc: dict[str, Any], major: int, minor: int) -> bool:
    try:
        ma, mi = (int(x) for x in str(doc.get("specVersion", "")).split(".")[:2])
    except ValueError:
        return False
    return (ma, mi) >= (major, minor)


def augment(doc: dict[str, Any], index: Index, flat: bool = False) -> tuple[dict[str, Any], int]:
    """A copy of the SBOM with the embedded libraries (identified versions only) and their advisories added; and the
    number of components added. Components already nested with the same purl are not added twice; the components added
    are not looked up again (an embedded library that is itself indexed would repeat the outer jar's findings).
    Advisories of ties (no version, all candidates affected) are attached to the component that embeds the copy.
    `vulnerabilities` need CycloneDX 1.4: older SBOMs get the components only.
    With `flat`, the embedded libraries become top-level components with a `dependencies` entry from the component that
    embeds them (for tools that read only top-level components, such as Trivy)."""
    out = json.loads(json.dumps(doc))  # a deep copy without recursion limits (json's C code handles the nesting we read)
    vulns: dict[str, list[str]] = {}
    tie_notes: dict[tuple[str, str], str] = {}
    added = 0
    # Iterative walk (SBOMs from untrusted sources can nest deeply): (components list, path).
    stack: list[tuple[Any, str]] = [(out.get("components"), "components")]
    meta = out.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("component"), dict):
        stack.append(([meta["component"]], "metadata/component"))
    with_properties = _spec_at_least(out, 1, 3)
    depends: dict[str, list[str]] = {}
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
            if flat:
                top = out.setdefault("components", [])
                if not isinstance(top, list):
                    continue
                nested = top
                have = {n.get("bom-ref") for n in top if isinstance(n, dict)}
            else:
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
                new = _component(ref, e, with_properties)
                key = new["bom-ref"] if flat else new["purl"]
                if key in have:
                    continue
                nested.append(new)
                have.add(key)
                added += 1
                if flat:
                    depends.setdefault(ref, []).append(new["bom-ref"])
                for adv in e.advisories:
                    vulns.setdefault(adv, []).append(new["bom-ref"])
    if depends:
        deps = out.setdefault("dependencies", [])
        if isinstance(deps, list):
            by_ref = {d.get("ref"): d for d in deps if isinstance(d, dict)}
            for parent, children in depends.items():
                d = by_ref.get(parent)
                if d is None:
                    d = {"ref": parent, "dependsOn": []}
                    deps.append(d)
                on = d.setdefault("dependsOn", [])
                if isinstance(on, list):
                    on.extend(c for c in children if c not in on)
    if vulns and _spec_at_least(out, 1, 4):
        existing = out.setdefault("vulnerabilities", [])
        if isinstance(existing, list):
            # An advisory the SBOM already has (from a scanner, or an earlier run): add the new refs to it.
            by_id = {v.get("id"): v for v in existing if isinstance(v, dict) and isinstance(v.get("id"), str)}
            for adv, refs in sorted(vulns.items()):
                if adv in by_id:
                    affects = by_id[adv].setdefault("affects", [])
                    if isinstance(affects, list):
                        have_refs = {a.get("ref") for a in affects if isinstance(a, dict)}
                        affects.extend({"ref": r} for r in dict.fromkeys(refs) if r not in have_refs)
                    continue
                v: dict[str, Any] = {"id": adv, "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{adv}"},
                                     "affects": [{"ref": r} for r in dict.fromkeys(refs)]}
                notes = [f"{r}: {tie_notes[(adv, r)]}" for r in dict.fromkeys(refs) if (adv, r) in tie_notes]
                if notes:
                    v["properties"] = [{"name": f"{PROPERTY}:embedded-copy-with-undecided-version", "value": n} for n in notes]
                existing.append(v)
    return out, added
