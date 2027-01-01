"""Maven coordinates from what projects already have: CycloneDX JSON SBOMs, SPDX JSON SBOMs, Gradle lockfiles,
`mvn dependency:list` / `dependency:tree` output, and plain lists of purls or group:artifact:version lines."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class Coordinate:
    group: str
    artifact: str
    version: str
    classifier: str = ""

    def __str__(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version}" + (f":{self.classifier}" if self.classifier else "")

    @property
    def purl(self) -> str:
        q = f"?classifier={urllib.parse.quote(self.classifier)}" if self.classifier else ""
        return f"pkg:maven/{urllib.parse.quote(self.group)}/{urllib.parse.quote(self.artifact)}@{urllib.parse.quote(self.version)}{q}"


#: Maven 3 and Maven 4 dependency scopes (as the last segment of dependency:list / tree lines).
SCOPES = ("compile", "runtime", "provided", "test", "system", "import", "compile-only", "test-only", "test-runtime", "none")
_NAME = re.compile(r"[A-Za-z0-9_.\-]+")
_VERSION = re.compile(r"[A-Za-z0-9_.\-+]+")


def _valid(group: str, artifact: str, version: str, classifier: str = "") -> bool:
    return bool(_NAME.fullmatch(group) and _NAME.fullmatch(artifact) and _VERSION.fullmatch(version)
                and (not classifier or _NAME.fullmatch(classifier)))


def from_purl(purl: str) -> Coordinate | None:
    """pkg:maven/group/artifact@version[?classifier=...][#subpath]; None for other types or malformed purls."""
    m = re.fullmatch(r"pkg:maven/([^/@?#]+)/([^/@?#]+)@([^?#]+)(?:\?([^#]*))?(?:#.*)?", purl.strip(), re.IGNORECASE)
    if not m:
        return None
    group, artifact, version = (urllib.parse.unquote(x) for x in m.group(1, 2, 3))
    # Qualifier keys are case-insensitive (purl spec: lowercased).
    qualifiers = {k.lower(): v for k, v in urllib.parse.parse_qs(m.group(4) or "").items()}
    classifier = qualifiers.get("classifier", [""])[0]
    if qualifiers.get("type", ["jar"])[0] not in ("jar", "bundle", "maven-plugin", "test-jar"):
        return None
    return Coordinate(group, artifact, version, classifier) if _valid(group, artifact, version, classifier) else None


def from_gav(text: str) -> Coordinate | None:
    """Maven's coordinate order: group:artifact:version, group:artifact:type:version,
    group:artifact:type:classifier:version, each optionally followed by :scope (as `mvn dependency:list` prints them)."""
    parts = text.strip().split(":")
    # `mvn dependency:list -DoutputAbsoluteArtifactFilename` appends the jar's path (possibly with a drive letter):
    # everything from the first segment that looks like a path is not part of the coordinates.
    for k, part in enumerate(parts):
        if "/" in part or "\\" in part or (k >= 4 and len(part) == 1 and part.isalpha()):
            parts = parts[:k]
            break
    if len(parts) == 3:
        g, a, v, c = parts[0], parts[1], parts[2], ""
    elif len(parts) == 4:
        g, a, t, v, c = parts[0], parts[1], parts[2], parts[3], ""
        if t not in ("jar", "bundle", "test-jar", "maven-plugin"):
            return None
    elif len(parts) == 5:
        # g:a:type:version:scope (dependency:list) or g:a:type:classifier:version
        g, a, t = parts[0], parts[1], parts[2]
        if parts[4] in SCOPES:
            v, c = parts[3], ""
        else:
            c, v = parts[3], parts[4]
        if t not in ("jar", "bundle", "test-jar", "maven-plugin"):
            return None
    elif len(parts) == 6:
        g, a, t, c, v = parts[0], parts[1], parts[2], parts[3], parts[4]
        if t not in ("jar", "bundle", "test-jar", "maven-plugin"):
            return None
    else:
        return None
    return Coordinate(g, a, v, c) if _valid(g, a, v, c) else None


def parse(text: str) -> tuple[str, list[Coordinate]]:
    """(the input's kind, its Maven coordinates in order, without duplicates)."""
    kind, found = _parse(text)
    return kind, list(dict.fromkeys(found))


def _parse(text: str) -> tuple[str, list[Coordinate]]:
    text = text.lstrip("\ufeff")  # a UTF-8 byte order mark (some Windows tools write one)
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):  # not JSON, or nested too deeply to read
            return "unknown", []
        if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
            return "CycloneDX", list(_cyclonedx(doc))
        if isinstance(doc, dict) and "spdxVersion" in doc:
            return "SPDX", list(_spdx(doc))
        return "unknown", []
    lines = text.splitlines()
    if any(line.startswith("# This is a Gradle generated file") for line in lines[:3]):
        # group:artifact:version=configuration,...
        # Gradle 6+: g:a:v=configurations; Gradle 4.8-5 (one file per configuration): g:a:v
        parsed = [from_gav(line.split("=", 1)[0]) for line in lines if line.strip() and not line.startswith(("#", "empty="))]
        return "Gradle lockfile", [c for c in parsed if c]
    out = []
    for line in lines:
        s = line.strip()
        # mvn dependency:list: "[INFO]    g:a:jar:v:compile" (possibly with " -- module ..." after it);
        # mvn dependency:tree: "[INFO] |  +- g:a:jar:v:compile" (the tree drawing before the coordinates).
        s = re.sub(r"^\[INFO\]\s*", "", s)
        if s.startswith("---"):  # a plugin header: "--- dependency:3.7.0:list (default-cli) @ app ---"
            continue
        s = re.sub(r"^(?:[|+\\]-? ?|\s|-)+(?=\S)", "", s)
        s = s.split(" -- ")[0].split()[0] if s.strip() else ""
        if not s or s.startswith("#"):
            continue
        c = from_purl(s) if s.startswith("pkg:") else from_gav(s)
        if c:
            out.append(c)
    return "list", out


def _cyclonedx(doc: dict[str, object]) -> list[Coordinate]:
    """Purls of metadata.component and all components, nested ones included, in document order - iteratively (SBOMs
    from untrusted sources can nest deeply)."""
    out: list[Coordinate] = []
    stack: list[Iterator[object]] = []
    roots = doc.get("components")
    if isinstance(roots, list):
        stack.append(iter(roots))
    meta = doc.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("component"), dict):
        stack.append(iter([meta["component"]]))  # on top: read first
    while stack:
        try:
            comp = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if not isinstance(comp, dict):
            continue
        purl = comp.get("purl")
        c = from_purl(purl) if isinstance(purl, str) else None
        if c:
            out.append(c)
        children = comp.get("components")
        if isinstance(children, list):
            stack.append(iter(children))
    return out


def _spdx(doc: dict[str, object]) -> list[Coordinate]:
    out = []
    packages = doc.get("packages")
    for pkg in packages if isinstance(packages, list) else []:
        refs = pkg.get("externalRefs") if isinstance(pkg, dict) else None
        for ref in refs if isinstance(refs, list) else []:
            if isinstance(ref, dict) and ref.get("referenceType") == "purl" and isinstance(ref.get("referenceLocator"), str):
                c = from_purl(ref["referenceLocator"])
                if c:
                    out.append(c)
    return out
