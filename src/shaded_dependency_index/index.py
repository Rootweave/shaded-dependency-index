"""The index: per scanned Maven artifact version, the libraries its jar embeds. One JSON object per line
(data/index.jsonl, shipped gzipped in the package):

    {"group": "org.apache.hive", "artifact": "hive-exec", "version": "4.0.1", "classifier": "",
     "sha1": "...", "scanned": "2027-01-01", "tool": "shaded-jar-audit 0.1.0",
     "embedded": [{"group": "com.fasterxml.jackson.core", "artifact": "jackson-databind", "version": "2.9.5",
                   "candidates": [], "relocated_under": "org/apache/calcite/avatica/", "classes": 815,
                   "identical": 790, "metadata": false, "advisories": ["GHSA-..."]}]}

"version" is null when the embedded copy's classes match several releases equally ("candidates" lists them) or none
clearly; "advisories" then holds the advisories that apply to every candidate (none without candidates)."""

from __future__ import annotations

import gzip
import io
import json
import os
import urllib.request
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from .inputs import Coordinate


@dataclass(frozen=True)
class Embedded:
    group: str
    artifact: str
    version: str | None
    candidates: tuple[str, ...] = ()
    relocated_under: str = ""
    classes: int = 0
    identical: int = 0
    metadata: bool = False
    advisories: tuple[str, ...] = ()
    #: Set when the version comes from the library's other modules (the module's own classes tie on it).
    version_from: str = ""

    @property
    def name(self) -> str:
        return f"{self.group}:{self.artifact}"


@dataclass(frozen=True)
class Entry:
    coordinate: Coordinate
    embedded: tuple[Embedded, ...] = field(default_factory=tuple)
    scanned: str = ""
    tool: str = ""


def _entry(obj: dict[str, object]) -> Entry | None:
    try:
        coord = Coordinate(str(obj["group"]), str(obj["artifact"]), str(obj["version"]), str(obj.get("classifier") or ""))
        emb = []
        for e in obj.get("embedded") or []:  # type: ignore[attr-defined]
            emb.append(Embedded(str(e["group"]), str(e["artifact"]), e.get("version"), tuple(e.get("candidates") or ()),
                                str(e.get("relocated_under") or ""), int(e.get("classes") or 0), int(e.get("identical") or 0),
                                bool(e.get("metadata")), tuple(e.get("advisories") or ()), str(e.get("version_from") or "")))
        return Entry(coord, tuple(emb), str(obj.get("scanned") or ""), str(obj.get("tool") or ""))
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def read(lines: Iterable[str]) -> Iterator[Entry]:
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            e = _entry(obj)
            if e:
                yield e


class Index:
    def __init__(self, entries: Iterable[Entry]) -> None:
        self._by: dict[Coordinate, Entry] = {e.coordinate: e for e in entries}
        self._versions: dict[tuple[str, str, str], set[str]] = {}
        for c in self._by:
            self._versions.setdefault((c.group, c.artifact, c.classifier), set()).add(c.version)

    def __len__(self) -> int:
        return len(self._by)

    def get(self, c: Coordinate) -> Entry | None:
        """The entry of exactly this artifact version (and classifier)."""
        return self._by.get(c)

    def classifier_variants(self, c: Coordinate) -> list[Entry]:
        """Entries of the same group:artifact:version with another classifier (SBOMs from Syft and Gradle lockfiles
        drop classifiers, so a dependency on the "all" jar may arrive without one)."""
        return [e for k, e in self._by.items() if (k.group, k.artifact, k.version) == (c.group, c.artifact, c.version) and k.classifier != c.classifier]

    def knows_artifact(self, c: Coordinate) -> bool:
        """Other versions of this artifact are indexed (this version may not be yet)."""
        return (c.group, c.artifact, c.classifier) in self._versions

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Index":
        """The index shipped with the package, or a file (index.jsonl or index.jsonl.gz)."""
        if path is None:
            data = resources.files("shaded_dependency_index").joinpath("data/index.jsonl.gz").read_bytes()
            return cls(read(_gunzip(data).splitlines()))
        p = Path(path)
        raw = p.read_bytes()
        text = _gunzip(raw) if raw[:2] == b"\x1f\x8b" else raw.decode("utf-8")
        return cls(read(text.splitlines()))


LATEST_URL = "https://raw.githubusercontent.com/Rootweave/shaded-dependency-index/main/src/shaded_dependency_index/data/index.jsonl.gz"
MAX_INDEX = 256 * 1024 * 1024
MAX_INDEX_TEXT = 2 * 1024 * 1024 * 1024


def _gunzip(data: bytes) -> str:
    """Decompressed text, at most MAX_INDEX_TEXT bytes (a small download must not expand without bound)."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
            text = g.read(MAX_INDEX_TEXT + 1)
    except zlib.error as e:  # a corrupt deflate stream: not an OSError
        raise ValueError(f"corrupt gzip data: {e}") from e
    if len(text) > MAX_INDEX_TEXT:
        raise ValueError("the index expands beyond 2 GB")
    return text.decode("utf-8")


def _cache_dir() -> Path:
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "shaded-dependency-index"


def cached_latest(cache: Path | None = None) -> Path | None:
    """The index downloaded by an earlier --latest-index, if any."""
    p = (cache if cache is not None else _cache_dir()) / "index.jsonl.gz"
    return p if p.is_file() else None


def fetch_latest(cache: Path | None = None, url: str = LATEST_URL, minimum: int = 1) -> Path:
    """Downloads the index the data workflow last committed (it is rebuilt daily; releases ship a snapshot) into the
    cache (default ~/.cache/shaded-dependency-index) and returns its path. The download must be a gzip file of valid
    records before it replaces the cached copy."""
    base = cache if cache is not None else _cache_dir()
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "shaded-dependency-index"}), timeout=120) as r:
        data = r.read(MAX_INDEX + 1)
    if len(data) > MAX_INDEX:
        raise ValueError("the index download is too large")
    text = _gunzip(data)
    lines = [line for line in text.splitlines() if line.strip()]
    if sum(1 for _ in read(lines)) != len(lines):
        raise ValueError("the downloaded index has unreadable records")
    # A download far smaller than the snapshot this version ships is not the index as rebuilt.
    if len(lines) < minimum:
        raise ValueError(f"the downloaded index has {len(lines)} records, fewer than expected")
    base.mkdir(parents=True, exist_ok=True)
    target = base / "index.jsonl.gz"
    tmp = base / f"index.jsonl.gz.{os.getpid()}.tmp"
    tmp.write_bytes(data)
    os.replace(tmp, target)
    return target
