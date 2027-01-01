"""Shared by the build scripts: OSV's querybatch API."""

from __future__ import annotations

import json
import urllib.request

UA = {"User-Agent": "shaded-dependency-index-build"}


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
