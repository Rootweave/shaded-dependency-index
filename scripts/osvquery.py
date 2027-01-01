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
            token = res.get("next_page_token")
            while token:  # more than one page of advisories for this version
                body1 = json.dumps({"package": {"name": pair[0], "ecosystem": "Maven"}, "version": pair[1], "page_token": token}).encode()
                req1 = urllib.request.Request("https://api.osv.dev/v1/query", data=body1, headers={"content-type": "application/json", **UA})
                with urllib.request.urlopen(req1, timeout=120) as r1:
                    page = json.loads(r1.read())
                out[pair] |= {v["id"] for v in page.get("vulns") or []}
                token = page.get("next_page_token")
    return out
