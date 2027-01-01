import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("build_index", Path(__file__).parent.parent / "scripts" / "build_index.py")
assert spec and spec.loader
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def test_sja_rows_become_entries_merged_and_with_minimum_evidence():
    rows = [
        {"library": "io.netty:*", "prefix": "p/", "classes": 10, "metadata_versions": [], "modules": [
            {"library": "io.netty:netty-codec", "version": "4.1.1", "classes": 6, "scores": [["4.1.1", 6]], "advisories": ["A"]},
            {"library": "io.netty:netty-codec", "module": "io.netty:netty-codec-compression", "version": "4.1.1", "classes": 3,
             "scores": [["4.1.1", 3]], "advisories": ["A", "B"], "from": "the library's other modules"},
            {"library": "io.netty:netty-codec-xml", "version": None, "candidates": ["4.2.0", "4.2.1"], "classes": 1, "scores": [["4.2.0", 1]]}]},
        {"library": "com.squareup.okhttp3:okhttp", "artifact": "com.squareup.okhttp3:okhttp-jvm", "prefix": "", "classes": 397,
         "metadata_versions": ["5.5.0"], "version": None, "candidates": ["5.5.0", "5.5.1"], "scores": [["5.5.0", 335], ["5.5.1", 335]]},
        {"library": "com.google.guava:guava", "prefix": "x/", "classes": 100, "metadata_versions": ["20.0"], "version": "20.0",
         "scores": [["20.0", 90]], "advisories": ["G"]},
    ]
    got = build.records_from_sja(rows)
    codec, xml, okhttp, guava = got
    assert (codec["artifact"], codec["classes"], codec["identical"], codec["advisories"]) == ("netty-codec", 9, 9, ["A", "B"])
    assert xml["version"] is None and xml["advisories"] == [] and "too few" in xml["note"]
    assert (okhttp["artifact"], okhttp["relocated_under"], okhttp["candidates"], okhttp["identical"]) == ("okhttp-jvm", "", ["5.5.0", "5.5.1"], 335)
    assert guava["metadata"] is True and guava["advisories"] == ["G"]


def test_tie_advisories_are_those_of_every_candidate(monkeypatch):
    records = [{"embedded": [{"group": "g", "artifact": "a", "version": None, "candidates": ["1", "2"], "advisories": []},
                             {"group": "g", "artifact": "a", "version": "3", "candidates": [], "advisories": ["Z"]}]}]
    monkeypatch.setattr(build, "osv_batch", lambda pairs: {("g:a", "1"): {"X", "Y"}, ("g:a", "2"): {"Y"}})
    build.tie_advisories(records)
    assert records[0]["embedded"][0]["advisories"] == ["Y"] and records[0]["embedded"][1]["advisories"] == ["Z"]
