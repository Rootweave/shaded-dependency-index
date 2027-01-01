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
    assert codec["also_as"] == ["io.netty:netty-codec-compression"] and "version_from" not in codec
    assert xml["version"] is None and xml["advisories"] == [] and "too few" in xml["note"]
    assert (okhttp["artifact"], okhttp["relocated_under"], okhttp["candidates"], okhttp["identical"]) == ("okhttp-jvm", "", ["5.5.0", "5.5.1"], 335)
    assert guava["metadata"] is True and guava["advisories"] == ["G"] and "also_as" not in guava
    assert okhttp["also_as"] == ["com.squareup.okhttp3:okhttp"]
    meta = build.records_from_sja([{"library": "com.fasterxml.woodstox:woodstox-core", "prefix": "p/", "classes": 205,
                                    "metadata_versions": ["5.4.0"], "version": "5.4.0", "from": "the jar's Maven metadata",
                                    "scores": [["5.4.0", 177], ["6.0.0", 196]], "advisories": []}])[0]
    assert (meta["identical"], meta["version_from"]) == (177, "the jar's Maven metadata")


def test_refresh_uses_both_names_and_ties():
    spec2 = importlib.util.spec_from_file_location("refresh_advisories", Path(__file__).parent.parent / "scripts" / "refresh_advisories.py")
    assert spec2 and spec2.loader
    refresh = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(refresh)
    records = [{"embedded": [
        {"group": "com.squareup.okhttp3", "artifact": "okhttp-jvm", "also_as": ["com.squareup.okhttp3:okhttp"], "version": "5.0.0", "advisories": []},
        {"group": "g", "artifact": "a", "version": None, "candidates": ["1", "2"], "advisories": ["OLD"]},
        {"group": "g", "artifact": "b", "version": None, "candidates": [], "advisories": ["OLD"]}]}]
    answers = {("com.squareup.okhttp3:okhttp-jvm", "5.0.0"): set(), ("com.squareup.okhttp3:okhttp", "5.0.0"): {"O"},
               ("g:a", "1"): {"X", "Y"}, ("g:a", "2"): {"Y"}}
    assert refresh.refresh(records, query=lambda pairs: answers) == 3
    assert [e["advisories"] for e in records[0]["embedded"]] == [["O"], ["Y"], []]


def test_all_scripts_compile():
    for path in (Path(__file__).parent.parent / "scripts").glob("*.py"):
        compile(path.read_text(), str(path), "exec")


def test_package_data_rejects_unexpected_text():
    spec3 = importlib.util.spec_from_file_location("package_data", Path(__file__).parent.parent / "scripts" / "package_data.py")
    assert spec3 and spec3.loader
    pkg = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(pkg)
    import json
    good = {"group": "g", "artifact": "a", "version": "1", "embedded": [{"group": "x", "artifact": "y", "version": "2",
            "relocated_under": "p/q$/", "advisories": ["GHSA-1"], "also_as": ["x:z"]}]}
    pkg.check(json.dumps(good), 1)
    for field, value in (("relocated_under", "p/\x1b]0;x\x07"), ("advisories", ["GHSA-1; rm"]), ("also_as", ["nocolon"]), ("candidates", ["1 2"])):
        bad = json.loads(json.dumps(good))
        bad["embedded"][0][field] = value
        try:
            pkg.check(json.dumps(bad), 1)
            raise AssertionError(f"accepted {field}={value!r}")
        except ValueError:
            pass
