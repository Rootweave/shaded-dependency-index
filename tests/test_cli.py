import json

from shaded_dependency_index.__main__ import main
from shaded_dependency_index.augment import augment
from shaded_dependency_index.index import Index, read
from shaded_dependency_index.inputs import Coordinate, from_gav, from_purl, parse

RECORD = {
    "group": "org.apache.hive", "artifact": "hive-exec", "version": "4.0.1", "classifier": "", "sha1": "x",
    "scanned": "2027-01-01", "tool": "shaded-jar-audit 0.1.0",
    "embedded": [
        {"group": "com.fasterxml.jackson.core", "artifact": "jackson-databind", "version": "2.9.5", "candidates": [],
         "relocated_under": "org/apache/calcite/avatica/", "classes": 815, "identical": 790, "metadata": False,
         "advisories": ["GHSA-aaaa", "GHSA-bbbb"]},
        {"group": "com.google.guava", "artifact": "guava", "version": None, "candidates": ["19.0", "20.0"],
         "relocated_under": "org/apache/hive/shaded/", "classes": 100, "identical": 90, "metadata": False,
         "advisories": ["GHSA-cccc"]},
        {"group": "com.google.code.gson", "artifact": "gson", "version": "2.11.0", "candidates": [],
         "relocated_under": "x/", "classes": 200, "identical": 199, "metadata": True, "advisories": []},
        {"group": "io.netty", "artifact": "netty-handler", "version": "4.1.1", "candidates": [], "version_from": "the library's other modules",
         "relocated_under": "", "classes": 10, "identical": 9, "metadata": False, "advisories": ["GHSA-dddd"]},
    ],
}


def write_index(tmp_path):
    p = tmp_path / "index.jsonl"
    p.write_text(json.dumps(RECORD) + "\n{broken\n" + json.dumps({"group": "only"}) + "\n")
    return str(p)


def test_coordinates_from_purls_and_gavs():
    assert from_purl("pkg:maven/org.apache.hive/hive-exec@4.0.1") == Coordinate("org.apache.hive", "hive-exec", "4.0.1")
    assert from_purl("pkg:maven/a.b/c@1.0?classifier=all&type=jar") == Coordinate("a.b", "c", "1.0", "all")
    assert from_purl("pkg:maven/a.b/c@1.0?type=pom") is None
    assert from_purl("pkg:npm/left-pad@1.0.0") is None
    assert from_purl("pkg:maven/a b/c@1") is None
    assert from_gav("a.b:c:1.0") == Coordinate("a.b", "c", "1.0")
    assert from_gav("a.b:c:jar:1.0:compile") == Coordinate("a.b", "c", "1.0")
    assert from_gav("a.b:c:jar:shaded:1.0") == Coordinate("a.b", "c", "1.0", "shaded")
    assert from_gav("a.b:c:jar:shaded:1.0:runtime") == Coordinate("a.b", "c", "1.0", "shaded")
    assert from_gav("a.b:c:pom:1.0") is None
    assert Coordinate("a.b", "c", "1.0", "all").purl == "pkg:maven/a.b/c@1.0?classifier=all"


def test_inputs_of_each_kind():
    cdx = {"bomFormat": "CycloneDX", "metadata": {"component": {"purl": "pkg:maven/my/app@1"}},
           "components": [{"purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1",
                           "components": [{"purl": "pkg:maven/x/y@2"}]}, {"purl": "pkg:npm/z@1"}, "junk"]}
    assert parse(json.dumps(cdx)) == ("CycloneDX", [Coordinate("my", "app", "1"), Coordinate("org.apache.hive", "hive-exec", "4.0.1"), Coordinate("x", "y", "2")])
    spdx = {"spdxVersion": "SPDX-2.3", "packages": [{"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:maven/a/b@1"}]}]}
    assert parse(json.dumps(spdx)) == ("SPDX", [Coordinate("a", "b", "1")])
    lock = "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build.\na:b:1=compileClasspath\nempty=\n"
    assert parse(lock) == ("Gradle lockfile", [Coordinate("a", "b", "1")])
    mvn = "[INFO] The following files have been resolved:\n[INFO]    a:b:jar:1:compile -- module b\n[INFO]    a:b:jar:1:compile\n"
    assert parse(mvn) == ("list", [Coordinate("a", "b", "1")])
    tree = "[INFO] com.example:app:jar:1.0\n[INFO] +- a:b:jar:1:compile\n[INFO] |  \\- c:d:jar:all:2:runtime\n[INFO] \\- e:f:jar:3:test\n"
    assert parse(tree) == ("list", [Coordinate("com.example", "app", "1.0"), Coordinate("a", "b", "1"), Coordinate("c", "d", "2", "all"), Coordinate("e", "f", "3")])
    assert parse("{not json") == ("unknown", [])


def test_index_reads_valid_records_only(tmp_path):
    idx = Index.load(write_index(tmp_path))
    assert len(idx) == 1
    e = idx.get(Coordinate("org.apache.hive", "hive-exec", "4.0.1"))
    assert e and e.embedded[0].name == "com.fasterxml.jackson.core:jackson-databind"
    assert idx.get(Coordinate("org.apache.hive", "hive-exec", "4.0.0")) is None
    assert idx.knows_artifact(Coordinate("org.apache.hive", "hive-exec", "4.0.0"))
    assert list(read(["", "[]", "null"])) == []


def test_cli_text_json_and_exit_status(tmp_path, capsys):
    idx = write_index(tmp_path)
    deps = tmp_path / "deps.txt"
    deps.write_text("org.apache.hive:hive-exec:4.0.1\norg.apache.hive:hive-exec:4.0.0\nfoo:bar:1\n")
    assert main(["--index", idx, str(deps)]) == 1
    out = capsys.readouterr().out
    assert "jackson-databind 2.9.5 (relocated under org/apache/calcite/avatica/, 790/815 classes identical, no Maven metadata in the jar): GHSA-aaaa, GHSA-bbbb" in out
    assert "guava one of 19.0, 20.0" in out and "gson" not in out
    assert "io.netty:netty-handler 4.1.1 (version from the library's other modules, not relocated, 9/10 classes identical" in out
    assert "3 Maven components; 1 in the index" in out and "1 more are versions of indexed artifacts" in out
    assert main(["--index", idx, "--all", str(deps)]) == 1
    assert "gson 2.11.0" in capsys.readouterr().out
    assert main(["--index", idx, "--json", str(deps)]) == 1
    rows = json.loads(capsys.readouterr().out)
    assert [r["indexed"] for r in rows] == [True, False, False] and rows[1]["other_versions_indexed"]
    clean = tmp_path / "clean.txt"
    clean.write_text("foo:bar:1\n")
    assert main(["--index", idx, str(clean)]) == 0
    capsys.readouterr()
    junk = tmp_path / "junk.txt"
    junk.write_text("hello world\n")
    assert main(["--index", idx, str(junk)]) == 2
    assert main(["--index", idx, str(tmp_path / "missing")]) == 2
    assert main(["--index", idx]) == 2 and main(["--index", idx, "--bogus", str(deps)]) == 2
    assert main(["--index", str(tmp_path / "nope"), str(deps)]) == 2


def test_cyclonedx_augmentation(tmp_path, capsys):
    idx = Index.load(write_index(tmp_path))
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"bom-ref": "hive", "purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1"},
                          {"purl": "pkg:maven/foo/bar@1"}]}
    new, added = augment(doc, idx)
    assert added == 3 and "components" not in doc["components"][0]  # the input is not modified
    nested = new["components"][0]["components"]
    assert [n["purl"] for n in nested] == ["pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.5", "pkg:maven/com.google.code.gson/gson@2.11.0", "pkg:maven/io.netty/netty-handler@4.1.1"]
    assert {v["id"] for v in new["vulnerabilities"]} == {"GHSA-aaaa", "GHSA-bbbb", "GHSA-cccc", "GHSA-dddd"}
    tie = next(v for v in new["vulnerabilities"] if v["id"] == "GHSA-cccc")
    assert tie["affects"] == [{"ref": "hive"}] and "guava, one of 19.0, 20.0" in tie["properties"][0]["value"]
    assert new["vulnerabilities"][0]["affects"] == [{"ref": nested[0]["bom-ref"]}]
    # Applying it twice adds nothing.
    again, added2 = augment(new, idx)
    assert added2 == 0
    # Through the CLI.
    sbom = tmp_path / "bom.json"
    sbom.write_text(json.dumps(doc))
    out = tmp_path / "out.json"
    assert main(["--index", str(tmp_path / "index.jsonl"), "--cyclonedx", str(out), str(sbom)]) == 1
    assert len(json.loads(out.read_text())["components"][0]["components"]) == 3
    assert "3 embedded components added" in capsys.readouterr().err


def test_fetch_latest_checks_the_download(tmp_path, monkeypatch):
    import gzip
    import io
    import urllib.request

    from shaded_dependency_index import index as idx

    class Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    payloads = [gzip.compress((json.dumps(RECORD) + "\n").encode()), gzip.compress(b"{broken\n"), b"not gzip"]
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: Answer(payloads.pop(0)))
    path = idx.fetch_latest(cache=tmp_path)
    assert len(Index.load(path)) == 1
    for _ in range(2):
        try:
            idx.fetch_latest(cache=tmp_path)
            raise AssertionError("accepted a bad download")
        except (ValueError, OSError, EOFError):
            pass
    assert len(Index.load(path)) == 1  # the good copy is kept


def test_augment_does_not_look_up_what_it_added_and_respects_old_spec_versions(tmp_path):
    inner = {"group": "com.google.guava", "artifact": "guava", "version": "20.0", "classifier": "",
             "embedded": [{"group": "x", "artifact": "y", "version": "1", "relocated_under": "p/", "classes": 9, "identical": 9,
                           "advisories": ["GHSA-yyyy"]}]}
    outer = {"group": "a", "artifact": "fat", "version": "1", "classifier": "",
             "embedded": [{"group": "com.google.guava", "artifact": "guava", "version": "20.0", "relocated_under": "q/",
                           "classes": 9, "identical": 9, "advisories": ["GHSA-gggg"]}]}
    idx = Index(read([json.dumps(inner), json.dumps(outer)]))
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"bom-ref": "fat", "purl": "pkg:maven/a/fat@1"}]}
    new, added = augment(doc, idx)
    assert added == 1 and [n["purl"] for n in new["components"][0]["components"]] == ["pkg:maven/com.google.guava/guava@20.0"]
    assert "components" not in new["components"][0]["components"][0]
    old = dict(doc, specVersion="1.2")
    new, added = augment(old, idx)
    assert added == 1 and "vulnerabilities" not in new


def test_output_escapes_control_characters_and_reads_bom(tmp_path, capsys):
    rec = json.loads(json.dumps(RECORD))
    rec["embedded"][0]["relocated_under"] = "evil\x1b[2J/"
    p = tmp_path / "i.jsonl"
    p.write_text(json.dumps(rec) + "\n")
    deps = tmp_path / "bom.json"
    deps.write_text("﻿" + json.dumps({"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1"}]}), encoding="utf-8")
    assert main(["--index", str(p), str(deps)]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "evil\\x1b[2J/" in out


def test_second_review_fixes(tmp_path, capsys):
    idx_path = write_index(tmp_path)
    idx = Index.load(idx_path)
    # Re-running on its own output adds nothing and keeps vulnerability ids unique; metadata.component is augmented.
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"bom-ref": "m", "purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1"}},
           "vulnerabilities": [{"id": "GHSA-aaaa", "affects": [{"ref": "elsewhere"}]}]}
    once, added = augment(doc, idx)
    assert added == 3 and len(once["metadata"]["component"]["components"]) == 3
    twice, added2 = augment(once, idx)
    ids = [v["id"] for v in twice["vulnerabilities"]]
    assert added2 == 0 and len(ids) == len(set(ids))
    a = next(v for v in twice["vulnerabilities"] if v["id"] == "GHSA-aaaa")
    assert a["affects"][0] == {"ref": "elsewhere"} and len(a["affects"]) == 2
    # CycloneDX 1.2: no component properties.
    old, _ = augment({"bomFormat": "CycloneDX", "specVersion": "1.2", "components": [{"purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1"}]}, idx)
    assert all("properties" not in c for c in old["components"][0]["components"])
    # Inputs: Maven 4 scopes, plugin headers, old Gradle lockfiles.
    assert parse("[INFO] --- dependency:3.7.0:list (default-cli) @ app ---\n[INFO]    a:b:jar:1:compile-only\n") == ("list", [Coordinate("a", "b", "1")])
    assert parse("# This is a Gradle generated file for dependency locking.\na:b:1\n") == ("Gradle lockfile", [Coordinate("a", "b", "1")])
    # A classified index entry is pointed out for an input without classifier (not counted as a finding).
    rec = json.loads(json.dumps(RECORD))
    rec["classifier"] = "all"
    p = tmp_path / "c.jsonl"
    p.write_text(json.dumps(rec) + "\n")
    lst = tmp_path / "l.txt"
    lst.write_text("org.apache.hive:hive-exec:4.0.1\n")
    assert main(["--index", str(p), str(lst)]) == 0
    assert "its all jar is and embeds libraries with advisories" in capsys.readouterr().out
    u16 = tmp_path / "u16.txt"
    u16.write_text("org.apache.hive:hive-exec:jar:all:4.0.1\n", encoding="utf-16")
    assert main(["--index", str(p), str(u16)]) == 1
    capsys.readouterr()
    assert from_purl("pkg:maven/a/b@1?Classifier=core") == Coordinate("a", "b", "1", "core")
    assert from_purl("pkg:maven/a/b@1?type=test-jar") == Coordinate("a", "b", "1")
    empty = tmp_path / "e.txt"
    empty.write_text("")
    assert main(["--index", str(p), str(empty)]) == 2


def test_flat_augmentation(tmp_path):
    idx = Index.load(write_index(tmp_path))
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"bom-ref": "hive", "purl": "pkg:maven/org.apache.hive/hive-exec@4.0.1"}],
           "dependencies": [{"ref": "hive", "dependsOn": []}]}
    new, added = augment(doc, idx, flat=True)
    assert added == 3 and len(new["components"]) == 4 and "components" not in new["components"][0]
    assert new["dependencies"] == [{"ref": "hive", "dependsOn": [c["bom-ref"] for c in new["components"][1:]]}]
    again, added2 = augment(new, idx, flat=True)
    assert added2 == 0 and len(again["components"]) == 4 and len(again["dependencies"][0]["dependsOn"]) == 3
