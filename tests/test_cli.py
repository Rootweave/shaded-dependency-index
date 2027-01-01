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
    assert {v["id"] for v in new["vulnerabilities"]} == {"GHSA-aaaa", "GHSA-bbbb", "GHSA-dddd"}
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
