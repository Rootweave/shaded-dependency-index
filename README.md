# shaded-dependency-index

**Not released yet.** Work in progress; nothing is published on PyPI.

Many Maven artifacts embed their dependencies: fat jars, shaded jars,
`-all` jars, JDBC drivers, Hadoop/Hive/Iceberg bundles. maven-shade's
dependency-reduced POM removes the embedded dependencies from the published
POM, so a project that depends on such an artifact never sees them: its
dependency tree and its SBOM (cyclonedx-maven-plugin, Gradle plugins) list
the fat jar only, and SBOM-based scanners (Dependency-Track, Grype,
osv-scanner, Trivy in SBOM mode) look up advisories for the fat jar's own
coordinates.

Example: `org.apache.hive:hive-exec:4.0.1` has no advisories in OSV, and
its POM does not list Jackson - but the jar carries jackson-databind 2.9.5
(relocated under `org/apache/calcite/avatica/`), which has 70 OSV
advisories.

shaded-dependency-index will be:

1. **An index**, rebuilt daily, of the libraries that Maven artifacts embed
   (relocated or not): per artifact version, each embedded library, its
   version identified from its classes (by
   [shaded-jar-audit](https://github.com/Rootweave/shaded-jar-audit)'s
   relocation-aware class fingerprints), the evidence, and the OSV advisories
   that apply (when the version is a tie between releases, only advisories
   that apply to all of them).
2. **A CLI** that reads what you already have - a CycloneDX or SPDX SBOM, a
   Gradle lockfile, `mvn dependency:list` output, or a list of coordinates -
   and reports the embedded libraries and their advisories, or writes the
   SBOM back with the embedded components added (so your SBOM tooling sees
   them). No jars are downloaded on your side.

## On `main` so far

```
uv run shaded-dependency-index bom.json            # CycloneDX or SPDX JSON, gradle.lockfile,
                                                   # `mvn dependency:list`/`:tree` output, purls, g:a:v lines
uv run shaded-dependency-index bom.json --cyclonedx bom-with-embedded.json [--flat]
```

Example (a CycloneDX SBOM listing `org.apache.hive:hive-exec:4.2.1` and
`org.apache.flink:flink-shaded-jackson:2.22.2-22.0`, excerpt):

```
org.apache.hive:hive-exec:4.2.1 embeds:
  com.fasterxml.jackson.core:jackson-databind 2.16.1 (relocated under org/apache/hive/, 698/778 classes identical, no Maven metadata in the jar): GHSA-3pjw-73gf-8qr5, ...
  com.google.guava:guava 22.0 (relocated under org/apache/hive/, 1811/1862 classes identical): GHSA-5mg8-w23w-74h3, GHSA-7g45-4rm6-3mm3, ...
  org.apache.thrift:libthrift 0.16.0 (not relocated, 250/250 classes identical, no Maven metadata in the jar): GHSA-6h9h-5c4r-fqgf, ...
  org.apache.thrift:libthrift one of 0.19.0, 0.20.0, 0.21.0 (relocated under shaded/parquet/, 66/73 classes identical, no Maven metadata in the jar): ...
org.apache.flink:flink-shaded-jackson:2.22.2-22.0 embeds:
  com.fasterxml.jackson.core:jackson-databind 2.22.2 (relocated under org/apache/flink/shaded/jackson2/, 731/812 classes identical, no Maven metadata in the jar): ...
```

`--cyclonedx OUT` writes the SBOM back with each embedded library as a
component nested under the artifact that embeds it, with its purl, and its
advisories as `vulnerabilities` (CycloneDX 1.4 or later). SBOM scanners then
match the embedded libraries themselves: on the SBOM of the example above,
Grype 0.124.0 reports 0 matches before and 41 after (34 advisories), and
osv-scanner 2.8.1 0 vulnerabilities before and 33 after. Trivy 0.77.0 reads
only top-level components: with `--flat` (embedded libraries as top-level
components, with a dependency from the jar that embeds them) it reports 32
after 0 (checked 2027-01-01; Dependency-Track not checked yet). A copy whose
version is a tie between releases ("one of") is not added as a component;
the advisories that apply to all of its candidate releases are attached to
the component that embeds it.

The index grows daily: seed artifacts (`data/seeds.tsv`) are followed release
by release (new releases, and 2 older ones per artifact and run), and each
run scans the latest release of 150 more of 1,193 discovered fat-jar
candidates (artifacts named or classified shaded/standalone/bundle/uber/all
that other projects depend on, per deps.dev); those that embed libraries
become seeds. Scanned with shaded-jar-audit 0.2.2 (50 libraries, relocated
or not); advisories refreshed every run.

On 2027-01-01 after the first runs: 804 artifact versions of 274
artifacts, 589 of them embedding known libraries, 484 embedding libraries
with OSV advisories - 13,062 advisory findings, none of which OSV lists
under the embedding artifact's own coordinates (16 of the 484 have
advisories of their own; none of them is one of the embedded libraries'
advisories).

Precision (`.github/workflows/measure.yml`, 2027-01-01, on the first 472
versions): 56 of those artifact versions publish a CycloneDX SBOM on Maven Central. Of the
embedded libraries the index identified in them that the SBOM lists, 729 of
808 single copies have the SBOM's version (90.2%); for 188 libraries with
several copies, the SBOM's version is among them for 186. Of the 81 that
differ, 69 are copies under `org/apache/hbase/thirdparty/` (HBase's shaded
third-party artifacts; the SBOM lists Hadoop versions these jars do not
ship), 8 are Jetty versions that avro-tools' own `pom.properties` names, and
4 are unresolved: hbase-shaded-client's Woodstox, whose classes match 6.0.0
(200 of 205) while its SBOM names 5.3.0 - both affected by the same
advisory (GHSA-3f7h-mf4q-vrm4).

Measured on the first 154 artifact versions (52 seed artifacts, 2027-01-01,
`scripts/measure_coverage.py`, `scripts/measure_precision.py`):

- Of 154 indexed artifact versions (52 artifacts), 136 embed at least one
  known library and 92 embed libraries with OSV advisories - 2,322
  advisory findings in all. None of those 92 artifact versions has an
  advisory of its own in OSV, so a scanner that looks up the SBOM's
  coordinates reports none of them.
- 24 of the indexed artifact versions publish a CycloneDX SBOM on Maven
  Central. Of the embedded libraries the index identified in them that
  their SBOM lists, 350 of 387 single copies have the SBOM's version
  (90.4%), and for 78 libraries with several copies the SBOM's version is
  among them. The 37 that differ: 35 are copies under
  `org/apache/hbase/thirdparty/` (from HBase's shaded third-party
  artifacts; the SBOM lists Hadoop's versions of those libraries, which
  these jars do not ship) and 2 are Jetty versions that avro-tools' own
  `pom.properties` names. 85 identified libraries are not in the SBOMs at
  all (copies inside other dependencies).

Design: [docs/design.md](docs/design.md). Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
