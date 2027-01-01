# shaded-dependency-index

Which libraries do the fat jars you depend on embed, and which of them have
known vulnerabilities? Answered from your SBOM or dependency list - no jars
downloaded on your side.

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

shaded-dependency-index is two things:

1. **An index**, rebuilt daily, of the libraries that Maven artifacts embed
   (relocated or not): per artifact version, each embedded library, its
   version identified from its classes (by
   [shaded-jar-audit](https://github.com/Rootweave/shaded-jar-audit)'s
   relocation-aware class fingerprints), the evidence, and the OSV advisories
   that apply.
2. **A CLI** that reads what you already have and reports the embedded
   libraries and their advisories, or writes your CycloneDX SBOM back with
   the embedded libraries added, so your SBOM tooling sees them.

## Install and run

```
pipx install shaded-dependency-index        # or: uv tool install shaded-dependency-index
shaded-dependency-index bom.json            # CycloneDX or SPDX JSON, gradle.lockfile,
                                            # `mvn dependency:list` / `dependency:tree` output,
                                            # purls, group:artifact:version lines ("-": stdin)
shaded-dependency-index bom.json --cyclonedx bom-with-embedded.json [--flat]
```

Python 3.11 or later, no other dependencies. The index ships with the
package (a snapshot at release time); `--latest-index` downloads the index
as last rebuilt from this repository (kept in
`~/.cache/shaded-dependency-index`). `--json` for machine-readable output,
`--all` to list every embedded library (default: those with advisories).
Exit status: 0 no embedded library with advisories, 1 some, 2 an input or
the index could not be read.

## Example

A CycloneDX SBOM listing `org.apache.hive:hive-exec:4.0.1` and
`org.apache.flink:flink-shaded-jackson:2.22.2-22.0` (excerpt):

```
org.apache.hive:hive-exec:4.0.1 embeds:
  com.fasterxml.jackson.core:jackson-databind 2.9.5 (relocated under org/apache/calcite/avatica/, 556/623 classes identical, no Maven metadata in the jar): GHSA-27xj-rqx5-2255, ...
  com.fasterxml.jackson.core:jackson-databind 2.16.1 (relocated under org/apache/hive/, 698/778 classes identical, no Maven metadata in the jar): GHSA-3pjw-73gf-8qr5, ...
  com.google.guava:guava 22.0 (relocated under org/apache/hive/, 1811/1862 classes identical): GHSA-5mg8-w23w-74h3, GHSA-7g45-4rm6-3mm3, GHSA-mvr2-9pj6-7w5j, GHSA-xxph-c9ww-hj94
  org.apache.thrift:libthrift 0.16.0 (not relocated, 250/250 classes identical, no Maven metadata in the jar): GHSA-6h9h-5c4r-fqgf, ...
org.apache.flink:flink-shaded-jackson:2.22.2-22.0 embeds:
  com.fasterxml.jackson.core:jackson-databind 2.22.2 (relocated under org/apache/flink/shaded/jackson2/, 731/812 classes identical, no Maven metadata in the jar): GHSA-cxp5-3px4-pw24, GHSA-wv8q-qhhj-9h54
2 Maven components; 2 in the index (804 artifact versions); 2 embed libraries with advisories.
```

A copy whose version is a tie between releases is shown as "one of ..." and
carries only the advisories that apply to all of them. An artifact the
index does not have gets no answer; the summary says how many components
were found in the index, and points out when only a classified variant
(`-all`, `-shaded`) of a component is indexed.

## Adding the embedded libraries to an SBOM

`--cyclonedx OUT` writes the SBOM back with each embedded library as a
component nested under the artifact that embeds it, with its purl, and its
advisories as `vulnerabilities` (CycloneDX 1.4 or later). SBOM scanners then
match the embedded libraries themselves: on an SBOM listing hive-exec 4.2.1,
snowflake-jdbc 4.4.2 and flink-shaded-jackson 2.22.2-22.0,
Grype 0.124.0 reports 0 matches before and 41 after (34 advisories), and
osv-scanner 2.8.1 0 vulnerabilities before and 33 after. Trivy 0.77.0 reads
only top-level components: with `--flat` (embedded libraries as top-level
components, with a dependency from the jar that embeds them) it reports 32
after 0 (checked 2027-01-01; Dependency-Track not checked yet). A copy whose
version is a tie between releases ("one of") is not added as a component;
the advisories that apply to all of its candidate releases are attached to
the component that embeds it.


## The index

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

Precision (`.github/workflows/measure.yml`, 2027-01-01): 73 of those
artifact versions publish a CycloneDX SBOM on Maven Central. Of the
embedded libraries the index identified in them that the SBOM lists, 868 of
956 single copies have the SBOM's version (90.8%); for 238 libraries with
several copies, the SBOM's version is among them for 235. Of the 91 that
differ, 77 are copies under `org/apache/hbase/thirdparty/` (HBase's shaded
third-party artifacts; the SBOM lists Hadoop versions these jars do not
ship), 8 are Jetty versions that avro-tools' own `pom.properties` names, and
6 are unresolved: hbase-shaded-client's Woodstox (classes 6.0.0, SBOM
5.3.0) and a Gson copy whose classes sit between 2.2.4 and 2.3 (SBOM
2.2.4) - in both cases the versions share their advisories.


## Limitations

- Only artifacts in the index are answered: 274 artifacts on 2027-01-01,
  growing daily (seeds plus discovered fat jars); an artifact not yet
  indexed is reported as such.
- Only libraries in shaded-jar-audit's table (50 widely embedded libraries)
  are found; copies trimmed so far that they no longer contain the
  library's core classes, or built with renamed members (ProGuard), are
  missed.
- Versions come from class fingerprints: neighbouring patch releases often
  differ in few classes, so a version can be off by a patch release or end
  as a tie.
- The packaged index is a snapshot; use `--latest-index` for the daily one.

Design: [docs/design.md](docs/design.md). Why, who needs it, and what
exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
