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

- The CLI (`uv run shaded-dependency-index FILE... [--json] [--all]
  [--cyclonedx OUT]`) with CycloneDX/SPDX JSON, Gradle lockfile,
  `mvn dependency:list` and coordinate-list inputs.
- The build: seed artifacts (`data/seeds.tsv`), their latest releases,
  scanned with shaded-jar-audit 0.2 (50 libraries, relocated or not), advisories
  refreshed daily (`.github/workflows/data.yml`). The packaged index is still
  empty; the first build is being checked.

Design: [docs/design.md](docs/design.md). Why, who needs it, and what exists today: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
