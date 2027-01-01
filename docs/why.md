# Why shaded-dependency-index

## Who needs it

Java/JVM teams that scan their dependencies from coordinates - SBOMs from cyclonedx-maven-plugin or Gradle plugins fed
to Dependency-Track, Grype, osv-scanner or Trivy, or dependency-tree based tools - and depend on artifacts that embed
other libraries: JDBC drivers (Snowflake, Trino, Neptune), Hadoop/HBase/Hive client bundles, Iceberg/Parquet runtimes,
gRPC's netty-shaded, SDKs published as `-all`/`-shaded` jars.

## How I know

- maven-shade's dependency-reduced POM drops the embedded dependencies: `org.apache.hive:hive-exec:4.0.1`'s POM lists
  68 dependencies but not the Jackson, Calcite/Avatica or Thrift it carries; `net.snowflake:snowflake-jdbc:3.20.0`'s
  POM lists 2 (JNA) while the jar carries Netty, Bouncy Castle, nimbus-jose-jwt, gRPC and more (checked 2027-01-01).
- OSV by coordinates (what SBOM-based scanners do), 2027-01-01: hive-exec 4.0.1 - 0 advisories; hbase-shaded-client
  2.6.1 - 0; iceberg-spark-runtime-3.5_2.12 1.12.0 - 0. shaded-jar-audit finds in them jackson-databind 2.9.5 (70
  advisories), Guava 11.0.2, Netty 4.1.112.Final, jackson-databind 2.21.3 (16) and Thrift 0.22.0.
- CycloneDX's Maven plugin has an open issue for shaded artifacts since 2024 (CycloneDX/cyclonedx-maven-plugin#472,
  23 comments) and one asking to import the SBOMs of shaded dependencies because "it is impossible to guess which
  artifacts were shaded from the POM file alone" (#497).
- Users hit it: Apache TinkerPop TINKERPOP-2016 (groovy-shaded's embedded Jackson flagged by Nexus, a commercial
  database that tracks embedded copies); a Dremio community thread on jackson-databind CVEs in hive2-exec-shaded.
- Research: xshady (arXiv 2306.05534) found 727 vulnerable clones of 29 CVEs' libraries on Maven Central, "generally
  absent from the GitHub Advisory Database"; Unshade (arXiv 2601.23020): 49.7% of 1,808 projects contain a modified
  known-vulnerable dependency, 7,712 CVE findings a metadata-based OSV scan missed.
- Random samples of Maven Central fat jars (latest version per artifact, 2027-01-01): of 38 `-shaded` jars outside one
  SDK family, 7 embed a relocated copy with OSV advisories; of 40 `-all` jars, 7 do - not counting libraries embedded
  without relocation, which `-all` jars mostly do.

- The index itself (2027-01-01, first runs): of 472 indexed artifact versions (124 artifacts), 295 embed libraries
  with OSV advisories - 8,313 advisory findings, none listed under the embedding artifact's own coordinates. On a
  CycloneDX SBOM listing hive-exec 4.2.1, snowflake-jdbc 4.4.2 and flink-shaded-jackson, Grype 0.124.0 finds 0
  matches and osv-scanner 2.8.1 0 vulnerabilities; after adding the embedded libraries, 41 and 33.

## What exists today

- Commercial SCA databases (Sonatype, Black Duck, JFrog) fingerprint classes and track embedded copies.
- Binary scanners that need the jar: shaded-jar-audit (ours), Unshade and xshady (research prototypes), Trivy/Syft
  (embedded `pom.properties` only, when a jar is scanned - not from an SBOM).
- Published SBOMs: a few artifacts ship `-cyclonedx.json` on Maven Central that list embedded dependencies
  (hbase-shaded-client does); consumers' tools do not merge them.

No open dataset of what Maven artifacts embed was found (web searches 2027-01-01).

## Advantage

Open data and an offline lookup from coordinates: the embedded libraries of an artifact version, identified from
their classes, with precision measured against the SBOMs projects publish on Maven Central, and the advisories that
apply - added to the SBOMs and dependency lists teams already produce.
