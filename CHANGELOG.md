# Changelog

## Unreleased

- Index format (one record per scanned artifact version: embedded libraries, versions or tied candidates, evidence,
  advisories) and the build script (scripts/build_index.py: download + sha1 check, shaded-jar-audit, advisories common
  to all candidates of a tie).
- CLI: CycloneDX/SPDX JSON SBOMs, Gradle lockfiles, `mvn dependency:list` output and coordinate lists in; text/JSON out;
  `--cyclonedx OUT` adds the embedded libraries as nested components with their advisories.
