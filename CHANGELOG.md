# Changelog

## 0.1.0 - 2027-01-01

First release.

- The index (rebuilt daily, shipped as a snapshot): per Maven artifact version, the libraries its jar embeds,
  relocated or not, with versions identified by shaded-jar-audit's class fingerprints, the evidence, and the OSV
  advisories that apply (ties: those common to all candidate releases). 804 artifact versions of 274 artifacts at
  release.
- CLI: CycloneDX and SPDX JSON SBOMs, Gradle lockfiles, `mvn dependency:list` / `dependency:tree` output and
  coordinate lists in; text or JSON out; `--cyclonedx OUT` adds the embedded libraries (nested, or top-level with
  `--flat`) and their advisories to a CycloneDX SBOM; `--latest-index` uses the index as last rebuilt.

Development notes before the release:

- Index format (one record per scanned artifact version: embedded libraries, versions or tied candidates, evidence,
  advisories) and the build script (scripts/build_index.py: download + sha1 check, shaded-jar-audit, advisories common
  to all candidates of a tie; modules of one artifact merged; at least 5 identical classes for a version; libraries
  embedded without relocation via shaded-jar-audit --unrelocated; the artifact itself left out).
- `--flat`: embedded libraries as top-level components with dependencies (Trivy reads only top-level components).
- Review 2: classified index entries pointed out for inputs without classifier; re-running --cyclonedx keeps
  vulnerability ids unique (refs merged into existing ids); metadata.component augmented; no component properties
  below CycloneDX 1.3; Maven 4 scopes; plugin headers skipped; Gradle 4.8-5 lockfiles; empty inputs are errors;
  corrupt or far too small --latest-index downloads rejected (cache kept).
- Review 1: merged modules keep every alternative name; versions from metadata keep their evidence; SBOM augmentation
  does not re-walk added components, attaches tie advisories to the embedding component, respects CycloneDX < 1.4;
  UTF-8 BOMs, deep nesting, size limits, control characters escaped; strict index checks; data workflow main only.
- CLI: CycloneDX/SPDX JSON SBOMs, Gradle lockfiles, `mvn dependency:list` output and coordinate lists in; text/JSON out;
  `--cyclonedx OUT` adds the embedded libraries as nested components with their advisories; `--latest-index` uses the
  index as last rebuilt (checked before use) instead of the shipped snapshot.
