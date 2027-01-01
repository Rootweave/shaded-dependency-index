# Changelog

## Unreleased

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
