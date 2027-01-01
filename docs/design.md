# Design notes

## Pipeline (data workflow, daily)

1. **Targets** (`scripts/select_targets.py`): for each seed artifact (`data/seeds.tsv`: fat jars, shaded jars, `-all`
   jars, shaded third-party artifacts), its latest 3 releases from `maven-metadata.xml` (pre-releases left out) that the
   index does not have yet, and 2 older ones per run (newest first), so the index grows backwards in time.
   **Discovery** (`scripts/discover.py`, run by hand): Maven Central artifacts that look like fat jars (names with
   shaded/standalone/bundle/uber/all-in-one; classifiers shaded/all/standalone/uber/jar-with-dependencies) that other
   projects depend on (deps.dev), most-depended-upon first, in `data/candidates.tsv`. Each run scans the latest
   release of the next 150 not yet indexed; those that embed libraries become seeds (`scripts/promote_seeds.py`).
2. **Scan** (`scripts/build_index.py`): the jar from Maven Central (checked against its `.sha1`), scanned by
   [shaded-jar-audit](https://github.com/Rootweave/shaded-jar-audit) (`--json --unrelocated`, pinned commit) in a job
   with a read-only token. Each relocated or unrelocated copy of a known library becomes an embedded entry; modules of
   multi-artifact libraries (Netty, Jetty, gRPC, Bouncy Castle, ...) one by one; modules that resolve to one artifact
   merged; the artifact itself left out. A 4-hour job has a 150-minute scan budget; what is left waits for the next run.
   Maven Central is a shared service: 3 scans at a time, a pause before each download, shaded-jar-audit backs off on
   HTTP 429, and the build stops starting scans at the first 429 (the rest waits for the next run).
3. **Evidence rules**: a version is recorded when shaded-jar-audit claims it (most identical classes, at least half of
   the copy's classes, more than any other release) or fills it from the library's other modules (marked
   `version_from`), and at least 5 classes are identical. Ties keep their candidates and no version.
4. **Advisories** (`scripts/refresh_advisories.py`, every run, for every record): OSV for the version under the
   artifact name and the name it stands in for (`also_as`: okhttp for okhttp-jvm, netty-codec for the 4.1 compression
   classes); ties get the advisories common to all candidates; no version and no candidates, none.
5. **Package** (`scripts/package_data.py`): every record checked; `data/index.jsonl` copied deterministically into
   `src/shaded_dependency_index/data/index.jsonl.gz`, which the package ships. The commit job checks again and commits.

## Record

See `src/shaded_dependency_index/index.py`.

## Precision

`scripts/measure_precision.py` compares the index with the CycloneDX SBOMs that projects publish next to their jars on
Maven Central. A jar can hold several copies of one library (its own, and copies inside shaded third-party
dependencies, which those dependencies' SBOMs list), so single copies are compared one to one, and for several copies
the SBOM's version must be among theirs. Libraries an SBOM does not list at all (copies inside other dependencies, such
as Avatica's Jackson inside hive-exec) are counted separately, not as errors.

## Known limits

- Only libraries in shaded-jar-audit's table (50 widely embedded libraries) are found.
- Only seed artifacts are indexed; an artifact that is not in the index gets no answer (the CLI says how many
  components were found in the index).
- Jars over 400 MB are not downloaded (software.amazon.awssdk:bundle).

## Security of the data workflow

- The build job parses untrusted jars with a read-only token and no stored credentials; the commit job checks every
  record against strict patterns (`scripts/package_data.py`), checks seed lines, compares the packaged copy, and only
  then commits. Both jobs run for `main` only.
- Accepted risk: the cache of release jars (`~/.cache/shaded-jar-audit`, actions/cache) is written by the job that
  parses untrusted jars. A code-execution bug in the jar parsing could poison it for later runs; shaded-jar-audit
  checks cached jars only for being zip files. The parsing is Python's zipfile and a bounds-checked class-file reader.
