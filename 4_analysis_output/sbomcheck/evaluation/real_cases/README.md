# Real SBOMs: what the checker reports, reviewed by hand

Run of 2026-11-18 (UTC), sbomcheck 0.4.2. 62 SBOMs that generators wrote for real IoT projects:

> Not run again for 0.5.3, which changed two readings. Checked on the same 62 SBOMs, they change the
> row result of one rule: SBOM Generation Context on the 25 SPDX documents, from not expressible to
> missing (none has a creator comment). Component Producer keeps its row result on all 62; on eight
> Syft and Trivy SPDX documents the packages whose supplier is `NOASSERTION` and that name no
> originator now count as missing the producer, no longer as unspecified. No number of fully present
> minimum elements changes.


| SBOMs | From |
|---|---|
| 36 | the generator matrix of release 0.3.0: Syft 1.57.1 (CycloneDX, SPDX), Trivy 0.76.2 (CycloneDX, SPDX), cdxgen 12.8.6 and 13.8.0 (CycloneDX) on six LF Edge projects. The existing files were reused; the matrix was not run again |
| 26 | the [ORT and ScanCode.io runs](../source_generators/README.md) on four projects, CycloneDX and SPDX each: ORT on the git checkout and on the source archive (and, for fledge, on a plain directory), ScanCode.io on the archive |

**These documents have no labels, so nothing here is an accuracy figure.** The run records what
sbomcheck 0.4.2 reports, how that differs from 0.3.0+local.2, 0.4.0 and 0.4.1, and what the official validators say
about the same files. A selection was then checked by hand against the raw JSON.

```bash
python3 3_security_analysis/sbomcheck/eval/run_real_cases.py <out> \
    --previous <src of the earlier version> --baselines <dir from fetch_baselines.py> \
    <directories holding sbom.*.json> ...
```

## Reviewed cases

`real_case_review.csv` holds the eleven cases with pointer, raw value, both versions' verdicts, the
validators' verdicts and the basis. "Read by hand" means the value at the pointer was read from the
JSON file directly, with a few lines of Python that do not use sbomcheck.

| Case | Generator, format | Rule | What the document holds | Reviewed |
|---|---|---|---|---|
| R01 | ScanCode.io 38.2.0, SPDX (4 documents) | `FMT-TIMESTAMP` | `created` is written as `2026-11-17T13:07:12+00:00`; SPDX 2.3 requires `…Z`. spdx-tools cannot parse the four documents | confirmed |
| R02 | ORT 99.0.0, SPDX, openleadr-rs | `C-DANGLING-DEP` | 106 relationships name `SPDXRef-Package-Crate-openleadr-…`, which no element declares; the crates are listed as `SPDXRef-Project-Cargo-openleadr-…` | confirmed |
| R03 | ORT 99.0.0, CycloneDX, openleadr-rs | `C-DANGLING-DEP` | 8 places use `Crate::openleadr-…`; the components are declared as `Cargo::openleadr-…` | confirmed |
| R04, R05 | ORT 99.0.0, both formats, fledge | `C-DANGLING-DEP` | the graph names `pyjwt[crypto]` 2.15.1, which is not among the components or packages | confirmed |
| R06, R07 | cdxgen 13.8.0 and 12.8.6, fledge | `C-DUP-REF` | `pkg:generic/Fledge` is the `bom-ref` of two components | confirmed |
| R08 | ORT 99.0.0, SPDX, ocre-runtime | `CISA-LICENSE` | 11 of 11 packages: concluded `NOASSERTION`, declared `NONE` | values confirmed; the judgement is a reading |
| R09 | Syft 1.57.1, CycloneDX, nanomq | version, identifier, supplier | the described component has a name (the temporary directory) and nothing else | confirmed |
| R10 | 46 documents | the six format and consistency rules | sbomcheck reports no error; every validator that gave a verdict says valid | tool agreement, not read by hand |
| R11 | cdxgen 12.8.6 and 13.8.0, all 12 documents | `C-RESTATED-REF`, warning | cdxgen writes itself under `metadata.tools` and again as the annotator of its annotation, with one `bom-ref`; the two objects are identical in every field | values confirmed; the level is a reading |

Three of these were found only because of the fixes in 0.4.0: R01 (timestamps are now validated),
R07 (components nested under the described component are now compared), R09 (the described
component is now counted). R03, R04 and R06 are violations that the official validators cannot see,
because JSON Schema cannot express that a reference must be unique or must resolve. R02 to R05 are
the same in the SBOMs that ORT writes from the source archives.

R11 is where a reading remains. Read literally, the schema's sentence about unique `bom-ref` values
is violated in every cdxgen document. 0.4.1 reported nothing there, because it compared components
and services of the inventory only; the review of 0.4.1 showed that this also hid a tool component
that shares its reference with an unrelated component. 0.4.2 compares every declared `bom-ref`. Two
different objects with one reference are `C-DUP-REF`, an error. One object written at two places,
identical in every field, is reported as `C-RESTATED-REF`, a warning: all twelve cdxgen documents,
and nothing else in these 62 files. The rule table says that this level is sbomcheck's reading; a
reader who takes the sentence literally sets the rule's level to `error`, and the twelve documents
then fail.

## sbomcheck's format rules and the official validators on the same files

| sbomcheck 0.4.2 reports as an error | Documents | cyclonedx-cli 0.33.1 | spdx-tools (via ntia-checker 6.0.0) | sbom-utility 0.18.1 |
|---|---|---|---|---|
| no format or consistency error | 30 CycloneDX | valid: 30 | | valid: 8; no verdict: 22 (CycloneDX 1.7) |
| no format or consistency error | 16 SPDX | | valid: 16 | valid: 16 |
| `FMT-TIMESTAMP` | 4 SPDX | | invalid: 4 | no verdict: 4 |
| `C-DANGLING-DEP` | 5 SPDX | | invalid: 5 | valid: 5 |
| `C-DANGLING-DEP` | 5 CycloneDX | valid: 5 | | valid: 5 |
| `C-DUP-REF` | 2 CycloneDX | valid: 2 | | no verdict: 2 (CycloneDX 1.7) |

Where a validator can express the constraint, it agrees with sbomcheck on all 62 files. No file is
judged invalid by a validator and clean by sbomcheck.

## Changes against 0.3.0+local.2

951 (SBOM, rule) verdicts (`real_verdicts.csv`): 483 unchanged, 366 with the same result and a
different count, 102 with a different result.

| Different result | Pairs | Cause |
|---|---|---|
| identifier, version, supplier or producer, dependency, license: now partial | 77 | the described component is counted like any other component |
| `FMT-TIMESTAMP`, `NTIA-TIMESTAMP`, `CISA-TIMESTAMP` on the four ScanCode.io SPDX documents | 12 | the timestamp is validated (R01) |
| `C-DUP-REF` on fledge, cdxgen 12.8.6 | 1 | R07 |
| `C-RESTATED-REF` on the 12 cdxgen documents | 12 | R11; the rule is new in 0.4.2 |

The count-only differences have two causes: the described component adds one to every component
count, and `C-DANGLING-DEP` now counts places instead of distinct references.

## Changes against 0.4.1

12 of the 951 verdicts: `C-RESTATED-REF` on the twelve cdxgen documents (R11), a warning that 0.4.1
did not have. The other 939 are identical in result and count. No error was added or removed and no
exit code changed: the reference rules report the same places in the same documents (`C-DUP-REF`
4 places in 2 documents, `C-DANGLING-DEP` 254 places in 10). The two misjudgements corrected in 0.4.2,
a dependency on a license or an organization and a tool component sharing a reference with another
component, do not occur in these 62 documents.

## Changes against 0.4.0

The twelve `C-RESTATED-REF` warnings, and no other result. Five counts differ by one:
`Q-NOT-IN-GRAPH` on ORT's five SPDX documents for fledge and ekuiper includes the described package
since 0.4.1.

## Run time

Checker only, one process per SBOM, wall clock: 78.2 s for 62 SBOMs; median 1.13 s, maximum 3.70 s
(the largest file is 3.9 MB with 2600 packages). Per file in `real_sboms.csv`.

## Files

| File | Content |
|---|---|
| `real_case_review.csv` | the reviewed cases, written by hand |
| `real_sboms.csv` | per SBOM: format and version, components, size, run time, sbomcheck's format and consistency errors, the validators' verdicts |
| `real_verdicts.csv` | per (SBOM, rule): result and count in 0.4.2 and in 0.3.0+local.2 |
| `real_instances.csv` | up to five places per (SBOM, rule) with pointer, raw value and reason |

The SBOMs themselves are not committed; they are reproduced by `run.sh evaluate` and
`run.sh evaluate generators`. Paths inside the files are those of the machine the run was made on.
