# Real SBOMs: what the checker reports, reviewed by hand

The run of 2026-11-18 (UTC) checked 62 SBOMs that generators wrote for real IoT projects.
The tables and CSVs below record that run.

> A separate check of SBOM Generation Context and Component Producer used the same 62 files.
> None of the 25 SPDX documents has a creator comment, so SBOM Generation Context is missing
> in all 25. On eight Syft and Trivy SPDX documents, packages whose supplier is `NOASSERTION`
> and that name no originator are missing the producer.

| SBOMs | From |
|---|---|
| 36 | the generator matrix: Syft 1.57.1 (CycloneDX, SPDX), Trivy 0.76.2 (CycloneDX, SPDX), cdxgen 12.8.6 and 13.8.0 (CycloneDX) on six LF Edge projects. The existing files were reused; the matrix was not run again |
| 26 | the [ORT and ScanCode.io runs](../source_generators/README.md) on four projects, CycloneDX and SPDX each: ORT on the git checkout and on the source archive (and, for fledge, on a plain directory), ScanCode.io on the archive |

**These documents have no labels, so nothing here is an accuracy figure.** The run records what
sbomcheck and the official validators reported on the same files. A selection was then checked by hand against the raw JSON.

```bash
python3 3_security_analysis/sbomcheck/eval/run_real_cases.py <out> \
    --baselines <dir from fetch_baselines.py> \
    <directories holding sbom.*.json> ...
```

## Reviewed cases

`real_case_review.csv` holds the eleven cases with pointer, raw value, the recorded checker verdicts, the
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

R01 illustrates the timestamp check, R07 covers components nested under the described component,
and R09 shows how the described component enters the count. R03, R04 and R06 are violations that the official validators cannot see,
because JSON Schema cannot express that a reference must be unique or must resolve. R02 to R05 are
the same in the SBOMs that ORT writes from the source archives.

R11 is where a reading remains. Read literally, the schema's sentence about unique `bom-ref` values
is violated in every cdxgen document. sbomcheck compares every declared `bom-ref`, including
those declared by tool components outside the inventory. Two
different objects with one reference are `C-DUP-REF`, an error. One object written at two places,
identical in every field, is reported as `C-RESTATED-REF`, a warning: all twelve cdxgen documents,
and nothing else in these 62 files. The rule table says that this level is sbomcheck's reading; a
reader who takes the sentence literally sets the rule's level to `error`, and the twelve documents
then fail.

## sbomcheck's format rules and the official validators on the same files

| sbomcheck result in the recorded run | Documents | cyclonedx-cli 0.33.1 | spdx-tools (via ntia-checker 6.0.0) | sbom-utility 0.18.1 |
|---|---|---|---|---|
| no format or consistency error | 30 CycloneDX | valid: 30 | | valid: 8; no verdict: 22 (CycloneDX 1.7) |
| no format or consistency error | 16 SPDX | | valid: 16 | valid: 16 |
| `FMT-TIMESTAMP` | 4 SPDX | | invalid: 4 | no verdict: 4 |
| `C-DANGLING-DEP` | 5 SPDX | | invalid: 5 | valid: 5 |
| `C-DANGLING-DEP` | 5 CycloneDX | valid: 5 | | valid: 5 |
| `C-DUP-REF` | 2 CycloneDX | valid: 2 | | no verdict: 2 (CycloneDX 1.7) |

Where a validator can express the constraint, it agrees with sbomcheck on all 62 files. No file is
judged invalid by a validator and clean by sbomcheck.

## Rule results in the recorded run

`real_verdicts.csv` contains 951 (SBOM, rule) verdicts. For the four ScanCode.io SPDX documents,
the timestamp affects three rules: `FMT-TIMESTAMP`, `NTIA-TIMESTAMP` and `CISA-TIMESTAMP` (R01).
The component-level checks include the described component. For example, `Q-NOT-IN-GRAPH`
includes the described package in ORT's five SPDX documents for fledge and ekuiper.

The reference rules distinguish declaring the same identifier twice from referring to an
undeclared identifier. `C-DUP-REF` reports 4 places in 2 documents. `C-DANGLING-DEP` reports
254 places in 10 documents, counting each place where a reference fails to resolve.
`C-RESTATED-REF` reports a warning on the twelve cdxgen documents (R11). No dependency on a
license or organization, or tool component sharing its reference with an unrelated component,
was found in these 62 documents.

## Run time

Checker only, one process per SBOM, wall clock: 78.2 s for 62 SBOMs; median 1.13 s, maximum 3.70 s
(the largest file is 3.9 MB with 2600 packages). Per file in `real_sboms.csv`.

## Files

| File | Content |
|---|---|
| `real_case_review.csv` | the reviewed cases, written by hand |
| `real_sboms.csv` | per SBOM: format and version, components, size, run time, sbomcheck's format and consistency errors, the validators' verdicts |
| `real_verdicts.csv` | per (SBOM, rule): the recorded result and count |
| `real_instances.csv` | up to five places per (SBOM, rule) with pointer, raw value and reason |

The SBOMs themselves are not committed; they are reproduced by `run.sh evaluate` and
`run.sh evaluate generators`. Paths inside the files are those of the machine the run was made on.
