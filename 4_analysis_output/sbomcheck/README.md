# sbomcheck — Analysis Output

Every run writes its results into one directory.

| File | Content |
|---|---|
| `report.md` | The report for people, from a fixed template |
| `report.json` | Everything, machine readable; the authoritative output |
| `report.sarif` | The findings in SARIF 2.1.0, for code-scanning views |
| `status.json` | What happened to the run. Written also when the run fails, when it is the only file besides `generator.log` |
| `sbom.<tool>-<version>.<cdx\|spdx>.json` | The generated SBOM (software input only) |
| `generator.log` | The generator's command line, exit code and output (software input only) |

## Reading `report.md`

1. **What was checked**: the input and its SHA-256, the generator, version, format and command
   line if an SBOM was generated (for ORT also the number of issues its Analyzer recorded), the SBOM
   file and format, the number of components (the described one included).
2. **NTIA 2021** and 3. **CISA 2026**: one table per standard with the data fields that standard
   names. `Rule` is the identifier of the check behind the row. `Minimum element` is `1` if the
   standard counts the field as a minimum element and `0` if it only recommends it. `Read from` is
   the place in the SBOM. `Result` is `present`, `PARTIAL` (on some components only), `MISSING`,
   `MALFORMED` (there, but not a valid value), `UNSPECIFIED` (SPDX `NOASSERTION`), `NOT EXPRESSIBLE`
   (the format version has no element for it) or `no components`.
4. **Format and internal consistency**: violations of the declared format version's schema, an
   invalid timestamp, references that are duplicated or do not resolve, and content that looks wrong.
5. **Dependency mechanisms of the project and the generator's documentation** (since 0.5.4, unless
   `--no-coverage`): the dependency mechanisms found in the source tree, where each was found (path,
   and line where there is one), the generator, the documentation version that was read, and what it
   declares about each mechanism. Without the source tree the section says `Not evaluated`; for a
   generator the support table does not cover it says why nothing was compared. This section is not
   part of the two tables above. `not-declared` is a statement about the documentation: it does not
   show that the generator cannot read the mechanism or that a dependency is missing from the SBOM.
   `report.json` holds the same under `coverage` (`status`, `reason`, `docs`, `rows`).
6. **Findings**: one line each, with level, rule identifier, class, a count and a representative
   place (JSON Pointer and raw value). Only fields marked `1` produce findings for a standard. The
   section ends by stating what the report does not establish.

A field reported as present was found in the SBOM; its value was not compared with the source
code. The report does not say whether the SBOM lists all dependencies.

## Evidence in `report.json` and `report.sarif`

`report.md` shows examples; `report.json` holds every instance. Each instance of a finding
(`findings[].instances[]`, and per field `conformance[].rows[].instances[]`) has:

| Key | Content |
|---|---|
| `rule` | the rule identifier, as in the rule mapping table (`sbomcheck rules`) |
| `status` | `missing`, `malformed`, `unspecified`, `not_expressible` or `violation` |
| `pointer` | JSON Pointer (RFC 6901) of the value in the SBOM. For a missing field: the pointer of the parent object |
| `expected` | for a missing field, the name of the field that was expected there |
| `observed` | the raw value found, with its JSON type |
| `reason` | why it is reported |
| `present`, `valid` | whether a value is there, and whether it is valid; kept apart |
| `component` | the component's name and version, when the instance belongs to one |

`findings[].locations[]` adds the file and line of each pointer. `sbom_summary.signature` states
`present`, `structure_valid` and `verified` separately; `verified` is always `not performed` or
`not applicable`, because sbomcheck does not verify signatures. In `report.sarif` each result has
the specific rule as `ruleId`, the line as physical location and the pointer as logical location;
the rule entries carry kind, standard and clause.

## Tracing a result

`report.json` (`run`) and `status.json` record: the input path and its SHA-256 (for a directory, a
digest over the tree); the sbomcheck version; for a generated SBOM the generator, its version,
where the binary came from, the binary's SHA-256 (Syft, Trivy), every command that was run, the
environment variables set for it, its exit code, for cdxgen the Node.js version, and for ORT the
issues its Analyzer recorded; the SHA-256 of the SBOM that was
checked; the options of the run; the host's system and Python version; the status, the exit code,
and for a failed run the step and the error.

| `status` | `exit_code` | Meaning |
|---|---|---|
| `completed` | `0` | no finding at or above `--fail-on` |
| `completed` | `1` | findings at or above `--fail-on`; the reports are there |
| `failed` | `2` | the tool could not finish; `failed_step` and `error` say where and why; no report |
| `interrupted` | `129`, `130`, `143` | stopped by a signal |

## `example_run/` — the committed example

The output of the example flow (`./pipeline_harness/sbomcheck/run.sh` without arguments), run on
2026-11-22 (UTC) with sbomcheck 0.5.4 on Ubuntu 24.04.5, Python 3.13.18:

| Directory | Input | Result |
|---|---|---|
| `01-sbom-cyclonedx/` | `samples/sboms/nanomq.cdxgen13.cdx.json` | CycloneDX 1.7, 41 components; NTIA 4 of 7, CISA 9 of 17 minimum elements fully present; 13 warnings, 1 note |
| `02-sbom-spdx/` | `samples/sboms/nanomq.syft.spdx.json` | SPDX 2.3, 36 components; NTIA 4 of 7, CISA 8 of 17; 9 warnings, 4 notes |
| `03-source-archive/` | `samples/source/demo-iot-gateway` packed as `.tar.gz` (SHA-256 `ddca2af263cc3c5ea9a05b424d71752a8a28022cdf9d695c60b2155e4734af25`), Syft 1.57.1, CycloneDX | 5 components; NTIA 2 of 7, CISA 7 of 17; 18 warnings, 1 note. 3 dependency mechanisms found; the documentation of Syft 1.57.1 declares 1 of them |

The second run has two warnings more and two notes fewer than with 0.5.0, from the two readings
0.5.3 changed: the SBOM Generation Context is missing (Syft writes no creator comment) where it was
reported as not expressible, and the two packages whose supplier is `NOASSERTION` and that name no
originator are missing the producer where they were reported as unspecified.

The first run has one warning more than with 0.4.1: `C-RESTATED-REF`, because cdxgen writes itself
under `metadata.tools.components` and again, identical, as the annotator of its annotation, with one
`bom-ref`.

Against the example of release 0.3.0 the component counts are higher and, in the second run, fewer
minimum elements are fully present: the described component is now counted, and in Syft's SPDX
output it has no version and a `NOASSERTION` supplier.

The third run shows what a pre-build SBOM of a C project typically lacks: Syft lists the three
pinned Python packages and the `requirements.txt` file, and nothing for the two C libraries that
`CMakeLists.txt` names. sbomcheck reports the missing fields; it does not report the two libraries,
because it does not enumerate dependencies. Since 0.5.4 the comparison with the generator's
documentation runs by default, which adds three warnings to this run: the tree uses CMake
`find_package` (`CMakeLists.txt:5`) and FetchContent (`CMakeLists.txt:9`), neither of which the
documentation of Syft 1.57.1 declares, and no component of the SBOM has a C/C++ package type. The two
runs on existing SBOMs have no source tree and say `Not evaluated`; their findings are unchanged.

Paths inside these files are those of the machine the example ran on. To reproduce:

```bash
./pipeline_harness/sbomcheck/run.sh
```

New runs go to `runs/` (gitignored), never into `example_run/`.

## `evaluation/` — results

Rule judgement on labelled samples with a before/after and an external comparison, hand-reviewed
real cases, the ORT and ScanCode.io runs, and the generator matrix of release 0.3.0. See
[`evaluation/README.md`](evaluation/README.md).
