# Dependency mechanisms against the documentation of five generators

Run of 2026-11-28 (UTC), sbomcheck 0.5.11, Ubuntu 24.04.5, x86_64, Python 3.13.18.

Each project of `1_analysis_object/sbomcheck/manifest.tsv` is scanned once at its pinned commit for
the dependency mechanisms it uses. Each mechanism is then looked up in the documentation support
table (`src/sbomcheck/data/tool_support.yaml`) for every generator version that the generation
records name. It is the scan and the comparison that `sbomcheck check` runs when it has the source
tree, here without a generator run: **no SBOM was generated or read for this**, and nothing below is
a statement about an SBOM.

```bash
./pipeline_harness/sbomcheck/run.sh tools >/dev/null && 1_analysis_object/sbomcheck/fetch_samples.sh \
  && 3_security_analysis/sbomcheck/.venv/bin/python 3_security_analysis/sbomcheck/eval/run_mechanism_docs.py
```

(`run.sh tools` only prepares the Python environment; `fetch_samples.sh` fetches the pinned commits;
the results go to a new directory under `4_analysis_output/sbomcheck/runs/`, or to the directory
given as the first argument.)

## Versions

The generator versions are read from the records of the runs that were made, not chosen for this
run: `../pipeline_summary.csv` (Syft, Trivy, cdxgen) and
`../source_generators/source_generators.csv` (ORT, ScanCode.io). Every version has its own entry in
the table, so no entry of another version stood in for it (`docs_exact_version` is `True` in every
row).

| Generator | Version run | Documentation read | Tag | Commit |
|---|---|---|---|---|
| Syft | 1.57.1 | capability declarations of the catalogers | `v1.57.1` | `a0c0d3890a9d` |
| Trivy | 0.76.2 | language coverage pages | `v0.76.2` | `3f6334d223b5` |
| cdxgen | 12.8.6 | supported project types page and lessons | `v12.8.6` | `5976f9b8c586` |
| cdxgen | 13.8.0 | the same pages | `v13.8.0` | `dba99159b96a` |
| ORT | 99.0.0 | Analyzer page (`website/docs/tools/analyzer.md`), the definition files each package manager plugin declares, the package managers enabled by default | `99.0.0` | `dbd50cd75509` |
| ScanCode.io | 38.2.0 | the pipeline `inspect_packages` and the supported package parsers page of ScanCode Toolkit 32.5.0, which `pyproject.toml` of 38.2.0 pins | `v38.2.0`; Toolkit `v32.5.0` | `07f65237559b`; Toolkit `abd87fb81609` |

For ORT a file counts as declared when it is a definition file of a package manager that the
Analyzer page lists and that the Analyzer enables by default. For ScanCode.io it counts when the
Toolkit page lists it for an application package handler, the kind the pipeline
`inspect_packages:StaticResolver` calls; system package handlers are left out. Every row of the
table cites file and line at these tags; the chain from the pipeline to the Toolkit function is in
the table entry (`evidence`).

## Result on the six LF Edge projects

Twenty pairs of project and mechanism (11 different mechanisms), 16 of them C/C++ or IoT build
system mechanisms.

| Generator | Declared | Partial | Not declared | Of the 16 C/C++ and IoT pairs: declared / partial |
|---|---|---|---|---|
| Syft 1.57.1 | 4 | 0 | 16 | 0 / 0 |
| Trivy 0.76.2 | 2 | 0 | 18 | 0 / 0 |
| cdxgen 12.8.6 | 4 | 4 | 12 | 0 / 4 |
| cdxgen 13.8.0 | 7 | 5 | 8 | 3 / 5 |
| ORT 99.0.0 | 4 | 0 | 16 | 0 / 0 |
| ScanCode.io 38.2.0 | 4 | 0 | 16 | 0 / 0 |

| Project | Mechanism | Syft 1.57.1 | Trivy 0.76.2 | cdxgen 12.8.6 | cdxgen 13.8.0 | ORT 99.0.0 | ScanCode.io 38.2.0 |
|---|---|---|---|---|---|---|---|
| fledge | `cmake_find_package` | not-declared | not-declared | partial | partial | not-declared | not-declared |
| fledge | `vendored_dir` | not-declared | not-declared | not-declared | partial | not-declared | not-declared |
| fledge | `script_fetch` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| fledge | `python_requirements` | yes | yes | yes | yes | yes | yes |
| fledge | `python_setup_py` | yes | not-declared | yes | yes | yes | yes |
| nanomq | `cmake_find_package` | not-declared | not-declared | partial | partial | not-declared | not-declared |
| nanomq | `git_submodule` | not-declared | not-declared | not-declared | yes | not-declared | not-declared |
| nanomq | `script_fetch` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| client-sdk-fidoiot | `cmake_manual_lib` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| client-sdk-fidoiot | `yocto_recipe` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| client-sdk-fidoiot | `script_fetch` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| ocre-runtime | `cmake_find_package` | not-declared | not-declared | partial | partial | not-declared | not-declared |
| ocre-runtime | `cmake_externalproject` | not-declared | not-declared | not-declared | yes | not-declared | not-declared |
| ocre-runtime | `git_submodule` | not-declared | not-declared | not-declared | yes | not-declared | not-declared |
| ocre-runtime | `zephyr_west` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| device-sdk-c | `cmake_find_package` | not-declared | not-declared | partial | partial | not-declared | not-declared |
| device-sdk-c | `script_fetch` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| ekuiper | `script_fetch` | not-declared | not-declared | not-declared | not-declared | not-declared | not-declared |
| ekuiper | `python_setup_py` | yes | not-declared | yes | yes | yes | yes |
| ekuiper | `go_mod` | yes | yes | yes | yes | yes | yes |

The seventh project of the manifest, openleadr-rs (LF Energy, Rust), is in the CSV files as well. It
is a Cargo workspace of three members with one `Cargo.lock` in its root: `rust_cargo_lock` is declared
by all six generator versions, and there is no `rust_cargo_toml` row ("Cargo.toml without lock"),
because the root lockfile applies to the root manifest and to the three members.

Compared with the run of 0.5.10: 132 rows instead of 138. The six rows that are gone are the
`rust_cargo_toml` rows of openleadr-rs, one per generator version, which 0.5.10 reported for every
`Cargo.toml` whether a lockfile applied to it or not; `mechanism_locations.csv` lost the four
manifests of that project, and its lines of `summary.csv` went from three mechanisms to two. The 120
rows of the six LF Edge projects, their 63 source locations and their 36 summary lines are identical.

The rows of Syft, Trivy and cdxgen do not depend on the two entries added in 0.5.10: run with the
table of 0.5.9 (`--support-file`), their 88 rows are identical, and for the six LF Edge projects they
equal the 80 rows that `check` reports on the stored SBOMs.

## How to read it

- `not-declared` means that the documentation of that version does not mention the mechanism. It
  does not say that the generator cannot handle it, and none of the rows of ORT or ScanCode.io is
  `no`.
- The scan finds mechanisms by file name and pattern rules; it lists no dependency. Its recall on
  hand-checked projects is below 100 %, so the pairs above are a lower bound of what the projects use.
- **Projects a generator was not run on.** The generator evaluation did not run ORT and ScanCode.io
  on nanomq, client-sdk-fidoiot and device-sdk-c: its script skipped them before calling the
  generator and recorded `not applicable`. That record stands (`generation_record` in the CSV files).
  The comparison here needs no run, so these projects are compared like the others. The six pairs are
  not generator runs, and there is no SBOM of them to speak of.
- Syft, Trivy and cdxgen were not run on openleadr-rs (`no record`).
- One generation record is worth knowing when ORT's `yes` for `go.mod` is read: in the ORT runs on
  ekuiper the Go package manager failed (`go: download go1.26.11 ...: toolchain not available`, in
  the `status.json` of those runs), and the SBOMs of those runs hold no Go dependency. `check` on
  those SBOMs with `--source` now reports this as `SBC004`.

## Files

| File | Content |
|---|---|
| `mechanism_docs.csv` | one row per project, generator version and mechanism: commit, archive checksum, generator and version, generation record, documentation version, tag and commit that were read (for ScanCode.io also the Toolkit tag and commit), mechanism, number of files, first place in the source, declaration, verdict, basis, note |
| `mechanism_locations.csv` | every place a mechanism was found: path, line, the matching text |
| `summary.csv` | one row per project and generator version |
| `environment.json` | sbomcheck version, checksum of the table, the generator versions and the file each was taken from |
