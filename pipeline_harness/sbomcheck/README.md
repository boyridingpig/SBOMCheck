# sbomcheck — Pipeline Harness

**sbomcheck** is an SBOM checker. It judges an SBOM against the minimum elements of **NTIA 2021** and
**CISA 2026**, checks that its field values are valid for the format version it declares and that the
document is consistent with itself, and points at the place in the document behind every conclusion.
It takes an existing SBOM (CycloneDX 1.4 to 1.7 JSON, SPDX 2.3 JSON), or a source tree from which it
first generates one with the generator, version and format the user names (Syft, Trivy, cdxgen, ORT
or ScanCode.io).

It is a checker, not a generator. It does not verify that the listed components are real or that the
dependency list is complete, and it looks at source only; see
[What it does not do](#what-it-does-not-do).

中文使用说明：[README_zh.md](README_zh.md)

## Flow

| Stage | What happens |
|---|---|
| [1 — Analysis object](../../1_analysis_object/sbomcheck/README.md) | 30 SBOMs produced by three generators from six IoT projects, one small sample source tree, 126 labelled rule samples, and a manifest plus fetch script for seven real projects |
| [2 — Preprocess](../../2_preprocess/sbomcheck/README.md) | For software input: unpack the archive safely, obtain the chosen generator at the chosen version, run it on the source. For every input: parse the SBOM, keeping what it declares and where |
| [3 — Security analysis](../../3_security_analysis/sbomcheck/README.md) | 42 rules with stable identifiers: the fields the two standards name, format constraints, internal consistency |
| [4 — Analysis output](../../4_analysis_output/sbomcheck/README.md) | `report.md`, `report.json`, `report.sarif`, `status.json`, and for software input the generated SBOM and the generator log |

```
source archive or directory ─► unpack ─► generator (your tool, version, format) ─► SBOM ─┐
                                                                                         ├─► parse ─► check ─► reports
existing SBOM (.json) ───────────────────────────────────────────────────────────────────┘
```

Which path runs is decided by the input: `*.json` is an SBOM; `.zip`, `.tar`, `.tar.gz`, `.tgz`,
`.tar.bz2`, `.tar.xz` and directories are software. Stages 2 and 3 run in one invocation of
`sbomcheck`; the code has a single home in `3_security_analysis/sbomcheck/`.

## Prerequisites

- Linux, `bash`, GNU `tar`, `gzip`
- Python 3.9 or newer with the `venv` module (Debian/Ubuntu: `python3-venv`)
- Network access on the first run: PyPI and, for software input, the generator's download
- `git`, for a repository address as input and for the evaluations

Nothing is installed into the system. `run.sh` creates a virtual environment in
`3_security_analysis/sbomcheck/.venv` and keeps generators in `~/.cache/sbomcheck/tools`.

### Generators and their versions

Nothing has to be set up before a check. `run.sh check` prepares Python on its first run and
downloads the generator version it is to run; `run.sh tools` and `run.sh --version` prepare Python
the same way.

```bash
./pipeline_harness/sbomcheck/run.sh tools                               # default, downloaded and supported versions
./pipeline_harness/sbomcheck/run.sh setup                               # optional: all five generators, default versions
./pipeline_harness/sbomcheck/run.sh setup --tools syft,trivy            # optional: these two, default versions
./pipeline_harness/sbomcheck/run.sh setup --tools syft --version 1.56.0 # optional: one generator at one version
```

`run.sh tools` prints two tables and needs no network:

```
generator   default   downloaded versions
syft        1.57.2    1.57.2, 1.57.1
...
generator   supported versions
syft        1.57.1, 1.56.0, 1.55.0, ...
```

- **default**: the version that runs when `--version` is not given. It is the newest version of
  the generator that sbomcheck was run with: Syft 1.57.2, Trivy 0.76.2, cdxgen 13.8.0, ORT 99.2.0,
  ScanCode.io 38.3.2. `tools`, `check` and `setup` take it from one list
  (`data/generator_versions.yaml`).
- **downloaded versions**: what is in sbomcheck's cache on this machine.
- **supported versions**: the other versions sbomcheck was run with, newest first. The two tables
  together are the 43 verified versions
  ([docs/generators.md](../../3_security_analysis/sbomcheck/docs/generators.md)).

Without `--version` the default version is used, and it is downloaded when it is not in the cache:
an older version that happens to be in the cache or on `PATH` is not used in its place. With
`--version` the given version is used. A copy on `PATH` is used when it is exactly the selected
version. With `--no-download`, a selected version that is not on the machine is an error. A
published version that is not listed can be given as well; it was not run with sbomcheck.

`setup` is for downloading ahead of time, for example before working without network access.
`--version` there needs `--tools` with exactly one generator; anything else is refused before a
download starts. What a generator needs to run comes with it:

| Generator | Default | What is put in the cache | Size on disk |
|---|---|---|---|
| Syft | 1.57.2 | the release binary, verified against the release checksum file | 88 MB |
| Trivy | 0.76.2 | the release binary, verified against the release checksum file | 169 MB |
| cdxgen | 13.8.0 | the npm package (`--ignore-scripts`); a private Node.js 24.22.3 when the machine has no Node.js in the range the package declares | 59 MB plus Node.js |
| ORT | 99.2.0 | the release archive (SHA-256 checked), a private Temurin JRE 25.0.5 (checked against Adoptium's checksum file), `python-inspector` 0.15.2 in its own virtual environment | 515 MB |
| ScanCode.io | 38.3.2 | its own virtual environment, built with a Python 3.12 to 3.14 found on the machine | 1.2 GB |

Nothing replaces the system's Python, Java or Node.js, and nothing is put on `PATH`. Repeated setup
reuses what is there after checking its version.
ScanCode.io runs natively in its virtual environment; its container image is not used. If the
machine has no Python 3.12 to 3.14, setup lets `uv` provide one (`uv` from `PATH`, or installed from
PyPI into the cache); `SBOMCHECK_SCANCODEIO_PYTHON` names a specific interpreter instead.

## Running

From anywhere; the script finds the repository from its own location.

```bash
./pipeline_harness/sbomcheck/run.sh
```

Without arguments it runs a **labelled example flow** of three runs and prints where each report is:

| Run | Input | What it shows |
|---|---|---|
| `01-sbom-cyclonedx` | `samples/sboms/nanomq.cdxgen13.cdx.json` | an existing CycloneDX SBOM, checked directly |
| `02-sbom-spdx` | `samples/sboms/nanomq.syft.spdx.json` | an existing SPDX 2.3 SBOM, checked directly |
| `03-source-archive` | `samples/source/demo-iot-gateway`, packed into a `.tar.gz` | source archive → Syft, default version (CycloneDX) → SBOM → check |

The third run downloads Syft on first use. `run.sh demo --offline` skips it. Each of the three
ends with exit code 1, because these samples have warnings; the summary of the flow tells such a
run ("report written") from a run that failed, and the flow itself ends with 0 unless a run failed.
Results go to `4_analysis_output/sbomcheck/runs/demo-<UTC time>-<pid>/` (gitignored).

### Your own input

```bash
# an existing SBOM
./pipeline_harness/sbomcheck/run.sh check /path/to/sbom.json --out-dir /path/to/results

# software: the generator and the format are yours to choose; the generator runs at its default version
./pipeline_harness/sbomcheck/run.sh check /path/to/app.zip --tool syft --format cyclonedx

# the same with another version of the generator
./pipeline_harness/sbomcheck/run.sh check /path/to/app.zip \
    --tool syft --version 1.56.0 --format cyclonedx --out-dir /path/to/results

# ORT and ScanCode.io, either format, on a checkout, a plain directory or an archive
./pipeline_harness/sbomcheck/run.sh check /path/to/checkout --tool ort --format spdx
./pipeline_harness/sbomcheck/run.sh check /path/to/app.tar.gz --tool ort --format cyclonedx
./pipeline_harness/sbomcheck/run.sh check /path/to/app.tar.gz --tool scancodeio --format cyclonedx

# a public GitHub repository, by its address: no git clone beforehand (since 0.5.6)
./pipeline_harness/sbomcheck/run.sh check https://github.com/lf-edge/ekuiper --tool syft --format spdx
```

`--out-dir` can be left out: the results then go to a new directory under
`4_analysis_output/sbomcheck/runs/`, and the last line of the run says which.

A repository address is `https://github.com/<owner>/<repo>`, also with a trailing `/` or `.git`: public
repositories on GitHub, over HTTPS, the default branch. The run clones it with `git clone --depth 1`
into a temporary directory of its own, hands the checkout to the same flow as a source directory
(any generator, version and format; the comparison with the generator's documentation as well), and
removes the temporary directory at the end; `--keep-workdir` keeps it. `report.json` records the
address and the commit that was checked out (`run.source.url`, `run.source.commit`); `run.input` is
the address and `run.input_identity` holds the commit and a digest of the working tree without
`.git`. When the download fails the run fails with exit code 2 and `status.json` says
`"failed_step": "source-download"` with what Git reported. It needs `git` on `PATH`. Submodules are
not fetched. The dataset files of the evaluation (`manifest.tsv`, `fetch_samples.sh`) are not involved.

`run.sh check` passes its arguments to `sbomcheck check` unchanged. The only thing it adds is a
default `--out-dir` (`4_analysis_output/sbomcheck/runs/<UTC time>-<pid>/`) when none is given.
After `pip install 3_security_analysis/sbomcheck` the same commands work as `sbomcheck check ...`
without the harness; the default output directory is then `./sbomcheck-report`.

| Option | Meaning |
|---|---|
| `--tool` | `syft`, `trivy`, `cdxgen`, `ort` or `scancodeio`. Required for software input when there is no terminal |
| `--version` | Generator version, for example `1.56.0`. Without it: the generator's default version (`run.sh tools`), downloaded when it is not on the machine. Name it in a pipeline. Up to 0.5.8 the option was `--tool-version`, which is now refused. `run.sh --version`, before the command, prints the version of sbomcheck |
| `--format` | `cyclonedx` or `spdx` (SPDX 2.3 JSON). cdxgen: `cyclonedx` only |
| `--out-dir` | Where the results go |
| `--fail-on` | Lowest finding level that makes the exit code 1: `error`, `warning` (default), `note`, `never`. The reports are written whatever the level |
| `--profile` | `ntia-2021`, `cisa-2026`; repeatable. Default: both |
| `--no-download` | Never download a generator; fail if the requested version is not available locally |
| `--allow-unsupported-runtime` | Run cdxgen although Node.js is outside the range its package declares; the mismatch is recorded |
| `--non-interactive` | Never ask questions. This is already the behaviour when there is no terminal or `CI` is set |
| `--quiet` | Print one result line instead of the summary |
| `--keep-workdir` | Keep the unpacked archive |
| `--no-coverage`, `--source`, `--support-file` | The project's dependency mechanisms against the generator's documentation: on by default when the source tree is at hand (software input, or an SBOM with `--source DIR`), written to the report, no part of the minimum-element results. `--no-coverage` turns it off; `--coverage` is still accepted. See the stage-3 README |

Other entry points:

| Command | What it does |
|---|---|
| `run.sh rules [RULE]` | the rule mapping table: basis, fields and condition of every check (`--json`, `--markdown`) |
| `run.sh tools` | each generator's default version, the versions downloaded to this machine and the other supported versions; the format table (`--json`, `--markdown`) |
| `run.sh test` | the unit tests |
| `run.sh evaluate rules` | judge the labelled rule samples; compare with the earlier version and with external checkers |
| `run.sh evaluate generators [project …]` | run ORT and ScanCode.io on the real projects, both formats, and check each SBOM |
| `run.sh evaluate` | the Syft, Trivy and cdxgen matrix of release 0.3.0 |
| `run.sh setup`, `run.sh help` | see above |

Environment variables: `SBOMCHECK_PYTHON`, `SBOMCHECK_VENV`, `SBOMCHECK_RUNS_DIR`,
`SBOMCHECK_TOOLS_DIR` (generator cache); `SBOMCHECK_SYFT_BIN`, `SBOMCHECK_TRIVY_BIN`,
`SBOMCHECK_CDXGEN_BIN`, `SBOMCHECK_ORT_BIN`, `SBOMCHECK_SCANCODEIO_BIN` to point at a generator that
is already installed; `SBOMCHECK_JAVA_HOME` (a Java 25 or newer for ORT);
`SBOMCHECK_SCANCODEIO_PYTHON` (a Python 3.12 to 3.14 for ScanCode.io);
`SBOMCHECK_SCANCODEIO_PIPELINE`; `SBOMCHECK_GENERATOR_TIMEOUT` (seconds; default 1800, for ORT and
ScanCode.io 3600).

### The generator

- The generator, its version and the format come from the user. Only that generator is prepared.
- A requested version is never replaced by another one. If it is not available and cannot be
  fetched, or `--no-download` is set, the run fails.
- Every generator is given a source directory or a source archive and nothing else. The source is
  read; no dependency of the analysed project is installed, nothing is configured or built.
- What each generator takes, writes and needs is one table:
  [`docs/generators.md`](../../3_security_analysis/sbomcheck/docs/generators.md). The format a
  generator writes is recorded there with its version, and the checker reads the document with the
  version it declares. cdxgen's SPDX output is SPDX 3.0.1, which is not read; that combination is
  refused before anything runs.
- The generator writes to a temporary file name. Only after it has finished and the file parses as
  JSON does the file get its final name. An SBOM left in `--out-dir` by an earlier run is removed
  before the generator starts, so it can never be read by mistake.

| Generator | What is run |
|---|---|
| Syft | `scan dir:<src> -q -o <format>=<file>` |
| Trivy | `fs --format <format> --offline-scan --skip-version-check --quiet --output <file> <src>` |
| cdxgen | `--no-install-deps --lifecycle pre-build -o <file> <src>` |
| ORT | `ort analyze -i <src> -o <dir> -f JSON`, then `ort report -i <analyzer result> -f CycloneDX` or `-f SpdxDocument` (JSON, SPDX 2.3). No other ORT stage runs |
| ScanCode.io | `run inspect_packages:StaticResolver <src> --format <format>`; the SBOM is its standard output |

**ORT.** The Analyzer asks the project's package managers to resolve dependencies, so the result
depends on what is installed and reachable: a package manager that is missing or a manifest that
cannot be resolved becomes an *issue*. ORT then exits with code 2 and still writes its result; the
SBOM is delivered, the issues are listed in `generator.log` and `report.json`, and the summary says
how many there were. `setup.py` files are not executed.

*ORT and sources without version control.* ORT 99.0.0 relates every project it finds to the
version-control state of the directory it analyses. A git checkout has one. A source archive, or a
plain directory, has none, and then a project whose own metadata names a repository (a `url` in
`setup.py`, for example) matches nothing: the Analyzer stops with `The VcsInfo(...) of project ...
cannot be found in Repository(...)`. For such input sbomcheck gives ORT a copy of the source (files
hard-linked, the source itself is not touched) with the least Git context ORT needs:

- a remote URL `https://sbomcheck.invalid/source-without-version-control/<name>`. The `.invalid` domain
  is reserved and never resolves; the URL says what it is. sbomcheck does not know where a source
  came from and does not guess;
- as revision, the commit id the archive itself records, when it was made by `git archive` (the
  source archives of GitHub and GitLab are). Otherwise ORT reads no revision.

ORT writes both into the SBOM where it would write a checkout's: in CycloneDX the described
component's `bom-ref`, the document's `externalReferences` and the root entry of `dependencies`; and
it uses the revision as the version of projects that declare none, exactly as with a checkout. The
run states this in `report.md` ("Source version control"), in `report.json`
(`run.generator.source_context`) and at the top of `generator.log`. A directory that is under version
control (it or a parent holds `.git`, `.hg`, `.svn` or `.repo`) is analysed in place, unchanged.

**ScanCode.io.** The default pipeline reads package manifests and lockfiles without running a
package manager (81 s on eKuiper). `SBOMCHECK_SCANCODEIO_PIPELINE=scan_codebase` selects the
pipeline that also scans every file for licenses and copyrights (1411 s on the same project).
ScanCode.io 38.2.0 fails on a manifest at the top of the directory it is given, so sbomcheck hands
it a copy that is one level down. ScanCode Toolkit is a different tool and is not used.

### Exit codes and failure handling

| Exit code | Meaning | What is in `--out-dir` |
|---|---|---|
| `0` | The run completed; no finding at or above `--fail-on`. With the default, `warning`: no finding, or notes only | all reports, `status.json` |
| `1` | The run completed; at least one finding at or above `--fail-on`. With the default: a warning or an error | all reports, `status.json` |
| `2` | The run failed: bad usage or input, unsupported SBOM version, generator missing, wrong version or failed, unreadable SBOM, internal error | `status.json`, and `generator.log` if the generator was started. No report |
| `129`, `130`, `143` | Interrupted by SIGHUP, SIGINT, SIGTERM | `status.json` with status `interrupted` |

Up to 0.5.8 the default of `--fail-on` was `error`. Since 0.5.9 a missing minimum element, which is
a warning, makes the exit code 1; `--fail-on error` gives the earlier behaviour. The level of each
rule, the findings and the field results are the same either way. A caller tells a completed run
from a failed one by the exit code (0 or 1 against 2) or by `status` in `status.json`; the example
flow and the evaluation scripts do so.

Removed with 0.5.9, and refused as a usage error (exit code 2): `setup --python-only` (Python is
prepared by the first `check`, `tools` or `--version`), `setup --all-tools` (plain `setup`),
`check --coverage` (the comparison runs whenever the source is at hand; `--no-coverage` turns it
off) and `--tool-version` (now `--version`).

`status.json` is written by every run and says which of these happened, at which step a failed run
stopped, and why; for ORT it names the step (Analyzer or Reporter) and gives the message of the
exception rather than the end of its stack trace. On an interrupt or a timeout the
generator and its child processes are stopped and the unpacked archive is removed. An output
location that would overwrite the input is refused before anything is written.

Runs do not mix: each harness run without `--out-dir` gets its own directory, and a run into an
existing `--out-dir` first removes the files an earlier run wrote there (`report.*`,
`status.json`, `generator.log`, `sbom.*.json`). Other files in that directory are left alone.

No terminal is needed. Without one, a missing `--tool` or `--format` is an error; nothing waits for
input.

## Evaluations

```bash
./pipeline_harness/sbomcheck/run.sh evaluate rules        # rule judgement on labelled samples
./pipeline_harness/sbomcheck/run.sh evaluate generators   # ORT and ScanCode.io on real projects
./pipeline_harness/sbomcheck/run.sh evaluate compare      # the SBOMs of each project compared across generators,
                                                          # versions, formats and inputs
./pipeline_harness/sbomcheck/run.sh evaluate              # Syft, Trivy, cdxgen matrix of 0.3.0
```

`evaluate rules` judges the 126 labelled samples with sbomcheck and, where they can be fetched, with
sbomqs, ntia-conformance-checker, cyclonedx-cli and sbom-utility at fixed versions; set
`SBOMCHECK_PREVIOUS_SRC` to the `src/` directory of an earlier sbomcheck to include the before/after
comparison. `evaluate compare` reads earlier generator runs (by default every `evaluation-*` and
`generators-*` directory under the runs directory) and compares, per project, the SBOMs of two
generators, two versions, two formats or two inputs; a project counts only when both runs produced a
readable SBOM with components, and failed runs are listed with the reason. Repeated runs with the
same generator, version, format, kind of input and source snapshot count as one (the latest that
completed with an SBOM); runs of the same kind of input with different snapshots are not compared.
`evaluate generators` needs `git` and the generators' own needs (ORT resolves through
`pip`, `cargo`, `go`, `npm` and so on when a project uses them). The committed results and what they
do and do not show are in
[`4_analysis_output/sbomcheck/evaluation/`](../../4_analysis_output/sbomcheck/evaluation/README.md).

## What it does not do

- **It checks the document, not the software.** A field counted as present was not compared with
  the source code; its value may still be wrong. The tool does not verify that a listed component is
  really part of the software.
- **It does not measure completeness.** It does not enumerate dependencies, does not recover missing
  ones, and does not say whether the SBOM lists all of them. Outputs of several generators are never
  merged into a reference.
- **It does not look at images, firmware, binaries or running systems.** Generators are run on
  source only.
- **Signatures are not verified cryptographically.** Their presence and structure are checked.
- **No CBOM checks, no AI-BOM checks.** A CycloneDX file with `cryptographic-asset`,
  `machine-learning-model` or `data` components is read as an ordinary SBOM; the report says so in a
  note when such components are present.
- **Other format versions are refused**: CycloneDX before 1.4 or after 1.7, SPDX 2.2, SPDX 3.x.
  XML and tag-value files are not read.
- Automatic generator download covers Linux on x86_64 and arm64 (Syft and Trivy also macOS); only
  Linux x86_64 was tested.

## What was verified

For release 0.5.12, on Ubuntu 24.04.5 LTS, x86_64, Python 3.13.18, on 2026-11-17 to 2026-12-02 (UTC).
0.5.12 judges a document that holds only the described (root) component on that component: up to
0.5.11 its fields were checked and findings were written, and then every component row was shown as
`NO COMPONENTS`. `NO COMPONENTS` now means that there is no component at all. A new note,
`Q-ROOT-ONLY`, says once per document that nothing but the root is listed, and the component count is
written with its two parts (`1 (root: 1, additional: 0)`). Nothing else changed: the command line,
the exit codes, the other rules, the support table and the comparison of two SBOMs are as in 0.5.11.
See [CHANGES_0.5.12_zh.md](CHANGES_0.5.12_zh.md).
0.5.11 corrects two things in the comparison of dependency mechanisms with generator documentation: a
`Cargo.toml` is reported as "without lock" only when no `Cargo.lock` applies to it (its own, or the one
in the root of its workspace), and the table entry of ORT 99.0.0 for `pyproject.toml` is `partial`
(read only beside a `poetry.lock`). See [CHANGES_0.5.11_zh.md](CHANGES_0.5.11_zh.md).
0.5.10 adds ORT 99.0.0 and ScanCode.io 38.2.0 to the documentation support table and a batch script
that compares every evaluation project with the documentation of all five generators. The command
line, the generator runs, the NTIA / CISA checks, the comparison of two SBOMs and the exit codes are
as in 0.5.9; see [CHANGES_0.5.10_zh.md](CHANGES_0.5.10_zh.md) for what an SBOM of ORT or ScanCode.io
checked with `--source` now reports.
0.5.9 changes the command line: `--version`, the default generator version, the two version tables
of `tools`, the help text and the default of `--fail-on`. No rule, level or field result changed.
0.5.7 changes text in `report.md` (the Result column in capitals, the title "Format Issues", the
wording of `Q-DEFAULT-AUTHOR`, two closing paragraphs removed); no rule, condition, count or value
in `report.json` other than that one message changed.
0.5.6 lets `check` take the address of a public GitHub repository and fetch the source itself; no
check, rule or generator adapter changed.
0.5.5 checks the syntax of a CPE identifier: up to 0.5.4 a component whose only identifier was a
malformed CPE (the string `foo`, say) counted as having an identifier.
0.5.4 turns the comparison of the project's dependency mechanisms with the generator's documentation
on by default and writes it into the report; no detection rule, support data or check changed.
0.5.3 changes two readings found wrong in a comparison of 0.5.2 with sbomqs (CISA's Component Producer
is the creating party only, not the supplier; the generation context of an SPDX 2.3 document is read
from the creator comment) and compares `CISA-PRODUCER` with sbomqs on CycloneDX as well.
0.5.1 corrects five faults of the comparison found in the review of 0.5.0. 0.5.2 corrects one more
in the batch run, found in the review of 0.5.1: a run that failed before its generator ran was left
out. Rows marked with a version were run with it.
0.5.0 adds `compare` and `evaluate compare` and changes no check: the example run made with 0.5.0
differs from the one made with 0.4.2 only in dates and version strings. 0.4.2 changed two reference
judgements and nothing in the generators or the setup. The rows say which checks were run with
0.5.0, which with 0.4.2 and which stand as run with 0.4.1:

| What | Result |
|---|---|
| Unit tests (0.5.12) | 840 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18: the 816 of 0.5.11 and 24 in `tests/test_root_only.py`; 20 of the 24 fail on 0.5.11. Two older tests keep their assertions and now use a document without `metadata.component`, because their sample was "empty" only under the old reading |
| The 126 labelled samples, 0.5.11 and 0.5.12 (`eval/run_rule_cases.py --previous`) | 186 of 186 violations reported, no false report, 700 of 700 labelled places, for both versions; no label was changed and no sample was added (none of the 126 is root-only or empty) |
| The 468 SBOMs of the 52-repository corpus (supplied as files; not generated here), 0.5.11 reports against a rerun with 0.5.12 | all 468 hashes match and all runs completed with exit 1, as before. 385 documents with other components: every field result, detail and finding identical. 83 root-only documents: component rows reclassified from `no components` to the root's own results, one `Q-ROOT-ONLY` note added to each, no finding removed. The six format and consistency error rules flag the same 91 documents |
| Unit tests (0.5.11) | 816 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18: the 791 of 0.5.10 and 25 for the two corrections; 22 of the 25 fail on 0.5.10 |
| `eval/run_mechanism_docs.py` with 0.5.10 and with 0.5.11 | 138 rows became 132: the six `rust_cargo_toml` rows of openleadr-rs are gone, its `Cargo.lock` rows remain; the 120 rows of the six LF Edge projects are identical |
| The 62 stored SBOMs checked with `--source` by 0.5.10 and by 0.5.11 | 56 reports identical; the 6 of openleadr-rs (ORT 4, ScanCode.io 2) lose the `Cargo.toml without lock` row, and the 4 of ORT with it one note (`SBC002`) |
| Unit tests (0.5.10) | 791 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18: the 740 of 0.5.9 and 51 for the two new table entries |
| `eval/run_mechanism_docs.py` on the seven projects of the manifest (0.5.10; superseded by the run of 0.5.11 above) | 138 rows for six generator versions; the 92 rows of Syft, Trivy and cdxgen are identical with the table of 0.5.9 and with the table of 0.5.10 ([results](../../4_analysis_output/sbomcheck/evaluation/mechanism_docs/README.md)) |
| The 62 stored SBOMs checked with `--source` by 0.5.9 and by 0.5.10 | Syft, Trivy, cdxgen (36): 32 reports identical, 4 differ only in the list of generators that declare `setup.py`, which now names ORT and ScanCode.io. ORT and ScanCode.io (26): the comparison with documentation changes from "not compared" to evaluated; every other part of the reports is identical |
| Unit tests (0.5.9) | 740 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18 (0.5.9): the 645 of 0.5.5, 43 for a repository address as input, which use a local Git repository in place of github.com, 10 for the report text of 0.5.7, 13 for the version table of 0.5.8 and 29 more for the command line of 0.5.9 (default version, `--version`, removed options, `setup`, the help of `run.sh`, the default threshold).
| A cache that holds Syft 1.57.1 only; `run.sh check <demo source> --tool syft --format spdx`, then the same with `--version 1.57.1`, then `run.sh tools` (0.5.9) | the first run downloaded and ran Syft 1.57.2, and `report.json` and `status.json` record 1.57.2; the second ran 1.57.1 from the cache; `tools` then lists `1.57.2, 1.57.1` as downloaded |
| `run.sh setup`; `run.sh setup --tools syft,trivy`; `run.sh setup --tools syft --version 1.56.0` (0.5.9) | prepared Syft 1.57.2, Trivy 0.76.2, cdxgen 13.8.0, ORT 99.2.0 and ScanCode.io 38.3.2; Syft 1.57.2 and Trivy 0.76.2; Syft 1.56.0. cdxgen with a Node.js 24 that was on `PATH`: nodejs.org could not be reached from the test machine, so the download of sbomcheck's own Node.js was not run for 0.5.9 (NOT VERIFIED) |
| The default versions of cdxgen, ORT and ScanCode.io through `run.sh check` without `--version` (0.5.9) | completed: 13.8.0, 99.2.0, 38.3.2 |
| `samples/sboms/nanomq.syft.spdx.json` checked twice, without `--fail-on` and with `--fail-on error` (0.5.9) | 0 errors, 9 warnings, 4 notes both times; exit code 1 and 0; the four report files both times; findings, field results and `report.md` the same apart from the time of the check |
| `setup --python-only`, `setup --all-tools`, `setup --version 1.56.0`, `setup --tools syft,trivy --version 1.56.0`, `check --coverage`, `--tool-version` (0.5.9) | exit code 2 each, with a message that says what to use; the `setup` forms before a virtual environment or a cache directory exists |
| `run.sh` without arguments (the example flow) and the rule evaluation, under the new default threshold (0.5.9) | the flow ends with 0 and reports three runs as "report written; the check found warnings or errors"; the rule evaluation gives the figures of 0.5.5 (186 of 186, 700 of 700 places, 31 of 31 cross-format) |
| The 43 generator versions that `run.sh tools` lists (Syft 14, Trivy 10, cdxgen 10, ORT 5, ScanCode.io 4), each through `run.sh check` on the demo source tree in every format the generator offers (0.5.8) | every run completed and wrote its report, with the version that was asked for: 76 runs. ScanCode.io 38.1.0, 38.0.0 and 37.2.0 were tried as well, produced no SBOM, and are not listed | Run against the source of 0.5.4, 43 of the 645 fail: the tests and samples of the CPE check |
| `run.sh check https://github.com/lf-edge/ekuiper --tool syft --tool-version 1.57.1 --format cyclonedx --out-dir ~/results/ekuiper-syft`, against github.com (0.5.6) | completed, exit code 0: commit `6a59e248660d4e7c65afc215706bce9d49788f40` recorded, the one `git ls-remote` gave for `HEAD` at that time; 511 components; temporary directory removed |
| The same with `https://github.com/DaveGamble/cJSON`, which the evaluation's `manifest.tsv` does not list: Syft 1.57.1 as CycloneDX, and Trivy 0.76.2 as SPDX with the address written `.../cJSON.git/` (0.5.6) | both completed, exit code 0, commit `6d9f2443ab071f86e5d9b43025a40929ec41c46c` |
| An address of a repository that does not exist, against github.com; five addresses that are not supported (0.5.6) | exit code 2 each; `status.json` names the step (`source-download`, `input`) and the reason; no report written; temporary directory removed |
| An SBOM, an SBOM with `--source`, a source directory and a source archive, with 0.5.5 and with 0.5.6 | same results; the reports differ in dates, run times, output paths and the generated SBOM's own serial number and timestamp |
| One SBOM written by Syft 1.57.1 as SPDX for the demo source tree, checked with 0.5.6 and with 0.5.7 | `report.json` differs in the message of `Q-DEFAULT-AUTHOR`, the version and the date, and in nothing else: 12 warnings and 4 notes in both; `report.md` differs in the five places changed |
| The 126 labelled samples and the 62 real SBOMs, `report.json` and exit code with 0.5.6 and with 0.5.7 | 164 of the 188 files the same apart from version and date; the other 24 have a `Q-DEFAULT-AUTHOR` finding and differ in its message only |
| `evaluate rules` on the 126 labelled samples, with 0.5.4, 0.5.2, 0.4.1, 0.4.0, 0.3.0+local.2 and the four external checkers (0.5.5) | 186 of 186 labelled violations reported, none falsely; 0.5.4 misses 10 (five samples with a malformed CPE as the only identifier, on two rules). sbomqs 2.1.3 reports four of the five samples. Against its `compliance --cisa-2026`: 1910 CISA pairs on 119 samples, sbomcheck 85 / 0 / 0, sbomqs 64 / 1 / 21 (TP / FP / FN) |
| The 62 real SBOMs, identifiers with 0.5.4 and with 0.5.5 | 2,646 CPE identifiers, all well-formed under the new check; no identifier result changed |
| Unit tests of 0.5.3 | 578 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18 (0.5.3). Run against the source of 0.5.2, 70 of them fail: the new and changed tests of the two readings and the samples that state them |
| `evaluate rules` on the then 117 labelled samples, with 0.5.2, 0.4.1, 0.4.0, 0.3.0+local.2 and the four external checkers (0.5.3) | 176 of 176 labelled violations reported, none falsely; 0.5.2 misses 6 (the two readings). Against sbomqs 2.1.3 `compliance --cisa-2026`: 1767 CISA pairs on 110 samples, sbomcheck 80 / 0 / 0, sbomqs 60 / 1 / 20 (TP / FP / FN). With the 110 samples and labels of 0.5.2, removing the exclusion alone restores 56 pairs (1557 to 1613) |
| Unit tests of 0.5.2 | 545 passed on each of Python 3.9.25, 3.11.18, 3.12.3 and 3.13.18 (0.5.2); the 11 added for the five faults, run against 0.5.0, fail 9 times; the one built on the real failure record of the review of 0.5.1 fails against 0.5.1 |
| Two projects, syft and trivy on each, one trivy run failing at `generator-setup` (not installed, downloads disabled), then `evaluate compare` (0.5.2) | 4 runs found; 1 project counted (S = 0.75), 1 not counted, with the step and the error |
| `evaluate compare` on the 62 real SBOMs (recomputed with 0.5.1) | 123 project pairs, 92 counted, 31 not counted with the reason; one generator writing CycloneDX and SPDX gives S = 1 for syft (6 projects) and trivy (2), so reading both formats into one model loses nothing on these documents |
| The two reference misjudgements found by the independent review of 0.4.1 (a dependency whose target is the `bom-ref` of a license or of a supplier organization; a tool component left out of the uniqueness comparison) | the review's four documents through the command line: the two dependency documents and the duplicate each end with exit code 1 and one error (`C-DANGLING-DEP` at `/dependencies/0/dependsOn/0`; `C-DUP-REF` at both declaring places), `nested-service-valid.json` with exit code 0 and no error. Each misjudgement is reproduced with 0.4.1 on a labelled sample and judged as labelled by 0.4.2 |
| The 62 real SBOMs of the evaluation, checked with 0.4.2 and with 0.4.1 | 939 of 951 (SBOM, rule) verdicts identical; the 12 others are the new warning `C-RESTATED-REF` on the 12 cdxgen documents. No error was added or removed, no exit code changed |
| The three checker defects found by the independent review of 0.4.0 (an invalid signature behind 501 schema errors, a reference to a nested service, the described component left out of the package URL and hash checks) | the review's three samples give the results its `expected.json` states; each defect is reproduced with 0.4.0 on a labelled sample and judged as labelled by 0.4.1 and by 0.4.2 |
| ORT on the Fledge source archive of the review (SHA-256 `e4a1b804…edea6cf`), on that archive unpacked into a plain directory, and on the git checkout; CycloneDX and SPDX each | run with 0.4.1, not repeated: all six completed, an SBOM was generated and checked. Exit code 1, because ORT's own SBOM holds a reference no component declares, which the checker reports |
| ORT from archive against ORT from checkout, four projects, both formats | run with 0.4.1, not repeated: the same components (name, version, package URL) in all eight comparisons |
| The misjudgements reported against 0.3.0+local.2 | each reproduced with that version on a labelled sample and judged as labelled by 0.4.2; the legal boundary samples are not flagged |
| `run.sh` example flow (two existing SBOMs, one source archive with Syft 1.57.1) | three runs completed with 0.5.4; the committed example is that of 0.5.4 (0.5.5 changes nothing in it but the version string) |
| All 30 sample SBOMs through `run.sh check` | all completed with 0.4.2 |
| `run.sh setup --tools ort,scancodeio` into an empty cache | run with 0.4.1, not repeated: ORT 99.0.0, Temurin JRE 25.0.5, python-inspector 0.15.2 and ScanCode.io 38.2.0 downloaded, verified and reported ready in 57 s; a second call reused them in 3 s. Both generators then ran from that cache through `run.sh check`, CycloneDX and SPDX each, on a copy of the sample source tree outside any repository; the copy was not written to |
| ORT and ScanCode.io through `sbomcheck check`, CycloneDX and SPDX each, on four real projects (Python, Rust; Go and JavaScript manifests present) | run with 0.4.1, the generators not run again: 26 runs completed; every SBOM was recognised with the format version the table records and checked. The 26 SBOMs were checked again with 0.4.2, with the same verdicts |
| C projects without a package manifest | recorded as *not applicable* for ORT and ScanCode.io, not as failures |
| ORT with an empty cache and `--no-download`; ScanCode.io with `SBOMCHECK_SCANCODEIO_PYTHON` naming a Python 3.11; ScanCode.io and ORT with a time limit of 3 s; `--tool cdxgen --format spdx` | run with 0.4.1, not repeated: exit 2 with the reason and the step in `status.json`; no report and no SBOM left behind; no generator process and no work directory left after the time limit |
| ScanCode.io set up when no Python 3.12 to 3.14 is found (simulated by hiding the interpreters from the search; run with 0.4.0, code unchanged) | `uv` from `PATH` created the environment with Python 3.13; ScanCode.io 38.2.0 reported ready |
| `run.sh evaluate rules` | completed through the harness with 0.4.2 |
| `run.sh evaluate generators` | completed through the harness with 0.4.1; not repeated |
| The delivered package unpacked into a new path with a space | environment built, tests passed, offline example flow completed, the review's four documents judged as above |

Verified by the user on WSL Ubuntu 20.04, reported 2026-11-17, not repeated here. With release
0.4.0: `run.sh setup` prepared all five generators and a second call reused them; the labelled-sample
results and the external baselines were reproduced; ORT and ScanCode.io produced both formats for
Python and JavaScript sources. With release 0.4.1: both patches reproduce the delivered tree; the
unified setup of the five generators; 489 tests; the three counter-examples of the first review; ORT
on the Fledge archive and on a plain directory, both formats; the rule evaluation figures. That
review also found the two reference misjudgements that 0.4.2 corrects.

Carried over from release 0.3.0 and 0.3.0+local.2, covered by their unit tests, not run again as
end-to-end scenarios: the bad-input and signal-handling scenarios, concurrent first runs,
input/output collision protection.

Not verified:

- `run.sh setup` for **all five** generators in one call, on this machine: it cannot reach
  `nodejs.org`, so the private Node.js for cdxgen could not be downloaded here. The user's run on WSL
  covers it for 0.4.0 and 0.4.1; the setup code is unchanged in 0.4.2.
- ORT on directories managed by Mercurial, Subversion or Git-Repo. They are recognised as being
  under version control by their marker directory and passed to ORT unchanged; none was run.
- A download of the Fledge archive from `codeload.github.com`, which this machine cannot reach. A
  file with the same SHA-256 was built from the checkout with `git archive` and `gzip -n -6`.
- ORT resolving **Go** modules and **npm** projects. On eKuiper the Go module proxy was not reachable
  from this machine, and Fledge's only `package.json` has no lockfile; ORT recorded both as issues.
  ORT's Python (pip) and Rust (Cargo) analysis ran for real.
- ScanCode.io's container image, ORT in a container, Docker in general: there is no Docker daemon on
  this machine. The files in `3_security_analysis/sbomcheck/ci/` remain unverified.
- `uv` downloading a Python interpreter on a machine that has none in the range 3.12 to 3.14 (here
  it found one on the machine), and installing `uv` itself from PyPI.
- WSL, macOS, architectures other than x86_64, the interactive questions on a real terminal.
- The download checksum-mismatch paths are covered by unit tests with simulated downloads, not
  against a real corrupted release. The ORT project publishes no checksum for its release archive;
  the SHA-256 recorded in `provision.py` is that of the file downloaded on 2026-11-17.

## Integration basis

Laid out according to the README files of this repository at commit
`54fa4b15fe01bbf7cb01defb0484ee8b1db702a3` (2026-08-31), with
[`pipeline_harness/jbomaudit/`](../jbomaudit/README.md) as the model. That README defines no plugin
interface and no shared output format; sbomcheck follows the stage layout, the naming, and the
requirement of a runnable entry point, and only adds files under directories named `sbomcheck`.
This is a local adaptation. It has not been submitted to or merged into the SafeIoT repository.

## License

MIT, see `3_security_analysis/sbomcheck/LICENSE`.
