# SBOMCheck — Pipeline Harness

**SBOMCheck** checks an SBOM against the minimum elements of **NTIA 2021** and **CISA 2026**. It checks whether required information is present, whether field values are valid for the declared format, and whether identifiers and references are consistent within the document. Findings point to the relevant locations in the original SBOM.

SBOMCheck accepts an existing **CycloneDX 1.4–1.7 JSON** or **SPDX 2.3 JSON** document. It also accepts a source directory, a source archive, or a public GitHub repository. For source input, it runs the selected generator and checks the resulting SBOM. Supported generators are **Syft, Trivy, cdxgen, ORT, and ScanCode.io**.

## 1. Quick Start

On Linux with Git and Python 3.9 or later, clone the repository and check the included NanoMQ SBOM. This example uses an existing SPDX document, so you can try the checker without installing a generator.

```bash
git clone https://github.com/boyridingpig/SBOMCheck.git
cd SBOMCheck

./pipeline_harness/sbomcheck/run.sh check \
  1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json \
  --out-dir results/nanomq
```

The first run creates a Python virtual environment and installs the checker’s dependencies. The NanoMQ sample produces warnings, so the command exits with code `1` after writing the reports. To read the findings:

```bash
less results/nanomq/report.md
```

To check your own SBOM, replace the sample path with the path to your JSON file. To start from source code or a GitHub URL, see [4.1. Your own input](#41-your-own-input). All command examples below assume you are in the repository root.

## 2. Flow

| Stage | What happens |
|---|---|
| [1 — Analysis object](../../1_analysis_object/sbomcheck/README.md) | Provides sample SBOMs, a small source project, labelled rule cases, and a manifest and fetch script for the evaluation projects. Users can also supply their own input. |
| [2 — Preprocess](../../2_preprocess/sbomcheck/README.md) | For source input, prepares the source tree and runs the selected generator. For every input, parses the SBOM and records where its fields were read. |
| [3 — Security analysis](../../3_security_analysis/sbomcheck/README.md) | Checks minimum elements, format constraints, and internal consistency. When the source tree is available, also compares its package inclusion mechanisms with the generator’s documented support. |
| [4 — Analysis output](../../4_analysis_output/sbomcheck/README.md) | Writes `report.md`, `report.json`, `report.sarif`, and `status.json`. Source-input runs also save the generated SBOM and `generator.log`. |

```text
Source directory, archive, or GitHub URL ──► generator ──► SBOM ──┐
                                                                 ├──► parse ──► check ──► reports
Existing SBOM (.json) ───────────────────────────────────────────┘
```

Stages 2 and 3 run in one invocation of `sbomcheck`. The implementation lives in [`3_security_analysis/sbomcheck/`](../../3_security_analysis/sbomcheck/).

## 3. Prerequisites

- Linux, Bash, GNU `tar`, and `gzip`.
- Python 3.9 or newer with the `venv` module. On Debian or Ubuntu, the package is `python3-venv`.
- Git for cloning the repository, checking a GitHub project by URL, or fetching evaluation projects.
- Network access on the first run to install Python dependencies and, for source input, download the selected generator if needed.

`run.sh` creates a Python virtual environment under `3_security_analysis/sbomcheck/.venv` and stores downloaded generators in `~/.cache/sbomcheck/tools`.

### 3.1. Generators and their versions

You can run a check without a separate setup step. Checking an existing SBOM requires only the Python environment. For source input, `run.sh check` prepares the generator you select.

```bash
# Show the default, downloaded, and supported generator versions
./pipeline_harness/sbomcheck/run.sh tools

# Prepare all five generators ahead of time
./pipeline_harness/sbomcheck/run.sh setup

# Prepare only the named generators
./pipeline_harness/sbomcheck/run.sh setup --tools syft,trivy

# Prepare a specific version of one generator
./pipeline_harness/sbomcheck/run.sh setup --tools syft --version 1.56.0
```

`run.sh tools` prints two tables. The first shows each generator’s **default** version and the versions already **downloaded** on the current machine. The second lists the other **supported versions** that have been run with SBOMCheck.

If you omit `--version`, `check` uses the default shown by `tools`. For a reproducible run, specify the generator version explicitly. Use `--no-download` when the selected generator must already be available locally.

## 4. Running

To run the bundled examples:

```bash
./pipeline_harness/sbomcheck/run.sh
```

With no arguments, the harness runs three labelled examples and prints the location of each report.

| Run | Input | What it shows |
|---|---|---|
| `01-sbom-cyclonedx` | `nanomq.cdxgen13.cdx.json` | Checks an existing CycloneDX SBOM. |
| `02-sbom-spdx` | `nanomq.syft.spdx.json` | Checks an existing SPDX SBOM. |
| `03-source-archive` | `demo-iot-gateway`, packed as a `.tar.gz` archive | Runs Syft on the source and checks the generated CycloneDX SBOM. |

The third example downloads Syft on first use. To run just the two bundled SBOM checks, use `./pipeline_harness/sbomcheck/run.sh demo --offline` after the Python environment is ready.

### 4.1. Your own input

```bash
# Check an existing SBOM
./pipeline_harness/sbomcheck/run.sh check /path/to/sbom.json \
  --out-dir results/my-check

# Generate an SPDX SBOM from a local source directory and check it
./pipeline_harness/sbomcheck/run.sh check /path/to/project \
  --tool trivy --format spdx

# Generate a CycloneDX SBOM from a source archive with a specific generator version
./pipeline_harness/sbomcheck/run.sh check /path/to/project.tar.gz \
  --tool syft --version 1.56.0 --format cyclonedx

# Fetch a public GitHub repository, generate an SBOM, and check it
./pipeline_harness/sbomcheck/run.sh check https://github.com/lf-edge/ekuiper \
  --tool syft --format spdx --out-dir results/ekuiper
```

For a GitHub URL, the harness clones the repository’s default branch into a temporary directory. You can supply the URL directly without adding the project to the evaluation manifest. `report.json` records the repository URL and the commit that was checked out.

`--out-dir` is optional. If omitted, the harness creates a new directory under `4_analysis_output/sbomcheck/runs/` and prints its path. Open `report.md` for the human-readable results.

### 4.2. Package inclusion mechanisms

When source is available, SBOMCheck identifies how the project introduces dependencies and compares the observed mechanisms with the selected generator’s documentation. For example, the report can identify a CMake `find_package()` call in the source and show whether the generator documents support for that mechanism.

This comparison runs by default for source input. To include it when checking an existing SBOM, provide the corresponding source tree:

```bash
./pipeline_harness/sbomcheck/run.sh check /path/to/sbom.json \
  --source /path/to/project
```

The report presents this comparison separately from the NTIA and CISA results. A `not-declared` entry means the generator documentation does not declare support for the observed mechanism. Use `--no-coverage` to skip the comparison.

### 4.3. Check options

| Option | Meaning |
|---|---|
| `--tool` | Generator for source input: `syft`, `trivy`, `cdxgen`, `ort`, or `scancodeio`. |
| `--version` | Version of the selected generator. To display SBOMCheck’s own version, use `run.sh --version`. |
| `--format` | Output format for source input: `cyclonedx` or `spdx`. For cdxgen, use `cyclonedx`. Its SPDX output uses SPDX 3, while the checker reads SPDX 2.3 JSON. |
| `--out-dir DIR` | Directory for reports and generated files. |
| `--profile` | `ntia-2021` or `cisa-2026`. Repeatable. Both profiles run by default. |
| `--fail-on` | Lowest finding level that produces exit code `1`. Choose `error`, `warning`, or `note`, or use `never` to disable failure on findings. The default is `warning`. |
| `--source DIR` | Supply the matching source tree when checking an existing SBOM. |
| `--no-coverage` | Skip the comparison with generator documentation. |
| `--support-file FILE` | Use an alternative generator-support mapping. |
| `--no-download` | Require the selected generator to be available locally. |
| `--non-interactive` | Run without prompting. For source input in CI, supply both `--tool` and `--format`. |
| `--quiet` | Print one result line instead of the full terminal summary. |
| `--keep-workdir` | Keep the temporary working directory after the run. |
| `--allow-unsupported-runtime` | Allow cdxgen to run with a Node.js version outside its declared range and record the mismatch. |

For the full command help, run `./pipeline_harness/sbomcheck/run.sh check --help`.

### 4.4. The generator

| Generator | How it processes source |
|---|---|
| Syft | Scans the source directory and writes CycloneDX or SPDX JSON. |
| Trivy | Runs a filesystem scan and writes CycloneDX or SPDX JSON. |
| cdxgen | Runs in pre-build mode with dependency installation disabled and writes CycloneDX JSON. |
| ORT | Runs the Analyzer, then the Reporter to produce a CycloneDX or SPDX document. Analyzer issues are recorded in `generator.log` and `report.json`. |
| ScanCode.io | Runs the `inspect_packages:StaticResolver` pipeline by default and exports the result as CycloneDX or SPDX. |

The [generator reference](../../3_security_analysis/sbomcheck/docs/generators.md) describes the available formats, runtime requirements, and generator-specific behavior.

### 4.5. Exit codes and failure handling

| Exit code | Meaning |
|---|---|
| `0` | The check completed. No finding reached the `--fail-on` threshold. |
| `1` | The check completed and wrote its reports. At least one finding reached the threshold. With the default settings, this means a warning or an error. |
| `2` | The run failed, for example because of an invalid input, an unsupported SBOM format, or a generator failure. |
| `129`, `130`, `143` | The run was interrupted by `SIGHUP`, `SIGINT`, or `SIGTERM`, respectively. |

For a failed analysis run, `status.json` identifies the failed step. If the generator started, `generator.log` contains its output. When reusing an explicit `--out-dir`, the harness replaces the report and generator output files from the previous run.

## 5. Evaluations

| Command | What it does |
|---|---|
| `./pipeline_harness/sbomcheck/run.sh test` | Runs the unit tests. |
| `./pipeline_harness/sbomcheck/run.sh rules` | Lists the check rules, their identifiers, and their basis. |
| `./pipeline_harness/sbomcheck/run.sh evaluate rules` | Runs the labelled rule cases and compares results with external checkers where available. |
| `./pipeline_harness/sbomcheck/run.sh evaluate` | Runs the Syft, Trivy, and cdxgen evaluation on the sample projects. |
| `./pipeline_harness/sbomcheck/run.sh evaluate generators` | Runs ORT and ScanCode.io on the evaluation projects and checks their SBOMs. |

[Evaluation results](../../4_analysis_output/sbomcheck/evaluation/README.md) · [Example reports](../../4_analysis_output/sbomcheck/example_run/) · [Rule definitions](../../3_security_analysis/sbomcheck/docs/rules.md)

## 6. Scope

SBOMCheck evaluates the information recorded in an SBOM. Its source analysis identifies package inclusion mechanisms and their documented coverage. The completeness of the project’s dependency inventory remains outside the scope of the check.

Generator runs operate on source code. Signature checks cover the presence and structure of signature data. Images, firmware binaries, running systems, cryptographic signature verification, and dedicated CBOM or AI-BOM checks are outside the scope of this integration.

## 7. Integration basis

This integration follows the four-stage layout of the SafeIoT supply-chain pipeline. Its runnable entry point is `pipeline_harness/sbomcheck/run.sh`, following the repository’s [jbomaudit harness](../jbomaudit/README.md). The checker implementation, inputs, preprocessing notes, and reports are located in the corresponding `sbomcheck/` stage directories.

## 8. License

SBOMCheck is distributed under the [MIT License](../../3_security_analysis/sbomcheck/LICENSE).