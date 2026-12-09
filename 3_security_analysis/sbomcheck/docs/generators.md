# Generators

`sbomcheck check <source> --tool <generator> --format <cyclonedx|spdx>` runs one of these on a source directory or a source archive and checks the SBOM it writes. No generator is given an image, firmware, a binary or a running system. This table is `generators.GENERATORS`; `sbomcheck tools` prints it.

| Generator | `--tool` | Default version | Input | How it analyses | Runs on |
|---|---|---|---|---|---|
| Syft | `syft` | 1.57.2 | source directory or source archive | reads package manifests and lockfiles in the tree; runs no package manager | none (one binary) |
| Trivy | `trivy` | 0.76.2 | source directory or source archive | reads lockfiles in the tree (trivy fs --offline-scan); runs no package manager | none (one binary) |
| cdxgen | `cdxgen` | 13.8.0 | source directory or source archive | reads manifests, lockfiles and build files (--no-install-deps --lifecycle pre-build); runs no package manager | Node.js in the range the cdxgen package declares (13.8.0: >=24); npm to install it |
| OSS Review Toolkit (ORT) | `ort` | 99.2.0 | source directory or source archive | ORT Analyzer, then ORT Reporter; no other ORT stage. The Analyzer queries the project's package managers to resolve dependencies and may download package metadata and packages; nothing is built, and setup.py files are not executed. The Reporter takes license texts from ORT's bundled SPDX set only. ORT relates every project to the version-control state of the analysed directory; a source without version control is analysed as a copy with a placeholder Git context (a remote URL under sbomcheck.invalid, and as revision the commit id the input archive records, if any), which the report states | Java 25 or newer (a Temurin 25 JRE is fetched); python-inspector for Python projects (fetched); for other ecosystems the project's own package manager on PATH (go, npm, cargo, ...) |
| ScanCode.io | `scancodeio` | 38.3.2 | source directory or source archive | one-shot `run` command with the pipeline inspect_packages:StaticResolver (set SBOMCHECK_SCANCODEIO_PIPELINE=scan_codebase for the full scan, which also scans every file for licenses and takes much longer); reads manifests and lockfiles; runs no package manager | Python 3.12 to 3.14 for its own virtual environment (one on this machine, else fetched with uv); about 1 GB of disk |

| Generator | `--format` | Writes | Read by the checker | Arguments |
|---|---|---|---|---|
| `syft` | `cyclonedx` | CycloneDX 1.7 JSON | yes | `-o cyclonedx-json=<file>` |
| `syft` | `spdx` | SPDX 2.3 JSON | yes | `-o spdx-json=<file>` |
| `trivy` | `cyclonedx` | CycloneDX 1.7 JSON | yes | `--format cyclonedx` |
| `trivy` | `spdx` | SPDX 2.3 JSON | yes | `--format spdx-json` |
| `cdxgen` | `cyclonedx` | CycloneDX 1.7 JSON | yes | `-o <file>` |
| `cdxgen` | `spdx` | SPDX 3.0.1 JSON-LD | no: cdxgen writes SPDX 3.0.1 only; this checker reads SPDX 2.3 and does not read SPDX 3.x as if it were 2.x | not run |
| `ort` | `cyclonedx` | CycloneDX 1.6 JSON | yes | `report -f CycloneDX -O CycloneDX=output.file.formats=json` |
| `ort` | `spdx` | SPDX 2.3 JSON | yes | `report -f SpdxDocument -O SpdxDocument=output.file.formats=json -O SpdxDocument=spdxVersion=SPDX-2.3 (ORT's default is SPDX 2.2, which this checker does not read)` |
| `scancodeio` | `cyclonedx` | CycloneDX 1.6 JSON | yes | `--format cyclonedx` |
| `scancodeio` | `spdx` | SPDX 2.3 JSON | yes | `--format spdx` |

| Generator | Installed from |
|---|---|
| `syft` | GitHub release of anchore/syft, verified against the release checksum file |
| `trivy` | GitHub release of aquasecurity/trivy, verified against the release checksum file |
| `cdxgen` | npm registry, installed with --ignore-scripts |
| `ort` | GitHub release of oss-review-toolkit/ort; the project publishes no checksum, so the default version (and 99.0.0) is compared with a SHA-256 recorded in sbomcheck |
| `scancodeio` | PyPI package scancodeio, at the exact version |

## Versions

The versions of each generator that sbomcheck was run with, newest first; `sbomcheck tools` lists them. Each one was given to `check --version` on a source directory, for every format in the table, and the run completed. The default version is the newest of them: `check` and `setup` use it when --version is not given, and fetch it when it is not on the machine. Another published version can be given as well: it is fetched the same way, and it was not run with sbomcheck. The format a generator writes depends on its version; the columns say what each version wrote.

| Generator | Version | CycloneDX written | SPDX written |
|---|---|---|---|
| `syft` | 1.57.2 (default) | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.57.1 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.56.0 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.55.0 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.54.1 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.52.0 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.50.0 | CycloneDX 1.7 | SPDX 2.3 |
| `syft` | 1.45.1 | CycloneDX 1.6 | SPDX 2.3 |
| `syft` | 1.40.1 | CycloneDX 1.6 | SPDX 2.3 |
| `syft` | 1.30.0 | CycloneDX 1.6 | SPDX 2.3 |
| `syft` | 1.20.0 | CycloneDX 1.6 | SPDX 2.3 |
| `syft` | 1.10.0 | CycloneDX 1.6 | SPDX 2.3 |
| `syft` | 1.0.1 | CycloneDX 1.5 | SPDX 2.3 |
| `syft` | 1.0.0 | CycloneDX 1.5 | SPDX 2.3 |
| `trivy` | 0.76.2 (default) | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.76.1 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.76.0 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.75.0 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.74.0 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.73.0 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.72.0 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.71.2 | CycloneDX 1.7 | SPDX 2.3 |
| `trivy` | 0.70.0 | CycloneDX 1.6 | SPDX 2.3 |
| `trivy` | 0.69.3 | CycloneDX 1.6 | SPDX 2.3 |
| `cdxgen` | 13.8.0 (default) | CycloneDX 1.7 | - |
| `cdxgen` | 13.7.0 | CycloneDX 1.7 | - |
| `cdxgen` | 13.6.0 | CycloneDX 1.7 | - |
| `cdxgen` | 13.5.0 | CycloneDX 1.7 | - |
| `cdxgen` | 13.4.0 | CycloneDX 1.7 | - |
| `cdxgen` | 13.0.0 | CycloneDX 1.7 | - |
| `cdxgen` | 12.9.3 | CycloneDX 1.7 | - |
| `cdxgen` | 12.8.6 | CycloneDX 1.7 | - |
| `cdxgen` | 12.0.0 | CycloneDX 1.6 | - |
| `cdxgen` | 11.11.0 | CycloneDX 1.6 | - |
| `ort` | 99.2.0 (default) | CycloneDX 1.6 | SPDX 2.3 |
| `ort` | 99.1.0 | CycloneDX 1.6 | SPDX 2.3 |
| `ort` | 99.0.0 | CycloneDX 1.6 | SPDX 2.3 |
| `ort` | 98.0.0 | CycloneDX 1.6 | SPDX 2.3 |
| `ort` | 97.3.0 | CycloneDX 1.6 | SPDX 2.3 |
| `scancodeio` | 38.3.2 (default) | CycloneDX 1.6 | SPDX 2.3 |
| `scancodeio` | 38.3.1 | CycloneDX 1.6 | SPDX 2.3 |
| `scancodeio` | 38.3.0 | CycloneDX 1.6 | SPDX 2.3 |
| `scancodeio` | 38.2.0 | CycloneDX 1.6 | SPDX 2.3 |

The checker reads CycloneDX 1.4, 1.5, 1.6, 1.7 and SPDX 2.3 JSON. A document in another version is refused; it is never read with another version's field mapping.
