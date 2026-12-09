# sbomcheck — Preprocess

Preprocessing turns the input into a parsed SBOM in one common shape. The code lives with the
analysis in [`3_security_analysis/sbomcheck/`](../../3_security_analysis/sbomcheck/README.md) and
runs as the first half of `sbomcheck check`; there is one copy of it.

| Step | Module | Consumes | Produces |
|---|---|---|---|
| Choose the path, identify the input | `src/sbomcheck/intake.py` | the input path | `sbom`, `archive` or `directory`; SHA-256 and size of a file, or a digest of a directory tree |
| Unpack (archives only) | `src/sbomcheck/intake.py` | `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz` | a temporary source tree, removed after the run |
| Obtain and run the generator (software only) | `src/sbomcheck/generators.py` | source tree; the user's tool, version, format | `sbom.<tool>-<version>.<cdx\|spdx>.json`, `generator.log` |
| Parse | `src/sbomcheck/sbom_load.py` | CycloneDX 1.4 to 1.7 JSON or SPDX 2.3 JSON | one model for both formats that keeps what the document declares: every value with its JSON Pointer, relationship types and directions, identity roles, special values |

An existing SBOM skips the two middle steps.

**Unpacking** treats the archive as untrusted: members whose path would leave the target directory,
links, and device files are skipped and counted; extraction stops at 400,000 files or 8 GiB. If the
archive was made by `git archive` (GitHub and GitLab source archives are), the commit id it records
is read and kept in `report.json` (`run.extraction.recorded_commit`).

**The generator** is the one the user names, at the version the user names; no other one is
prepared, and a missing version is never replaced by a different one. Five are supported, all on a
source directory or source archive only:

| `--tool` | How it is obtained | What runs |
|---|---|---|
| `syft`, `trivy` | GitHub release, verified against the release checksum file | one command; reads manifests and lockfiles |
| `cdxgen` | npm, `--ignore-scripts`; its declared Node.js range is checked first | one command in pre-build mode |
| `ort` | release archive (SHA-256 recorded in `provision.py`), a private Temurin JRE 25, `python-inspector` in its own virtual environment | ORT Analyzer, then ORT Reporter; no other ORT stage. A source without version control is analysed as a copy with a placeholder Git context, which the report states |
| `scancodeio` | PyPI, into its own virtual environment (Python 3.12 to 3.14) | one `run` of a source pipeline; the SBOM is its standard output |

What each takes, writes and needs is one table, `generators.GENERATORS`
([`docs/generators.md`](../../3_security_analysis/sbomcheck/docs/generators.md), `sbomcheck tools`).
A combination whose output the checker does not read (cdxgen with SPDX: it writes SPDX 3.0.1) is
refused before anything runs. The exact commands, the binary's source and hash, the environment
and, for ORT, the issues its Analyzer recorded are written to `report.json` and `generator.log`.

No dependency of the analysed project is installed and nothing is built. ORT's Analyzer does ask
the project's package managers to resolve dependencies and may download package metadata; it
does not execute `setup.py` files.

**Parsing** refuses a document whose format version is outside the supported set instead of
reading it with another version's mapping; SPDX 3.x is never read as SPDX 2.x. It does not
normalise meaning away:

- A component is located by its JSON Pointer. The reference it declares (`bom-ref`, `SPDXID`) is
  kept separately and may be absent; two components without one never share a reference.
- Relationships keep their type and direction: CycloneDX `dependsOn` and `provides`; SPDX
  `DEPENDS_ON`, `DEV_DEPENDENCY_OF`, `BUILD_TOOL_OF`, `CONTAINS` and the others of clause 11.1, each
  classed as dependency, containment, tooling, description, derivation or other. Nothing is
  inferred that the document does not declare.
- `NONE` and `NOASSERTION` are kept as what they are in the field they stand in: "there is none",
  "nothing is asserted", never a reference to an element.
- Supplier, manufacturer, publisher, author and originator stay separate roles, on components and
  on the document.
- A value of the wrong JSON type is recorded with its pointer and the check goes on.

The command that runs this stage together with the rest is in
[`pipeline_harness/sbomcheck/`](../../pipeline_harness/sbomcheck/README.md).
