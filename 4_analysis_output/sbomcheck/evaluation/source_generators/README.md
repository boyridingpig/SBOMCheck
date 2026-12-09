# ORT and ScanCode.io on real projects

Run of 2026-11-17 through `sbomcheck check`, sbomcheck 0.4.1, Ubuntu 24.04.5, x86_64. ORT 99.0.0 on
Temurin JRE 25.0.5 with python-inspector 0.15.2; ScanCode.io 38.2.0 on Python 3.13.18, pipeline
`inspect_packages:StaticResolver`. Tools on the machine that ORT's Analyzer calls: pip, cargo 1.97.0,
go 1.24.7, npm 10.9.9.

```bash
./pipeline_harness/sbomcheck/run.sh evaluate generators              # every project of the manifest
./pipeline_harness/sbomcheck/run.sh evaluate generators openleadr-rs # one
```

**These runs were made with sbomcheck 0.4.1 and were not repeated for 0.4.2**, which changes two
reference judgements of the checker and nothing in how generators are run. The reports in this
directory are those of 0.4.1. The 26 SBOMs of these runs were checked again with 0.4.2
([`../real_cases/`](../real_cases/README.md)): every verdict is the same; the new warning
`C-RESTATED-REF` does not occur in ORT's or ScanCode.io's output.

**This shows that the two generators are integrated and that their output is read and checked. It
does not rate the checker**, and component counts are facts about the generated SBOMs, not about
their completeness. The checker's rule judgement is evaluated in [`../rules/`](../rules/README.md).

## What was run

Seven projects (`1_analysis_object/sbomcheck/manifest.tsv`). ORT on the git checkout and on the source
archive of each, ScanCode.io on the source archive, CycloneDX and SPDX each; for fledge also ORT on
the archive unpacked into a plain directory. 44 planned runs.

| Outcome | Runs | Meaning |
|---|---|---|
| completed | 26 | an SBOM was generated, recognised, checked; reports written |
| not applicable | 18 | nanomq, client-sdk-fidoiot and device-sdk-c are C projects without a package manifest of any ecosystem the two generators analyse. Not run; this is not a failure |
| failed | 0 | |

| Project | Manifests in the source | Generator | Input | Version control ORT saw | Format written | Components | Package types in the SBOM | Generator issues | Generator, s | Rest of the run, s |
|---|---|---|---|---|---|---|---|---|---|---|
| fledge | JavaScript, Python | ORT | git checkout | from the checkout | CycloneDX 1.6 | 88 | pypi 76, pip 5, githubaction 4, npm 1, unmanaged 1 | 5 | 72.6 | 4.8 |
|  |  | ORT | git checkout | from the checkout | SPDX 2.3 | 215 | pypi 204 | 5 | 67.4 | 3.4 |
|  |  | ORT | archive | placeholder, revision a20fc6dce1bf | CycloneDX 1.6 | 88 | pypi 76, pip 5, githubaction 4, npm 1, unmanaged 1 | 5 | 72.5 | 4.8 |
|  |  | ORT | archive | placeholder, revision a20fc6dce1bf | SPDX 2.3 | 215 | pypi 204 | 5 | 70.2 | 4.4 |
|  |  | ScanCode.io | archive | – | CycloneDX 1.6 | 3 | npm 1, pypi 1 | 0 | 72.4 | 3.1 |
|  |  | ScanCode.io | archive | – | SPDX 2.3 | 66 | pypi 64, npm 1 | 0 | 51.9 | 3.4 |
|  |  | ORT | plain directory | placeholder, revision none | CycloneDX 1.6 | 88 | pypi 76, pip 5, githubaction 4, npm 1, unmanaged 1 | 5 | 70.5 | 4.0 |
|  |  | ORT | plain directory | placeholder, revision none | SPDX 2.3 | 215 | pypi 204 | 5 | 68.8 | 3.6 |
| ocre-runtime | Python | ORT | git checkout | from the checkout | CycloneDX 1.6 | 12 | githubaction 8, pip 2, unmanaged 1 | 8 | 10.1 | 3.5 |
|  |  | ORT | git checkout | from the checkout | SPDX 2.3 | 11 | none with a package URL | 8 | 10.8 | 3.2 |
|  |  | ORT | archive | placeholder, revision c21cc29faf2e | CycloneDX 1.6 | 12 | githubaction 8, pip 2, unmanaged 1 | 8 | 10.0 | 3.3 |
|  |  | ORT | archive | placeholder, revision c21cc29faf2e | SPDX 2.3 | 11 | none with a package URL | 8 | 10.5 | 3.1 |
|  |  | ScanCode.io | archive | – | CycloneDX 1.6 | 1 | none with a package URL | 0 | 9.1 | 1.4 |
|  |  | ScanCode.io | archive | – | SPDX 2.3 | 1 | none with a package URL | 0 | 9.3 | 1.2 |
| ekuiper | Go, Python | ORT | git checkout | from the checkout | CycloneDX 1.6 | 25 | githubaction 14, gomod 5, pypi 4, pip 1 | 19 | 9.8 | 10.1 |
|  |  | ORT | git checkout | from the checkout | SPDX 2.3 | 30 | pypi 10 | 19 | 9.9 | 3.2 |
|  |  | ORT | archive | placeholder, revision 8cdc96454c7f | CycloneDX 1.6 | 25 | githubaction 14, gomod 5, pypi 4, pip 1 | 19 | 10.1 | 3.8 |
|  |  | ORT | archive | placeholder, revision 8cdc96454c7f | SPDX 2.3 | 30 | pypi 10 | 19 | 9.8 | 4.1 |
|  |  | ScanCode.io | archive | – | CycloneDX 1.6 | 8 | golang 5, deb 1, pypi 1 | 0 | 71.2 | 3.1 |
|  |  | ScanCode.io | archive | – | SPDX 2.3 | 2600 | golang 2582, pypi 16, deb 1 | 0 | 73.7 | 3.2 |
| openleadr-rs | Rust | ORT | git checkout | from the checkout | CycloneDX 1.6 | 389 | cargo 384, githubaction 3, unmanaged 1 | 3 | 18.0 | 5.8 |
|  |  | ORT | git checkout | from the checkout | SPDX 2.3 | 1150 | cargo 1143 | 3 | 9.8 | 3.5 |
|  |  | ORT | archive | placeholder, revision 9502d51cc244 | CycloneDX 1.6 | 389 | cargo 384, githubaction 3, unmanaged 1 | 3 | 9.8 | 5.8 |
|  |  | ORT | archive | placeholder, revision 9502d51cc244 | SPDX 2.3 | 1150 | cargo 1143 | 3 | 9.2 | 3.3 |
|  |  | ScanCode.io | archive | – | CycloneDX 1.6 | 4 | cargo 3 | 0 | 12.5 | 1.2 |
|  |  | ScanCode.io | archive | – | SPDX 2.3 | 540 | cargo 539 | 0 | 12.9 | 1.3 |

"Generator, s" is the time of the generator's own steps. "Rest of the run, s" is everything else in
the same run: input handling, reading the SBOM, checking, writing the reports. The two are kept
apart in `source_generators.csv`, which also holds the commands, the source commits, the findings
and the minimum elements present per run. The report of each run is in `reports/`.

## ORT on a source without version control

In 0.4.0 this failed, and the failure had been recorded as a limit: ORT 99.0.0 stops on a source
without version control when a project's own metadata names a repository (fledge's Python project
does). 0.4.1 gives ORT a copy of such a source with a placeholder Git context; the harness README
describes it. What these runs show:

| Check | Result |
|---|---|
| fledge at `a20fc6dce1bf`, ORT, source archive, CycloneDX and SPDX | both completed |
| the same archive as GitHub serves it (`codeload.github.com/fledge-iot/fledge/tar.gz/a20fc6dc…`, SHA-256 `e4a1b804…edea6cf`, the file of the review), ORT, CycloneDX and SPDX | both completed (below) |
| fledge unpacked into a plain directory, ORT, CycloneDX and SPDX | both completed |
| fledge git checkout, ORT, CycloneDX and SPDX | both completed, as before; the checkout is analysed in place |
| Components (name, version, package URL) from the archive against those from the checkout, all four projects, both formats | identical in all eight comparisons: 87, 11, 24 and 388 components in CycloneDX; 215, 11, 30 and 1150 packages in SPDX |
| What differs between archive and checkout | the repository URL: the placeholder `https://sbomcheck.invalid/source-without-version-control/<name>` where the checkout has the real one. In CycloneDX it stands in the described component's `bom-ref`, the document's `externalReferences` and the root entry of `dependencies` |
| Revision | the archive's own record of its commit (`git archive` writes it) is read and given to ORT; it equals the checkout's commit in all four projects |
| Plain directory (no commit recorded anywhere) | ORT reads no revision. The three fledge projects that take their version from the revision (`apt`, `docs`, `fledge`) have no version; everything else is identical to the checkout |
| Where the run says so | `report.md` row "Source version control", `report.json` `run.generator.source_context`, the first lines of `generator.log` |

The GitHub archive could not be downloaded on this machine (`codeload.github.com` is not reachable
from it). `git archive --format=tar --prefix=fledge-<commit>/ <commit> | gzip -n -6` on the checkout
produces a file with the same SHA-256 as the review's, `e4a1b8041b0fde3e5cb2a1912c09c23abe94bf84457bac2f188b91872edea6cf`;
that file was used.

## What this verifies

| Requirement | Result |
|---|---|
| Unified setup | `run.sh setup --tools ort,scancodeio` prepared ORT with its Java runtime and python-inspector, and ScanCode.io with its virtual environment, into an empty cache, and both then ran from it (harness README, "What was verified"). The runs in this table used a cache prepared by the same code |
| Real generation, both formats, both generators | 26 of 26 applicable runs produced an SBOM |
| Source directory and source archive | ORT: git checkout, plain directory and archive. ScanCode.io: archive here; a directory in the harness verification |
| Format recognition | every SBOM declares the version the capability table records (CycloneDX 1.6, SPDX 2.3) and was read with that version's schema and mapping; column `written_matches_table` is `yes` in all 26 |
| Two or more language ecosystems per generator | ORT resolved Python (PyPI: fledge, ekuiper) and Rust (Cargo: openleadr-rs). ScanCode.io read Python, Go, Rust and npm manifests (fledge, ekuiper, openleadr-rs) |
| Report output | `report.md`, `report.json`, `report.sarif`, `status.json`, the SBOM and `generator.log` in each of the 26 run directories |
| Failure handling | no run of this table failed. Failures are exercised in the harness verification (missing Java, wrong Python, time limit, refused format) and in unit tests (Analyzer crash, Reporter failure, output that is not an SBOM) |

## Limits

- **The placeholder URL is in the SBOM.** For a source without version control, ORT's SBOM names
  `https://sbomcheck.invalid/...` where a checkout's would name the repository. It is unresolvable by
  design and says what it is, but it is still a value that sbomcheck supplied, not the generator. The
  report states it. sbomcheck does not know the real origin of an archive and does not guess it.
- **The revision of an archive is what the archive says.** It is read from the archive's own header
  and not verified against any repository.
- **Only this cause was adapted.** The adaptation removes the failure that comes from the missing
  version-control context. It was verified on the four projects above. Other reasons why ORT may fail
  on some source are not covered by it.
- **ORT did not resolve Go on this machine.** The Go module proxy is not reachable from it, so
  `go list` failed for all five `go.mod` files of ekuiper. ORT recorded 5 GoMod issues; the SBOM
  lists the five Go projects and none of their dependencies. Not verified: ORT's Go analysis with
  network access.
- **ORT did not resolve the JavaScript manifest of fledge**: `C/thirdparty/rapidjson/package.json`
  has no lockfile, which ORT requires by default. Recorded as an NPM issue. Not verified: ORT on an
  npm project with a lockfile.
- **ORT's GitHub Action analysis needs the tool `abom`**, which is not installed by setup; every
  workflow file becomes an issue and the actions appear without resolved dependencies.
- **Both generators write far more entries in SPDX than in CycloneDX for the same project**
  (ORT: 1150 against 389 on openleadr-rs, with separate packages for source artifact and repository;
  ScanCode.io: 2600 against 8 on ekuiper, where the SPDX export lists resolved dependencies and the
  CycloneDX export does not). This is how the two tools export; sbomcheck checks each document as
  written and does not reconcile them.
- What the checker found in these documents, including defects of the generators' own output
  (ScanCode.io's SPDX timestamp, ORT's undeclared references), is reviewed in
  [`../real_cases/`](../real_cases/README.md).

Paths inside the files are those of the machine the run was made on.
