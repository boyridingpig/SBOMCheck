# sbomcheck — Analysis Object

sbomcheck analyses two kinds of object: an SBOM, or a source tree from which it first generates
one. Both kinds are here, together with the labelled samples its rule judgement is evaluated on.

| Directory | Content |
|---|---|
| `samples/sboms/` | 30 SBOMs that generators wrote for six IoT projects |
| `samples/source/demo-iot-gateway/` | a small source tree for the example flow |
| [`rule_cases/`](rule_cases/README.md) | 126 small SBOMs, each labelled with the rules it violates and where |
| `manifest.tsv`, `fetch_samples.sh` | the real projects used by the evaluations, at pinned commits |

## `samples/sboms/` — 30 SBOMs

Pre-build SBOMs of six LF Edge projects (see `manifest.tsv`), generated from source without
installing dependencies or building. They are the input of the "existing SBOM" path.

| File name | Generator | Format |
|---|---|---|
| `<project>.syft.cdx.json` | Syft 1.57.1 | CycloneDX 1.7 JSON |
| `<project>.syft.spdx.json` | Syft 1.57.1 | SPDX 2.3 JSON |
| `<project>.trivy.cdx.json` | Trivy 0.76.2 | CycloneDX 1.7 JSON |
| `<project>.cdxgen12.cdx.json` | cdxgen 12.8.6 (Node.js 22.23.4) | CycloneDX 1.7 JSON |
| `<project>.cdxgen13.cdx.json` | cdxgen 13.8.0 (Node.js 24.22.3) | CycloneDX 1.7 JSON |

Projects: `fledge`, `nanomq`, `client-sdk-fidoiot`, `ocre-runtime`, `device-sdk-c`, `ekuiper`.
They were produced with `3_security_analysis/sbomcheck/eval/run_generators.sh` on the checkouts
that `fetch_samples.sh` makes. Four of the Trivy files hold no components: Trivy found nothing it
parses in those C projects. They are kept because an empty SBOM is a case the checker must handle.

These files are what the generators wrote. They are samples to check, not reference SBOMs: the
check finds missing fields in every one of them.

## `samples/source/demo-iot-gateway/` — a small source tree

A made-up IoT gateway project (C with CMake, plus a Python provisioning tool with a pinned
`requirements.txt`). The example flow packs it into a `.tar.gz` and runs a generator on it, so the
"source archive" path can be shown without downloading a real project. The packing is
deterministic; the archive's SHA-256 is recorded in the example output.

## `rule_cases/` — labelled rule samples

Hand-written documents with a known answer to "does this SBOM violate this rule, and where". They
are the ground truth for evaluating the checker; real SBOMs have no such labels. See
[`rule_cases/README.md`](rule_cases/README.md).

## `manifest.tsv` and `fetch_samples.sh` — the evaluation projects

`manifest.tsv` lists seven projects with repository and pinned commit: the six LF Edge projects
above and `openleadr-rs` (LF Energy, Rust), which was added for the ORT and ScanCode.io runs so
that a Cargo project is among them. They are not committed.
`fetch_samples.sh` fetches each commit into `downloads/repos/` and writes
`downloads/archives/<project>.tar.gz` with `git archive`; `downloads/` is gitignored (about
500 MB). Syft, Trivy, cdxgen and ScanCode.io are run on the archives; ORT is run on the checkouts
and on the archives.

```bash
./1_analysis_object/sbomcheck/fetch_samples.sh            # all seven
./1_analysis_object/sbomcheck/fetch_samples.sh nanomq     # one
```

## Standards

The checks follow the data fields of *The Minimum Elements For a Software Bill of Materials*
(NTIA, 2021) and *2026 Minimum Elements for a Software Bill of Materials* (CISA and partners,
2026), and the CycloneDX and SPDX 2.3 formats; see
[`../general/`](../general/README.md). Nothing was added to `general/`.

## Using your own objects

Any `.json` SBOM (CycloneDX JSON, SPDX 2.3 JSON), source archive or source directory can be passed
to `run.sh check`; its location does not matter. To add a project to the evaluation, add a line to
`manifest.tsv`.
