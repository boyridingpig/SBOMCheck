# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ekuiper.tar.gz` |
| Input SHA-256 | `ac345287213ffd0ba07fe8779b3d5b0a31334c24461bd0e9e97bcc27411730e8` |
| Generator chosen | syft 1.57.1 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `syft scan dir:<source> -q -o cyclonedx-json=/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/syft-1.57.1-cyclonedx/sbom.syft-1.57.1.cdx.json` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/syft-1.57.1-cyclonedx/sbom.syft-1.57.1.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | syft 1.57.1 |
| Components | 510 |
| Checked on | 2026-11-17T09:31:50Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 510 components |
| 2 | Component Name | 1 | `components[].name` | present | 510 of 510 components |
| 3 | Version of the Component | 1 | `components[].version` | PARTIAL | 491 of 510 components |
| 4 | Other Unique Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 491 of 510 components |
| 5 | Dependency Relationship | 1 | `dependencies[]` | MISSING | 0 of 510 components |
| 6 | Author of SBOM Data | 1 | `metadata.authors[].name` | MISSING | - |
| 7 | Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T04:31:52-05:00 |
| 8 | Hash of the Component | 0 | `components[].hashes[].content` | PARTIAL | 19 of 510 components |
| 9 | Lifecycle Phase | 0 | `metadata.lifecycles[].phase` | MISSING | - |
| 10 | Other Component Relationships | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 510 components |
| 11 | License Information | 0 | `components[].licenses` | MISSING | 0 of 510 components |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `metadata.authors[].name` | MISSING | - |
| 2 | SBOM Author Signature | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | 1 | `metadata.lifecycles[].phase` | MISSING | - |
| 6 | SBOM Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T04:31:52-05:00 |
| 7 | SBOM Tool Name | 1 | `metadata.tools` | present | syft |
| 8 | SBOM Tool Version | 1 | `metadata.tools` | present | 1.57.1 |
| 9 | SBOM Version | 1 | `version` | present | 1 |
| 10 | Component Name | 1 | `components[].name` | present | 510 of 510 components |
| 11 | Component Version | 1 | `components[].version` | PARTIAL | 491 of 510 components |
| 12 | Component Producer | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 510 components |
| 13 | Component Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 491 of 510 components |
| 14 | Component Hash Value | 1 | `components[].hashes[].content` | PARTIAL | 19 of 510 components |
| 15 | Component Hash Algorithm | 1 | `components[].hashes[].alg` | PARTIAL | 19 of 510 components |
| 16 | Component License | 1 | `components[].licenses` | MISSING | 0 of 510 components |
| 17 | Component Dependency Relationship | 1 | `dependencies[]` | MISSING | 0 of 510 components |

## 4. Internal consistency

| Check | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-FILE-LEVEL | info | 19 | file-level entries listed as components | /.github/workflows/build_base_image.yaml, /.github/workflows/build_packages.yaml, /.github/workflows/chart.yaml |

## 5. Findings

0 error, 15 warning, 1 note.

- `F001` **warning** SBC010: [ntia-2021] Author of SBOM Data is missing; the person running the generator must supply it.
- `F002` **warning** SBC011: [ntia-2021] Supplier Name: missing on 510 of 510 components.
- `F003` **warning** SBC011: [ntia-2021] Version of the Component: missing on 19 of 510 components.
- `F004` **warning** SBC011: [ntia-2021] Other Unique Identifiers: missing on 19 of 510 components.
- `F005` **warning** SBC011: [ntia-2021] Dependency Relationship: missing on 510 of 510 components.
- `F006` **warning** SBC010: [cisa-2026] SBOM Author is missing; the person running the generator must supply it.
- `F007` **warning** SBC010: [cisa-2026] SBOM Author Signature is missing; the person running the generator must supply it.
- `F008` **warning** SBC010: [cisa-2026] SBOM Generation Context is missing; the generator is expected to write it.
- `F009` **warning** SBC011: [cisa-2026] Component Version: missing on 19 of 510 components.
- `F010` **warning** SBC011: [cisa-2026] Component Producer: missing on 510 of 510 components.
- `F011` **warning** SBC011: [cisa-2026] Component Identifiers: missing on 19 of 510 components.
- `F012` **warning** SBC011: [cisa-2026] Component Hash Value: missing on 491 of 510 components.
- `F013` **warning** SBC011: [cisa-2026] Component Hash Algorithm: missing on 491 of 510 components.
- `F014` **warning** SBC011: [cisa-2026] Component License: missing on 510 of 510 components.
- `F015` **warning** SBC011: [cisa-2026] Component Dependency Relationship: missing on 510 of 510 components.
- `F016` **note** SBC022: file-level entries listed as components (19). Examples: /.github/workflows/build_base_image.yaml, /.github/workflows/build_packages.yaml, /.github/workflows/chart.yaml.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
