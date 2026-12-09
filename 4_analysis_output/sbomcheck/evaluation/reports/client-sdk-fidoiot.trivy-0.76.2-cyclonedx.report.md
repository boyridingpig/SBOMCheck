# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/client-sdk-fidoiot.tar.gz` |
| Input SHA-256 | `3e57bd25be6dd287907619c0e61807c6ae01f2dd831848304e9367b82ddac51d` |
| Generator chosen | trivy 0.76.2 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `trivy fs --format cyclonedx --offline-scan --skip-version-check --quiet --output /tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/client-sdk-fidoiot/trivy-0.76.2-cyclonedx/sbom.trivy-0.76.2.cdx.json <source>` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/client-sdk-fidoiot/trivy-0.76.2-cyclonedx/sbom.trivy-0.76.2.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | trivy 0.76.2 |
| Components | 0 |
| Checked on | 2026-11-17T09:31:34Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | no components | 0 of 0 components |
| 2 | Component Name | 1 | `components[].name` | no components | 0 of 0 components |
| 3 | Version of the Component | 1 | `components[].version` | no components | 0 of 0 components |
| 4 | Other Unique Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | no components | 0 of 0 components |
| 5 | Dependency Relationship | 1 | `dependencies[]` | no components | 0 of 0 components |
| 6 | Author of SBOM Data | 1 | `metadata.authors[].name` | MISSING | - |
| 7 | Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:31:34+00:00 |
| 8 | Hash of the Component | 0 | `components[].hashes[].content` | no components | 0 of 0 components |
| 9 | Lifecycle Phase | 0 | `metadata.lifecycles[].phase` | MISSING | - |
| 10 | Other Component Relationships | 0 | `components[].pedigree (ancestors, descendants, variants)` | no components | 0 of 0 components |
| 11 | License Information | 0 | `components[].licenses` | no components | 0 of 0 components |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `metadata.authors[].name` | MISSING | - |
| 2 | SBOM Author Signature | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | 1 | `metadata.lifecycles[].phase` | MISSING | - |
| 6 | SBOM Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:31:34+00:00 |
| 7 | SBOM Tool Name | 1 | `metadata.tools` | present | trivy |
| 8 | SBOM Tool Version | 1 | `metadata.tools` | present | 0.76.2 |
| 9 | SBOM Version | 1 | `version` | present | 1 |
| 10 | Component Name | 1 | `components[].name` | no components | 0 of 0 components |
| 11 | Component Version | 1 | `components[].version` | no components | 0 of 0 components |
| 12 | Component Producer | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | no components | 0 of 0 components |
| 13 | Component Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | no components | 0 of 0 components |
| 14 | Component Hash Value | 1 | `components[].hashes[].content` | no components | 0 of 0 components |
| 15 | Component Hash Algorithm | 1 | `components[].hashes[].alg` | no components | 0 of 0 components |
| 16 | Component License | 1 | `components[].licenses` | no components | 0 of 0 components |
| 17 | Component Dependency Relationship | 1 | `dependencies[]` | no components | 0 of 0 components |

## 4. Internal consistency

No issue found.

## 5. Findings

0 error, 4 warning, 0 note.

- `F001` **warning** SBC010: [ntia-2021] Author of SBOM Data is missing; the person running the generator must supply it.
- `F002` **warning** SBC010: [cisa-2026] SBOM Author is missing; the person running the generator must supply it.
- `F003` **warning** SBC010: [cisa-2026] SBOM Author Signature is missing; the person running the generator must supply it.
- `F004` **warning** SBC010: [cisa-2026] SBOM Generation Context is missing; the generator is expected to write it.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
