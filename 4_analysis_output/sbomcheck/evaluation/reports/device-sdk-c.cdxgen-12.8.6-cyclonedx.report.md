# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/device-sdk-c.tar.gz` |
| Input SHA-256 | `4690f59a42c840393da831579839f2a4773270d2d644db8241cdba985a3f9145` |
| Generator chosen | cdxgen 12.8.6 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `cdxgen --no-install-deps --lifecycle pre-build -o /tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/device-sdk-c/cdxgen-12.8.6-cyclonedx/sbom.cdxgen-12.8.6.cdx.json <source>` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/device-sdk-c/cdxgen-12.8.6-cyclonedx/sbom.cdxgen-12.8.6.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | cdxgen 12.8.6 |
| Components | 3 |
| Checked on | 2026-11-17T09:31:47Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 3 components |
| 2 | Component Name | 1 | `components[].name` | present | 3 of 3 components |
| 3 | Version of the Component | 1 | `components[].version` | PARTIAL | 2 of 3 components |
| 4 | Other Unique Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 3 of 3 components |
| 5 | Dependency Relationship | 1 | `dependencies[]` | MISSING | 0 of 3 components |
| 6 | Author of SBOM Data | 1 | `metadata.authors[].name` | present | OWASP Foundation |
| 7 | Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:31:48Z |
| 8 | Hash of the Component | 0 | `components[].hashes[].content` | MISSING | 0 of 3 components |
| 9 | Lifecycle Phase | 0 | `metadata.lifecycles[].phase` | present | pre-build |
| 10 | Other Component Relationships | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 3 components |
| 11 | License Information | 0 | `components[].licenses` | MISSING | 0 of 3 components |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `metadata.authors[].name` | present | OWASP Foundation |
| 2 | SBOM Author Signature | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | 1 | `metadata.lifecycles[].phase` | present | pre-build |
| 6 | SBOM Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:31:48Z |
| 7 | SBOM Tool Name | 1 | `metadata.tools` | present | cdxgen |
| 8 | SBOM Tool Version | 1 | `metadata.tools` | present | 12.8.6 |
| 9 | SBOM Version | 1 | `version` | present | 1 |
| 10 | Component Name | 1 | `components[].name` | present | 3 of 3 components |
| 11 | Component Version | 1 | `components[].version` | PARTIAL | 2 of 3 components |
| 12 | Component Producer | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 3 components |
| 13 | Component Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 3 of 3 components |
| 14 | Component Hash Value | 1 | `components[].hashes[].content` | MISSING | 0 of 3 components |
| 15 | Component Hash Algorithm | 1 | `components[].hashes[].alg` | MISSING | 0 of 3 components |
| 16 | Component License | 1 | `components[].licenses` | MISSING | 0 of 3 components |
| 17 | Component Dependency Relationship | 1 | `dependencies[]` | MISSING | 0 of 3 components |

## 4. Internal consistency

| Check | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM | - |

## 5. Findings

0 error, 11 warning, 0 note.

- `F001` **warning** SBC011: [ntia-2021] Supplier Name: missing on 3 of 3 components.
- `F002` **warning** SBC011: [ntia-2021] Version of the Component: missing on 1 of 3 components.
- `F003` **warning** SBC011: [ntia-2021] Dependency Relationship: missing on 3 of 3 components.
- `F004` **warning** SBC010: [cisa-2026] SBOM Author Signature is missing; the person running the generator must supply it.
- `F005` **warning** SBC011: [cisa-2026] Component Version: missing on 1 of 3 components.
- `F006` **warning** SBC011: [cisa-2026] Component Producer: missing on 3 of 3 components.
- `F007` **warning** SBC011: [cisa-2026] Component Hash Value: missing on 3 of 3 components.
- `F008` **warning** SBC011: [cisa-2026] Component Hash Algorithm: missing on 3 of 3 components.
- `F009` **warning** SBC011: [cisa-2026] Component License: missing on 3 of 3 components.
- `F010` **warning** SBC011: [cisa-2026] Component Dependency Relationship: missing on 3 of 3 components.
- `F011` **warning** SBC021: SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM (1).

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
