# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ocre-runtime.tar.gz` |
| Input SHA-256 | `a8d80ba8a2164da709534186cf919d065d471db8d4d34d63d0c3eaaa42f7f4b8` |
| Generator chosen | syft 1.57.1 (binary from cache) |
| Format chosen | spdx |
| Command | `syft scan dir:<source> -q -o spdx-json=/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ocre-runtime/syft-1.57.1-spdx/sbom.syft-1.57.1.spdx.json` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ocre-runtime/syft-1.57.1-spdx/sbom.syft-1.57.1.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | syft 1.57.1 |
| Components | 26 |
| Checked on | 2026-11-17T09:31:39Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `packages[].supplier (or originator)` | present | 26 of 26 components |
| 2 | Component Name | 1 | `packages[].name` | present | 26 of 26 components |
| 3 | Version of the Component | 1 | `packages[].versionInfo` | present | 26 of 26 components |
| 4 | Other Unique Identifiers | 1 | `packages[].externalRefs (purl, cpe)` | present | 26 of 26 components |
| 5 | Dependency Relationship | 1 | `relationships[]` | present | 26 of 26 components |
| 6 | Author of SBOM Data | 1 | `creationInfo.creators (Person: / Organization:)` | present | Anchore, Inc |
| 7 | Timestamp | 1 | `creationInfo.created` | present | 2026-11-17T09:31:40Z |
| 8 | Hash of the Component | 0 | `packages[].checksums[].checksumValue` | MISSING | 0 of 26 components |
| 9 | Lifecycle Phase | 0 | `-` | NOT EXPRESSIBLE | - |
| 10 | Other Component Relationships | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | MISSING | 0 of 26 components |
| 11 | License Information | 0 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 26 components; 26 NOASSERTION/NONE |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `creationInfo.creators (Person: / Organization:)` | present | Anchore, Inc |
| 2 | SBOM Author Signature | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | 1 | `-` | NOT EXPRESSIBLE | - |
| 6 | SBOM Timestamp | 1 | `creationInfo.created` | present | 2026-11-17T09:31:40Z |
| 7 | SBOM Tool Name | 1 | `creationInfo.creators (Tool:)` | present | syft |
| 8 | SBOM Tool Version | 1 | `creationInfo.creators (Tool: name-version)` | present | 1.57.1 |
| 9 | SBOM Version | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | 1 | `packages[].name` | present | 26 of 26 components |
| 11 | Component Version | 1 | `packages[].versionInfo` | present | 26 of 26 components |
| 12 | Component Producer | 1 | `packages[].supplier (or originator)` | present | 26 of 26 components |
| 13 | Component Identifiers | 1 | `packages[].externalRefs (purl, cpe)` | present | 26 of 26 components |
| 14 | Component Hash Value | 1 | `packages[].checksums[].checksumValue` | MISSING | 0 of 26 components |
| 15 | Component Hash Algorithm | 1 | `packages[].checksums[].algorithm` | MISSING | 0 of 26 components |
| 16 | Component License | 1 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 26 components; 26 NOASSERTION/NONE |
| 17 | Component Dependency Relationship | 1 | `relationships[]` | present | 26 of 26 components |

## 4. Internal consistency

| Check | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (Anchore, Inc), not the party that produced this SBOM | - |

## 5. Findings

0 error, 3 warning, 4 note.

- `F001` **note** SBC012: [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F002` **note** SBC012: [cisa-2026] SBOM Generation Context cannot be expressed in this SBOM format version.
- `F003` **note** SBC012: [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F004` **warning** SBC011: [cisa-2026] Component Hash Value: missing on 26 of 26 components.
- `F005` **warning** SBC011: [cisa-2026] Component Hash Algorithm: missing on 26 of 26 components.
- `F006` **note** SBC011: [cisa-2026] Component License: marked NOASSERTION/NONE on 26 of 26 components.
- `F007` **warning** SBC021: SBOM author is the generator's default value (Anchore, Inc), not the party that produced this SBOM (1).

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
