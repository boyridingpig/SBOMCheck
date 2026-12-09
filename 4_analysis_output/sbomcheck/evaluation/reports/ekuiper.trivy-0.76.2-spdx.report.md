# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ekuiper.tar.gz` |
| Input SHA-256 | `ac345287213ffd0ba07fe8779b3d5b0a31334c24461bd0e9e97bcc27411730e8` |
| Generator chosen | trivy 0.76.2 (binary from cache) |
| Format chosen | spdx |
| Command | `trivy fs --format spdx-json --offline-scan --skip-version-check --quiet --output /tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/trivy-0.76.2-spdx/sbom.trivy-0.76.2.spdx.json <source>` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/trivy-0.76.2-spdx/sbom.trivy-0.76.2.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | trivy 0.76.2 |
| Components | 446 |
| Checked on | 2026-11-17T09:31:55Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `packages[].supplier (or originator)` | MISSING | 0 of 446 components; 441 NOASSERTION/NONE |
| 2 | Component Name | 1 | `packages[].name` | present | 446 of 446 components |
| 3 | Version of the Component | 1 | `packages[].versionInfo` | PARTIAL | 436 of 446 components |
| 4 | Other Unique Identifiers | 1 | `packages[].externalRefs (purl, cpe)` | PARTIAL | 441 of 446 components |
| 5 | Dependency Relationship | 1 | `relationships[]` | present | 446 of 446 components |
| 6 | Author of SBOM Data | 1 | `creationInfo.creators (Person: / Organization:)` | present | aquasecurity |
| 7 | Timestamp | 1 | `creationInfo.created` | present | 2026-11-17T09:31:56Z |
| 8 | Hash of the Component | 0 | `packages[].checksums[].checksumValue` | MISSING | 0 of 446 components |
| 9 | Lifecycle Phase | 0 | `-` | NOT EXPRESSIBLE | - |
| 10 | Other Component Relationships | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | MISSING | 0 of 446 components |
| 11 | License Information | 0 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 446 components; 446 NOASSERTION/NONE |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `creationInfo.creators (Person: / Organization:)` | present | aquasecurity |
| 2 | SBOM Author Signature | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | 1 | `-` | NOT EXPRESSIBLE | - |
| 6 | SBOM Timestamp | 1 | `creationInfo.created` | present | 2026-11-17T09:31:56Z |
| 7 | SBOM Tool Name | 1 | `creationInfo.creators (Tool:)` | present | trivy |
| 8 | SBOM Tool Version | 1 | `creationInfo.creators (Tool: name-version)` | present | 0.76.2 |
| 9 | SBOM Version | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | 1 | `packages[].name` | present | 446 of 446 components |
| 11 | Component Version | 1 | `packages[].versionInfo` | PARTIAL | 436 of 446 components |
| 12 | Component Producer | 1 | `packages[].supplier (or originator)` | MISSING | 0 of 446 components; 441 NOASSERTION/NONE |
| 13 | Component Identifiers | 1 | `packages[].externalRefs (purl, cpe)` | PARTIAL | 441 of 446 components |
| 14 | Component Hash Value | 1 | `packages[].checksums[].checksumValue` | MISSING | 0 of 446 components |
| 15 | Component Hash Algorithm | 1 | `packages[].checksums[].algorithm` | MISSING | 0 of 446 components |
| 16 | Component License | 1 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 446 components; 446 NOASSERTION/NONE |
| 17 | Component Dependency Relationship | 1 | `relationships[]` | present | 446 of 446 components |

## 4. Internal consistency

| Check | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (aquasecurity), not the party that produced this SBOM | - |

## 5. Findings

0 error, 9 warning, 4 note.

- `F001` **warning** SBC011: [ntia-2021] Supplier Name: missing on 5, marked NOASSERTION/NONE on 441 of 446 components.
- `F002` **warning** SBC011: [ntia-2021] Version of the Component: missing on 10 of 446 components.
- `F003` **warning** SBC011: [ntia-2021] Other Unique Identifiers: missing on 5 of 446 components.
- `F004` **note** SBC012: [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F005` **note** SBC012: [cisa-2026] SBOM Generation Context cannot be expressed in this SBOM format version.
- `F006` **note** SBC012: [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F007` **warning** SBC011: [cisa-2026] Component Version: missing on 10 of 446 components.
- `F008` **warning** SBC011: [cisa-2026] Component Producer: missing on 5, marked NOASSERTION/NONE on 441 of 446 components.
- `F009` **warning** SBC011: [cisa-2026] Component Identifiers: missing on 5 of 446 components.
- `F010` **warning** SBC011: [cisa-2026] Component Hash Value: missing on 446 of 446 components.
- `F011` **warning** SBC011: [cisa-2026] Component Hash Algorithm: missing on 446 of 446 components.
- `F012` **note** SBC011: [cisa-2026] Component License: marked NOASSERTION/NONE on 446 of 446 components.
- `F013` **warning** SBC021: SBOM author is the generator's default value (aquasecurity), not the party that produced this SBOM (1).

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
