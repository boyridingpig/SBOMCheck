# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/tmp/final/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ekuiper.tar.gz` |
| Input SHA-256 | `ac345287213ffd0ba07fe8779b3d5b0a31334c24461bd0e9e97bcc27411730e8` |
| Generator chosen | cdxgen 13.8.0 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `cdxgen --no-install-deps --lifecycle pre-build -o /tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/cdxgen-13.8.0-cyclonedx/sbom.cdxgen-13.8.0.cdx.json <source>` |
| SBOM file | `/tmp/final/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/evaluation-20261117T093035Z-5693/ekuiper/cdxgen-13.8.0-cyclonedx/sbom.cdxgen-13.8.0.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | go, pnpm, cdxgen 13.8.0 |
| Components | 453 |
| Checked on | 2026-11-17T09:31:59Z |
| Checked by | sbomcheck 0.3.0 |

## 2. NTIA 2021

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | Supplier Name | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 453 components |
| 2 | Component Name | 1 | `components[].name` | present | 453 of 453 components |
| 3 | Version of the Component | 1 | `components[].version` | present | 453 of 453 components |
| 4 | Other Unique Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 453 of 453 components |
| 5 | Dependency Relationship | 1 | `dependencies[]` | PARTIAL | 120 of 453 components |
| 6 | Author of SBOM Data | 1 | `metadata.authors[].name` | present | OWASP Foundation |
| 7 | Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:32:02Z |
| 8 | Hash of the Component | 0 | `components[].hashes[].content` | PARTIAL | 420 of 453 components |
| 9 | Lifecycle Phase | 0 | `metadata.lifecycles[].phase` | present | pre-build |
| 10 | Other Component Relationships | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 453 components |
| 11 | License Information | 0 | `components[].licenses` | PARTIAL | 1 of 453 components |

## 3. CISA 2026

| # | Field | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|
| 1 | SBOM Author | 1 | `metadata.authors[].name` | present | OWASP Foundation |
| 2 | SBOM Author Signature | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | 1 | `metadata.lifecycles[].phase` | present | pre-build |
| 6 | SBOM Timestamp | 1 | `metadata.timestamp` | present | 2026-11-17T09:32:02Z |
| 7 | SBOM Tool Name | 1 | `metadata.tools` | present | go, pnpm, cdxgen |
| 8 | SBOM Tool Version | 1 | `metadata.tools` | MISSING | no version for: go, pnpm |
| 9 | SBOM Version | 1 | `version` | present | 1 |
| 10 | Component Name | 1 | `components[].name` | present | 453 of 453 components |
| 11 | Component Version | 1 | `components[].version` | present | 453 of 453 components |
| 12 | Component Producer | 1 | `components[].supplier.name (or manufacturer, publisher, author)` | MISSING | 0 of 453 components |
| 13 | Component Identifiers | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 453 of 453 components |
| 14 | Component Hash Value | 1 | `components[].hashes[].content` | PARTIAL | 420 of 453 components |
| 15 | Component Hash Algorithm | 1 | `components[].hashes[].alg` | PARTIAL | 420 of 453 components |
| 16 | Component License | 1 | `components[].licenses` | PARTIAL | 1 of 453 components |
| 17 | Component Dependency Relationship | 1 | `dependencies[]` | PARTIAL | 120 of 453 components |

## 4. Internal consistency

| Check | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-NOT-IN-GRAPH | info | 333 | components that take no part in the dependency graph | cel.dev/expr, cloud.google.com/go/auth/oauth2adapt, cloud.google.com/go/auth |
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM | - |

## 5. Findings

0 error, 10 warning, 1 note.

- `F001` **warning** SBC011: [ntia-2021] Supplier Name: missing on 453 of 453 components.
- `F002` **warning** SBC011: [ntia-2021] Dependency Relationship: missing on 333 of 453 components.
- `F003` **warning** SBC010: [cisa-2026] SBOM Author Signature is missing; the person running the generator must supply it.
- `F004` **warning** SBC010: [cisa-2026] SBOM Tool Version is missing (no version for: go, pnpm); the generator is expected to write it.
- `F005` **warning** SBC011: [cisa-2026] Component Producer: missing on 453 of 453 components.
- `F006` **warning** SBC011: [cisa-2026] Component Hash Value: missing on 33 of 453 components.
- `F007` **warning** SBC011: [cisa-2026] Component Hash Algorithm: missing on 33 of 453 components.
- `F008` **warning** SBC011: [cisa-2026] Component License: missing on 452 of 453 components.
- `F009` **warning** SBC011: [cisa-2026] Component Dependency Relationship: missing on 333 of 453 components.
- `F010` **note** SBC022: components that take no part in the dependency graph (333). Examples: cel.dev/expr, cloud.google.com/go/auth/oauth2adapt, cloud.google.com/go/auth.
- `F011` **warning** SBC021: SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM (1).

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
