# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ekuiper.tar.gz` |
| Input SHA-256 | `ac345287213ffd0ba07fe8779b3d5b0a31334c24461bd0e9e97bcc27411730e8` |
| Generator chosen | scancodeio 38.2.0 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `run inspect_packages:StaticResolver <work>/scancodeio-input --format cyclonedx > /tmp/review/gen/out/ekuiper/scancodeio-cyclonedx-archive/sbom.scancodeio-38.2.0.cdx.json` |
| SBOM file | `/tmp/review/gen/out/ekuiper/scancodeio-cyclonedx-archive/sbom.scancodeio-38.2.0.cdx.json` |
| SBOM format | CycloneDX 1.6 |
| Tool recorded in the SBOM | ScanCode.io 38.2.0 |
| Components | 8 |
| Checked on | 2026-11-17T18:45:29Z |
| Checked by | sbomcheck 0.4.1 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `components[].supplier.name` | MISSING | 0 of 8 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `components[].name` | present | 8 of 8 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 1 of 8 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 7 of 8 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | present | 8 of 8 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T18:46:39.224094+00:00 |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `components[].hashes[].content` | MISSING | 0 of 8 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `metadata.lifecycles[].phase` | MISSING | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 8 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `components[].licenses` | PARTIAL | 1 of 8 components |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `specVersion` | present | 1.6 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `metadata.lifecycles[].phase` | MISSING | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T18:46:39.224094+00:00 |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `metadata.tools` | present | ScanCode.io |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `metadata.tools` | present | 38.2.0 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `version` | present | 1 |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `components[].name` | present | 8 of 8 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 1 of 8 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `components[].manufacturer.name (1.6+) or supplier.name` | MISSING | 0 of 8 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 7 of 8 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `components[].hashes[].content` | MISSING | 0 of 8 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `components[].hashes[].alg` | MISSING | 0 of 8 components |
| 16 | Component License | CISA-LICENSE | 1 | `components[].licenses` | PARTIAL | 1 of 8 components |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | present | 8 of 8 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-HOST-PACKAGE | suspicious | 1 | operating-system packages or host paths in an SBOM of a source tree; they may describe the scanning machine rather than the project | kuiper |

## 5. Findings

0 error, 14 warning, 0 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 8 of 8 components. For example /components/0 (ekuiper): no supplier; /components/1 (ekuiper-plugin-mirror): no supplier.
- `F003` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 7 of 8 components. For example /components/1/version (ekuiper-plugin-mirror): ''; /components/2/version (go): ''.
- `F004` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 1 of 8 components. For example /metadata/component (6Ep3yb8LBH): no purl / cpe / swid / swhid / omniborId.
- `F005` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F006` **warning** CISA-AUTHOR-SIGNATURE (SBC010): [cisa-2026] SBOM Author Signature is missing: the document carries no signature; the person running the generator must supply it.
- `F007` **warning** CISA-GENERATION-CONTEXT (SBC010): [cisa-2026] SBOM Generation Context is missing: no lifecycle phase is stated; the generator is expected to write it.
- `F008` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 7 of 8 components. For example /components/1/version (ekuiper-plugin-mirror): ''; /components/2/version (go): ''.
- `F009` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 8 of 8 components. For example /components/0 (ekuiper): no manufacturer or supplier; /components/1 (ekuiper-plugin-mirror): no manufacturer or supplier.
- `F010` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 1 of 8 components. For example /metadata/component (6Ep3yb8LBH): no purl / cpe / swid / swhid / omniborId.
- `F011` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 8 of 8 components. For example /components/0 (ekuiper): no hashes; /components/1 (ekuiper-plugin-mirror): no hashes.
- `F012` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 8 of 8 components. For example /components/0 (ekuiper): no hashes; /components/1 (ekuiper-plugin-mirror): no hashes.
- `F013` **warning** CISA-LICENSE (SBC011): [cisa-2026] Component License: missing on 7 of 8 components. For example /components/1 (ekuiper-plugin-mirror): no licenses; /components/2 (go): no licenses.
- `F014` **warning** Q-HOST-PACKAGE (SBC021): operating-system packages or host paths in an SBOM of a source tree; they may describe the scanning machine rather than the project (1). For example /components/4 (kuiper): 'pkg:deb/debian/kuiper?arch=any'.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
