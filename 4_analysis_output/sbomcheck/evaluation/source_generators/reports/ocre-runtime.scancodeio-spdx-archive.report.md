# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ocre-runtime.tar.gz` |
| Input SHA-256 | `a8d80ba8a2164da709534186cf919d065d471db8d4d34d63d0c3eaaa42f7f4b8` |
| Generator chosen | scancodeio 38.2.0 (binary from cache) |
| Format chosen | spdx |
| Command | `run inspect_packages:StaticResolver <work>/scancodeio-input --format spdx > /tmp/review/gen/out/ocre-runtime/scancodeio-spdx-archive/sbom.scancodeio-38.2.0.spdx.json` |
| SBOM file | `/tmp/review/gen/out/ocre-runtime/scancodeio-spdx-archive/sbom.scancodeio-38.2.0.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | ScanCode.io 38.2.0 |
| Components | 1 |
| Checked on | 2026-11-17T18:44:14Z |
| Checked by | sbomcheck 0.4.1 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `packages[].supplier` | no components | 0 of 1 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `packages[].name` | no components | 1 of 1 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | no components | 0 of 1 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | no components | 0 of 1 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | no components | 0 of 1 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `creationInfo.created` | MALFORMED | 2026-11-17T18:44:23+00:00 |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `packages[].checksums[].checksumValue` | no components | 0 of 1 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `-` | NOT EXPRESSIBLE | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | no components | 0 of 1 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `packages[].licenseConcluded / licenseDeclared` | no components | 0 of 1 components; 1 NOASSERTION |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `-` | NOT EXPRESSIBLE | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `creationInfo.created` | MALFORMED | 2026-11-17T18:44:23+00:00 |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `creationInfo.creators (Tool:)` | present | ScanCode.io |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `creationInfo.creators (Tool: name-version)` | present | 38.2.0 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `packages[].name` | no components | 1 of 1 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | no components | 0 of 1 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `packages[].originator or supplier` | no components | 0 of 1 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | no components | 0 of 1 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `packages[].checksums[].checksumValue` | no components | 0 of 1 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `packages[].checksums[].algorithm` | no components | 0 of 1 components |
| 16 | Component License | CISA-LICENSE | 1 | `packages[].licenseConcluded / licenseDeclared` | no components | 0 of 1 components; 1 NOASSERTION |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | no components | 0 of 1 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| FMT-TIMESTAMP | error | 1 | the timestamp is not a valid date and time in the form the format requires | 2026-11-17T18:44:23+00:00 |

## 5. Findings

1 error, 14 warning, 4 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-TIMESTAMP (SBC010): [ntia-2021] Timestamp is malformed (2026-11-17T18:44:23+00:00): not of the form YYYY-MM-DDThh:mm:ssZ (UTC) that SPDX 2.3 clause 6.9 requires; the generator is expected to write it.
- `F003` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no supplier.
- `F004` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no versionInfo.
- `F005` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no externalRefs (purl, cpe, swh, gitoid).
- `F006` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no relationships[] entry.
- `F007` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F008` **note** CISA-AUTHOR-SIGNATURE (SBC012): [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F009` **note** CISA-GENERATION-CONTEXT (SBC012): [cisa-2026] SBOM Generation Context cannot be expressed in this SBOM format version.
- `F010` **warning** CISA-TIMESTAMP (SBC010): [cisa-2026] SBOM Timestamp is malformed (2026-11-17T18:44:23+00:00): not of the form YYYY-MM-DDThh:mm:ssZ (UTC) that SPDX 2.3 clause 6.9 requires; the generator is expected to write it.
- `F011` **note** CISA-SBOM-VERSION (SBC012): [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F012` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no versionInfo.
- `F013` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no originator or supplier.
- `F014` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no externalRefs (purl, cpe, swh, gitoid).
- `F015` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no checksums.
- `F016` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no checksums.
- `F017` **note** CISA-LICENSE (SBC011): [cisa-2026] Component License: marked NOASSERTION on 1 of 1 components. For example /packages/0/licenseConcluded (YgNo73vIKD): 'NOASSERTION'.
- `F018` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 1 of 1 components. For example /packages/0 (YgNo73vIKD): no relationships[] entry.
- `F019` **error** FMT-TIMESTAMP (SBC013): the timestamp is not a valid date and time in the form the format requires (1). For example /creationInfo/created: '2026-11-17T18:44:23+00:00'.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
