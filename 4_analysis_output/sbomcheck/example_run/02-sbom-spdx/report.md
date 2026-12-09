# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json` |
| Input SHA-256 | `1faaf908d9b7ca025f1306fd7297c5f796c38bfebc13512c6b72c7a29ed50c18` |
| SBOM file | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | syft 1.57.1 |
| Components | 36 |
| Checked on | 2026-11-22T05:29:09Z |
| Checked by | sbomcheck 0.5.4 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `packages[].supplier` | PARTIAL | 34 of 36 components; 2 NOASSERTION |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `packages[].name` | present | 36 of 36 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 35 of 36 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | PARTIAL | 35 of 36 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | present | 36 of 36 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | present | Anchore, Inc |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T09:15:57Z |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `packages[].checksums[].checksumValue` | MISSING | 0 of 36 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `creationInfo.comment (Design, Source, Build, Analyzed, Deployed or Runtime)` | MISSING | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | MISSING | 0 of 36 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 36 components; 36 NOASSERTION |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | present | Anchore, Inc |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `creationInfo.comment (Design, Source, Build, Analyzed, Deployed or Runtime)` | MISSING | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T09:15:57Z |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `creationInfo.creators (Tool:)` | present | syft |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `creationInfo.creators (Tool: name-version)` | present | 1.57.1 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `packages[].name` | present | 36 of 36 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 35 of 36 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `packages[].originator` | PARTIAL | 34 of 36 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | PARTIAL | 35 of 36 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `packages[].checksums[].checksumValue` | MISSING | 0 of 36 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `packages[].checksums[].algorithm` | MISSING | 0 of 36 components |
| 16 | Component License | CISA-LICENSE | 1 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 36 components; 36 NOASSERTION |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | present | 36 of 36 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (Anchore, Inc), not the party that produced this SBOM | Anchore, Inc |

## 5. Dependency mechanisms of the project and the generator's documentation

This comparison is not part of the NTIA / CISA minimum-element results above and does not count towards them.

Not evaluated: no source tree was given: the input is an SBOM and --source DIR was not used. The comparison needs the source tree of the software; give it with `--source DIR`.

## 6. Findings

0 error, 9 warning, 4 note.

- `F001` **note** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: marked NOASSERTION on 2 of 36 components. For example /packages/32/supplier (libatomic-1): 'NOASSERTION'; /packages/35/supplier (1_analysis_object/sbomcheck/downloads/repos/nanomq): 'NOASSERTION'.
- `F002` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 1 of 36 components. For example /packages/35 (1_analysis_object/sbomcheck/downloads/repos/nanomq): no versionInfo.
- `F003` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 1 of 36 components. For example /packages/35 (1_analysis_object/sbomcheck/downloads/repos/nanomq): no externalRefs (purl, cpe, swh, gitoid).
- `F004` **note** CISA-AUTHOR-SIGNATURE (SBC012): [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F005` **warning** CISA-GENERATION-CONTEXT (SBC010): [cisa-2026] SBOM Generation Context is missing: there is no creator comment, so no generation phase is stated; the generator is expected to write it.
- `F006` **note** CISA-SBOM-VERSION (SBC012): [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F007` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 1 of 36 components. For example /packages/35 (1_analysis_object/sbomcheck/downloads/repos/nanomq): no versionInfo.
- `F008` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 2 of 36 components. For example /packages/32 (libatomic-1): no originator; /packages/35 (1_analysis_object/sbomcheck/downloads/repos/nanomq): no originator.
- `F009` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 1 of 36 components. For example /packages/35 (1_analysis_object/sbomcheck/downloads/repos/nanomq): no externalRefs (purl, cpe, swh, gitoid).
- `F010` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 36 of 36 components. For example /packages/0 (POSIX WinThreads for Windows): no checksums; /packages/1 (Rory-Z/upload-release-asset): no checksums.
- `F011` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 36 of 36 components. For example /packages/0 (POSIX WinThreads for Windows): no checksums; /packages/1 (Rory-Z/upload-release-asset): no checksums.
- `F012` **note** CISA-LICENSE (SBC011): [cisa-2026] Component License: marked NOASSERTION on 36 of 36 components. For example /packages/0/licenseConcluded (POSIX WinThreads for Windows): 'NOASSERTION'; /packages/1/licenseConcluded (Rory-Z/upload-release-asset): 'NOASSERTION'.
- `F013` **warning** Q-DEFAULT-AUTHOR (SBC021): SBOM author is the generator's default value (Anchore, Inc), not the party that produced this SBOM (1). For example /creationInfo/creators/0: 'Anchore, Inc'.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
