# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/openleadr-rs.tar.gz` |
| Input SHA-256 | `818935c7db00499aeea87bf67dc8660a6b5e767c7ae8e926941a0657d5053be5` |
| Generator chosen | ort 99.0.0 (binary from cache) |
| Format chosen | spdx |
| Command | `ort -P ort.analyzer.packageManagers.PIP.options.analyzeSetupPyInsecurely=false analyze -i <work>/ort-input/openleadr-rs -o <work>/ort-analyzer -f JSON && ort report -i <work>/ort-analyzer/analyzer-result.json -o <work>/ort-report -f SpdxDocument -O SpdxDocument=output.file.formats=json -O SpdxDocument=spdxVersion=SPDX-2.3` |
| Source version control | none. ort was given a placeholder Git context: URL `https://sbomcheck.invalid/source-without-version-control/openleadr-rs`, revision `9502d51cc2445898a6e86633df4fdc04a7972d57` (commit id recorded in the input archive) |
| Generator issues | 3, for example: GitHub Action failed to resolve dependencies for path '.github/workflows/checks.yml': IOException: Cannot run program "abom": Exec failed, error: 2 (No such file or directory) Caused by: IOException:  (all in generator.log) |
| SBOM file | `/tmp/review/gen/out/openleadr-rs/ort-spdx-archive/sbom.ort-99.0.0.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | ort 99.0.0 |
| Components | 1150 |
| Checked on | 2026-11-17T18:48:53Z |
| Checked by | sbomcheck 0.4.1 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `packages[].supplier` | PARTIAL | 933 of 1150 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `packages[].name` | present | 1150 of 1150 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 1147 of 1150 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | PARTIAL | 1143 of 1150 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | PARTIAL | 384 of 1150 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T18:49:04Z |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `packages[].checksums[].checksumValue` | PARTIAL | 381 of 1150 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `-` | NOT EXPRESSIBLE | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | MISSING | 0 of 1150 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `packages[].licenseConcluded / licenseDeclared` | PARTIAL | 1146 of 1150 components; 4 NOASSERTION |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `-` | NOT EXPRESSIBLE | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T18:49:04Z |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `creationInfo.creators (Tool:)` | present | ort |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `creationInfo.creators (Tool: name-version)` | present | 99.0.0 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `packages[].name` | present | 1150 of 1150 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 1147 of 1150 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `packages[].originator or supplier` | PARTIAL | 933 of 1150 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | PARTIAL | 1143 of 1150 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `packages[].checksums[].checksumValue` | PARTIAL | 381 of 1150 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `packages[].checksums[].algorithm` | PARTIAL | 381 of 1150 components |
| 16 | Component License | CISA-LICENSE | 1 | `packages[].licenseConcluded / licenseDeclared` | PARTIAL | 1146 of 1150 components; 4 NOASSERTION |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | PARTIAL | 384 of 1150 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| C-DANGLING-DEP | error | 110 | relationships refer to elements that are not in the document | SPDXRef-Package-Crate-openleadr-client-0.2.8, SPDXRef-Package-Crate-openleadr-vtn-0.2.8, SPDXRef-Package-Crate-openleadr-wire-0.2.8 |
| Q-NOT-IN-GRAPH | info | 766 | components that take no part in the dependency graph | adler2, adler2, aho-corasick |

## 5. Findings

1 error, 12 warning, 5 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 217 of 1150 components. For example /packages/42 (axum): no supplier; /packages/43 (axum): no supplier.
- `F003` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 3 of 1150 components. For example /packages/1146 (.github/workflows/checks.yml): no versionInfo; /packages/1147 (.github/workflows/docker.yml): no versionInfo.
- `F004` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 7 of 1150 components. For example /packages/1144 (openleadr-vtn): no externalRefs (purl, cpe, swh, gitoid); /packages/1145 (openleadr-wire): no externalRefs (purl, cpe, swh, gitoid).
- `F005` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 766 of 1150 components. For example /packages/1 (adler2): no relationships[] entry; /packages/2 (adler2): no relationships[] entry.
- `F006` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F007` **note** CISA-AUTHOR-SIGNATURE (SBC012): [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F008` **note** CISA-GENERATION-CONTEXT (SBC012): [cisa-2026] SBOM Generation Context cannot be expressed in this SBOM format version.
- `F009` **note** CISA-SBOM-VERSION (SBC012): [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F010` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 3 of 1150 components. For example /packages/1146 (.github/workflows/checks.yml): no versionInfo; /packages/1147 (.github/workflows/docker.yml): no versionInfo.
- `F011` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 217 of 1150 components. For example /packages/42 (axum): no originator or supplier; /packages/43 (axum): no originator or supplier.
- `F012` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 7 of 1150 components. For example /packages/1144 (openleadr-vtn): no externalRefs (purl, cpe, swh, gitoid); /packages/1145 (openleadr-wire): no externalRefs (purl, cpe, swh, gitoid).
- `F013` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 769 of 1150 components. For example /packages/0 (adler2): no checksums; /packages/2 (adler2): no checksums.
- `F014` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 769 of 1150 components. For example /packages/0 (adler2): no checksums; /packages/2 (adler2): no checksums.
- `F015` **note** CISA-LICENSE (SBC011): [cisa-2026] Component License: marked NOASSERTION on 4 of 1150 components. For example /packages/1146/licenseDeclared (.github/workflows/checks.yml): 'NONE'; /packages/1147/licenseDeclared (.github/workflows/docker.yml): 'NONE'.
- `F016` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 766 of 1150 components. For example /packages/1 (adler2): no relationships[] entry; /packages/2 (adler2): no relationships[] entry.
- `F017` **error** C-DANGLING-DEP (SBC020): relationships refer to elements that are not in the document (110). For example /relationships/1220/spdxElementId: 'SPDXRef-Package-Crate-openleadr-client-0.2.8'; /relationships/1221/spdxElementId: 'SPDXRef-Package-Crate-openleadr-client-0.2.8'; /relationships/1222/spdxElementId: 'SPDXRef-Package-Crate-openleadr-client-0.2.8'.
- `F018` **note** Q-NOT-IN-GRAPH (SBC022): components that take no part in the dependency graph (766). For example /packages/1 (adler2): takes part in no declared depends-on or contains relationship; /packages/2 (adler2): takes part in no declared depends-on or contains relationship; /packages/4 (aho-corasick): takes part in no declared depends-on or contains relationship.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
