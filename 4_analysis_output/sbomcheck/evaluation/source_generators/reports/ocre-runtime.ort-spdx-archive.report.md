# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/ocre-runtime.tar.gz` |
| Input SHA-256 | `a8d80ba8a2164da709534186cf919d065d471db8d4d34d63d0c3eaaa42f7f4b8` |
| Generator chosen | ort 99.0.0 (binary from cache) |
| Format chosen | spdx |
| Command | `ort -P ort.analyzer.packageManagers.PIP.options.analyzeSetupPyInsecurely=false analyze -i <work>/ort-input/ocre-runtime -o <work>/ort-analyzer -f JSON && ort report -i <work>/ort-analyzer/analyzer-result.json -o <work>/ort-report -f SpdxDocument -O SpdxDocument=output.file.formats=json -O SpdxDocument=spdxVersion=SPDX-2.3` |
| Source version control | none. ort was given a placeholder Git context: URL `https://sbomcheck.invalid/source-without-version-control/ocre-runtime`, revision `c21cc29faf2e4cc71a18ef08cf47bb9e263bda02` (commit id recorded in the input archive) |
| Generator issues | 8, for example: GitHub Action failed to resolve dependencies for path '.github/workflows/devcontainer-linux.yml': IOException: Cannot run program "abom": Exec failed, error: 2 (No such file or directory) Caused by: I (all in generator.log) |
| SBOM file | `/tmp/review/gen/out/ocre-runtime/ort-spdx-archive/sbom.ort-99.0.0.spdx.json` |
| SBOM format | SPDX 2.3 |
| Tool recorded in the SBOM | ort 99.0.0 |
| Components | 11 |
| Checked on | 2026-11-17T18:43:50Z |
| Checked by | sbomcheck 0.4.1 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `packages[].supplier` | MISSING | 0 of 11 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `packages[].name` | present | 11 of 11 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 1 of 11 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | MISSING | 0 of 11 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | MISSING | 0 of 11 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T18:44:02Z |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `packages[].checksums[].checksumValue` | MISSING | 0 of 11 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `-` | NOT EXPRESSIBLE | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)` | MISSING | 0 of 11 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 11 components; 11 NOASSERTION |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `creationInfo.creators (Person: / Organization:)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `-` | NOT EXPRESSIBLE | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `spdxVersion (prefix)` | present | SPDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `spdxVersion` | present | 2.3 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `-` | NOT EXPRESSIBLE | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `creationInfo.created` | present | 2026-11-17T18:44:02Z |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `creationInfo.creators (Tool:)` | present | ort |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `creationInfo.creators (Tool: name-version)` | present | 99.0.0 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `-` | NOT EXPRESSIBLE | - |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `packages[].name` | present | 11 of 11 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `packages[].versionInfo` | PARTIAL | 1 of 11 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `packages[].originator or supplier` | MISSING | 0 of 11 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `packages[].externalRefs (purl, cpe, swh, gitoid)` | MISSING | 0 of 11 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `packages[].checksums[].checksumValue` | MISSING | 0 of 11 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `packages[].checksums[].algorithm` | MISSING | 0 of 11 components |
| 16 | Component License | CISA-LICENSE | 1 | `packages[].licenseConcluded / licenseDeclared` | UNSPECIFIED | 0 of 11 components; 11 NOASSERTION |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `relationships[] (dependency and containment types)` | MISSING | 0 of 11 components |

## 4. Format and internal consistency

No issue found.

## 5. Findings

0 error, 12 warning, 4 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no supplier; /packages/2 (.github/workflows/formatting-checks.yml): no supplier.
- `F003` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 10 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no versionInfo; /packages/2 (.github/workflows/formatting-checks.yml): no versionInfo.
- `F004` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no externalRefs (purl, cpe, swh, gitoid); /packages/2 (.github/workflows/formatting-checks.yml): no externalRefs (purl, cpe, swh, gitoid).
- `F005` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no relationships[] entry; /packages/2 (.github/workflows/formatting-checks.yml): no relationships[] entry.
- `F006` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F007` **note** CISA-AUTHOR-SIGNATURE (SBC012): [cisa-2026] SBOM Author Signature cannot be expressed in this SBOM format version.
- `F008` **note** CISA-GENERATION-CONTEXT (SBC012): [cisa-2026] SBOM Generation Context cannot be expressed in this SBOM format version.
- `F009` **note** CISA-SBOM-VERSION (SBC012): [cisa-2026] SBOM Version cannot be expressed in this SBOM format version.
- `F010` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 10 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no versionInfo; /packages/2 (.github/workflows/formatting-checks.yml): no versionInfo.
- `F011` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no originator or supplier; /packages/2 (.github/workflows/formatting-checks.yml): no originator or supplier.
- `F012` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no externalRefs (purl, cpe, swh, gitoid); /packages/2 (.github/workflows/formatting-checks.yml): no externalRefs (purl, cpe, swh, gitoid).
- `F013` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no checksums; /packages/2 (.github/workflows/formatting-checks.yml): no checksums.
- `F014` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no checksums; /packages/2 (.github/workflows/formatting-checks.yml): no checksums.
- `F015` **note** CISA-LICENSE (SBC011): [cisa-2026] Component License: marked NOASSERTION on 11 of 11 components. For example /packages/1/licenseDeclared (.github/workflows/devcontainer-zephyr.yml): 'NONE'; /packages/2/licenseDeclared (.github/workflows/formatting-checks.yml): 'NONE'.
- `F016` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 11 of 11 components. For example /packages/1 (.github/workflows/devcontainer-zephyr.yml): no relationships[] entry; /packages/2 (.github/workflows/formatting-checks.yml): no relationships[] entry.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
