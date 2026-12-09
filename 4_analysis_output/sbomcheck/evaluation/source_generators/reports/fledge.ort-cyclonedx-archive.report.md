# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/downloads/archives/fledge.tar.gz` |
| Input SHA-256 | `d862772cde6b0786200ee1148c9328395321a1f3fef4c61f1e1992fb7e24fcdd` |
| Generator chosen | ort 99.0.0 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `ort -P ort.analyzer.packageManagers.PIP.options.analyzeSetupPyInsecurely=false analyze -i <work>/ort-input/fledge -o <work>/ort-analyzer -f JSON && ort report -i <work>/ort-analyzer/analyzer-result.json -o <work>/ort-report -f CycloneDX -O CycloneDX=output.file.formats=json` |
| Source version control | none. ort was given a placeholder Git context: URL `https://sbomcheck.invalid/source-without-version-control/fledge`, revision `a20fc6dce1bfa47657e50760458383f815944ba2` (commit id recorded in the input archive) |
| Generator issues | 5, for example: GitHub Action failed to resolve dependencies for path '.github/workflows/checker.yml': IOException: Cannot run program "abom": Exec failed, error: 2 (No such file or directory) Caused by: IOException: (all in generator.log) |
| SBOM file | `/tmp/review/gen/out/fledge/ort-cyclonedx-archive/sbom.ort-99.0.0.cdx.json` |
| SBOM format | CycloneDX 1.6 |
| Tool recorded in the SBOM | OSS Review Toolkit 99.0.0 |
| Components | 88 |
| Checked on | 2026-11-17T18:35:55Z |
| Checked by | sbomcheck 0.4.1 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `components[].supplier.name` | MISSING | 0 of 88 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `components[].name` | present | 88 of 88 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 83 of 88 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 87 of 88 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | PARTIAL | 77 of 88 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T18:37:10Z |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `components[].hashes[].content` | PARTIAL | 76 of 88 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `metadata.lifecycles[].phase` | MISSING | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 88 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `components[].licenses` | PARTIAL | 68 of 88 components |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `specVersion` | present | 1.6 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `metadata.lifecycles[].phase` | MISSING | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T18:37:10Z |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `metadata.tools` | present | OSS Review Toolkit |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `metadata.tools` | present | 99.0.0 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `version` | present | 1 |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `components[].name` | present | 88 of 88 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 83 of 88 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `components[].manufacturer.name (1.6+) or supplier.name` | MISSING | 0 of 88 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 87 of 88 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `components[].hashes[].content` | PARTIAL | 76 of 88 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `components[].hashes[].alg` | PARTIAL | 76 of 88 components |
| 16 | Component License | CISA-LICENSE | 1 | `components[].licenses` | PARTIAL | 68 of 88 components |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | PARTIAL | 77 of 88 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| C-DANGLING-DEP | error | 2 | relationships refer to elements that are not in the document | PyPI::pyjwt[crypto]:2.15.1 |
| Q-NOT-IN-GRAPH | info | 11 | components that take no part in the dependency graph | .github/workflows/checker.yml, .github/workflows/plugin-deb.yml, .github/workflows/publish-apt-azure.yml |

## 5. Findings

1 error, 15 warning, 1 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 88 of 88 components. For example /components/0 (.github/workflows/checker.yml): no supplier; /components/1 (.github/workflows/plugin-deb.yml): no supplier.
- `F003` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 5 of 88 components. For example /components/0/version (.github/workflows/checker.yml): ''; /components/1/version (.github/workflows/plugin-deb.yml): ''.
- `F004` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 1 of 88 components. For example /metadata/component (fledge): no purl / cpe / swid / swhid / omniborId.
- `F005` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 11 of 88 components. For example /components/0 (.github/workflows/checker.yml): no dependencies[] entry; /components/1 (.github/workflows/plugin-deb.yml): no dependencies[] entry.
- `F006` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F007` **warning** CISA-AUTHOR-SIGNATURE (SBC010): [cisa-2026] SBOM Author Signature is missing: the document carries no signature; the person running the generator must supply it.
- `F008` **warning** CISA-GENERATION-CONTEXT (SBC010): [cisa-2026] SBOM Generation Context is missing: no lifecycle phase is stated; the generator is expected to write it.
- `F009` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 5 of 88 components. For example /components/0/version (.github/workflows/checker.yml): ''; /components/1/version (.github/workflows/plugin-deb.yml): ''.
- `F010` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 88 of 88 components. For example /components/0 (.github/workflows/checker.yml): no manufacturer or supplier; /components/1 (.github/workflows/plugin-deb.yml): no manufacturer or supplier.
- `F011` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 1 of 88 components. For example /metadata/component (fledge): no purl / cpe / swid / swhid / omniborId.
- `F012` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 12 of 88 components. For example /components/0 (.github/workflows/checker.yml): no hashes; /components/1 (.github/workflows/plugin-deb.yml): no hashes.
- `F013` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 12 of 88 components. For example /components/0 (.github/workflows/checker.yml): no hashes; /components/1 (.github/workflows/plugin-deb.yml): no hashes.
- `F014` **warning** CISA-LICENSE (SBC011): [cisa-2026] Component License: missing on 20 of 88 components. For example /components/0 (.github/workflows/checker.yml): no licenses; /components/1 (.github/workflows/plugin-deb.yml): no licenses.
- `F015` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 11 of 88 components. For example /components/0 (.github/workflows/checker.yml): no dependencies[] entry; /components/1 (.github/workflows/plugin-deb.yml): no dependencies[] entry.
- `F016` **error** C-DANGLING-DEP (SBC020): relationships refer to elements that are not in the document (2). For example /dependencies/21/ref: 'PyPI::pyjwt[crypto]:2.15.1'; /dependencies/20/dependsOn/1: 'PyPI::pyjwt[crypto]:2.15.1'.
- `F017` **note** Q-NOT-IN-GRAPH (SBC022): components that take no part in the dependency graph (11). For example /components/0 (.github/workflows/checker.yml): takes part in no declared depends-on or contains relationship; /components/1 (.github/workflows/plugin-deb.yml): takes part in no declared depends-on or contains relationship; /components/2 (.github/workflows/publish-apt-azure.yml): takes part in no declared depends-on or contains relationship.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
