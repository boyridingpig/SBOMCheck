# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/demo-20261122T052908Z-886/input/demo-iot-gateway.tar.gz` |
| Input SHA-256 | `ddca2af263cc3c5ea9a05b424d71752a8a28022cdf9d695c60b2155e4734af25` |
| Generator chosen | syft 1.57.1 (binary from cache) |
| Format chosen | cyclonedx |
| Command | `syft scan dir:<source> -q -o cyclonedx-json=/home/claude/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/demo-20261122T052908Z-886/03-source-archive/sbom.syft-1.57.1.cdx.json` |
| SBOM file | `/home/claude/safeiot-supply-chain-pipeline/4_analysis_output/sbomcheck/runs/demo-20261122T052908Z-886/03-source-archive/sbom.syft-1.57.1.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | syft 1.57.1 |
| Components | 5 |
| Checked on | 2026-11-22T05:29:11Z |
| Checked by | sbomcheck 0.5.4 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `components[].supplier.name` | MISSING | 0 of 5 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `components[].name` | present | 5 of 5 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 3 of 5 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 3 of 5 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | MISSING | 0 of 5 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-22T00:29:12-05:00 |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `components[].hashes[].content` | PARTIAL | 1 of 5 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `metadata.lifecycles[].phase` | MISSING | - |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 5 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `components[].licenses` | MISSING | 0 of 5 components |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | MISSING | - |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `metadata.lifecycles[].phase` | MISSING | - |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-22T00:29:12-05:00 |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `metadata.tools` | present | syft |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `metadata.tools` | present | 1.57.1 |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `version` | present | 1 |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `components[].name` | present | 5 of 5 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 3 of 5 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `components[].manufacturer.name (1.6+)` | MISSING | 0 of 5 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `components[].purl / cpe / swid / swhid / omniborId` | PARTIAL | 3 of 5 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `components[].hashes[].content` | PARTIAL | 1 of 5 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `components[].hashes[].alg` | PARTIAL | 1 of 5 components |
| 16 | Component License | CISA-LICENSE | 1 | `components[].licenses` | MISSING | 0 of 5 components |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | MISSING | 0 of 5 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| Q-FILE-LEVEL | info | 1 | file-level entries listed as components | /tools/requirements.txt |

## 5. Dependency mechanisms of the project and the generator's documentation

This comparison is not part of the NTIA / CISA minimum-element results above and does not count towards them.

- Generator: syft 1.57.1
- Documentation read: syft 1.57.1 (anchore/syft, tag v1.57.1, commit a0c0d3890a9d); per-cataloger capability declarations (capabilities.yaml) in the official repository
- Mechanisms are recognised in the source tree by file name and pattern rules. Individual dependencies are not enumerated.

| Mechanism | Evidence in the source | Files | Generator documentation | Basis in the documentation |
|---|---|---|---|---|
| CMake find_package / pkg-config | `CMakeLists.txt:5` | 1 | `not-declared` | - |
| CMake FetchContent | `CMakeLists.txt:9` | 1 | `not-declared` | - |
| Python requirements file | `tools/requirements.txt` | 1 | `yes` | syft/pkg/cataloger/python/capabilities.yaml (python-package-cataloger) |

`yes`: the documentation declares that the generator reads it; `not-declared`: the documentation of that version does not mention it.

Each row compares the source tree with documentation. A mechanism the documentation does not declare is not shown to be unsupported by the generator, and no row says that a dependency is missing from the SBOM.

## 6. Findings

0 error, 18 warning, 1 note.

- `F001` **warning** NTIA-AUTHOR (SBC010): [ntia-2021] Author of SBOM Data is missing: no author is named; the person running the generator must supply it.
- `F002` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 5 of 5 components. For example /components/0 (cryptography): no supplier; /components/1 (paho-mqtt): no supplier.
- `F003` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 2 of 5 components. For example /components/3 (/tools/requirements.txt): no version; /metadata/component (/tmp/sbomcheck-u6de5tn8/demo-iot-gateway): no version.
- `F004` **warning** NTIA-UNIQUE-ID (SBC011): [ntia-2021] Other Unique Identifiers: missing on 2 of 5 components. For example /components/3 (/tools/requirements.txt): no purl / cpe / swid / swhid / omniborId; /metadata/component (/tmp/sbomcheck-u6de5tn8/demo-iot-gateway): no purl / cpe / swid / swhid / omniborId.
- `F005` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 5 of 5 components. For example /components/0 (cryptography): no dependencies[] entry; /components/1 (paho-mqtt): no dependencies[] entry.
- `F006` **warning** CISA-AUTHOR (SBC010): [cisa-2026] SBOM Author is missing: no author is named; the person running the generator must supply it.
- `F007` **warning** CISA-AUTHOR-SIGNATURE (SBC010): [cisa-2026] SBOM Author Signature is missing: the document carries no signature; the person running the generator must supply it.
- `F008` **warning** CISA-GENERATION-CONTEXT (SBC010): [cisa-2026] SBOM Generation Context is missing: no lifecycle phase is stated; the generator is expected to write it.
- `F009` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 2 of 5 components. For example /components/3 (/tools/requirements.txt): no version; /metadata/component (/tmp/sbomcheck-u6de5tn8/demo-iot-gateway): no version.
- `F010` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 5 of 5 components. For example /components/0 (cryptography): no manufacturer; /components/1 (paho-mqtt): no manufacturer.
- `F011` **warning** CISA-IDENTIFIERS (SBC011): [cisa-2026] Component Identifiers: missing on 2 of 5 components. For example /components/3 (/tools/requirements.txt): no purl / cpe / swid / swhid / omniborId; /metadata/component (/tmp/sbomcheck-u6de5tn8/demo-iot-gateway): no purl / cpe / swid / swhid / omniborId.
- `F012` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 4 of 5 components. For example /components/0 (cryptography): no hashes; /components/1 (paho-mqtt): no hashes.
- `F013` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 4 of 5 components. For example /components/0 (cryptography): no hashes; /components/1 (paho-mqtt): no hashes.
- `F014` **warning** CISA-LICENSE (SBC011): [cisa-2026] Component License: missing on 5 of 5 components. For example /components/0 (cryptography): no licenses; /components/1 (paho-mqtt): no licenses.
- `F015` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 5 of 5 components. For example /components/0 (cryptography): no dependencies[] entry; /components/1 (paho-mqtt): no dependencies[] entry.
- `F016` **note** Q-FILE-LEVEL (SBC022): file-level entries listed as components (1). For example /components/3 (/tools/requirements.txt): recorded with type file.
- `F017` **warning** SBC001: The project uses CMake find_package / pkg-config (1 file(s), e.g. CMakeLists.txt:5). syft 1.57.1 does not declare support before build: its documentation does not mention it. This is a statement about the documentation; whether the SBOM holds what is brought in this way was not checked. Declared by: cdxgen 12.8.6+.
- `F018` **warning** SBC001: The project uses CMake FetchContent (1 file(s), e.g. CMakeLists.txt:9). syft 1.57.1 does not declare support before build: its documentation does not mention it. This is a statement about the documentation; whether the SBOM holds what is brought in this way was not checked. Declared by: cdxgen 13.4.0+.
- `F019` **warning** SBC005: The project uses 2 C/C++ dependency mechanism(s), but none of the SBOM's 4 components has a C/C++ package type or a generic/VCS identifier.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
