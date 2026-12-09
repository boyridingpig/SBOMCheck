# SBOM check report

## 1. What was checked

| | |
|---|---|
| Input | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/samples/sboms/nanomq.cdxgen13.cdx.json` |
| Input SHA-256 | `e40dd245243e3f26d3d93617cc68e8477b405e15d38827672f782f6c4e12be47` |
| SBOM file | `/home/claude/safeiot-supply-chain-pipeline/1_analysis_object/sbomcheck/samples/sboms/nanomq.cdxgen13.cdx.json` |
| SBOM format | CycloneDX 1.7 |
| Tool recorded in the SBOM | git, pnpm, cdxgen 13.8.0 |
| Components | 41 |
| Checked on | 2026-11-22T05:29:08Z |
| Checked by | sbomcheck 0.5.4 |

## 2. NTIA 2021

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | Supplier Name | NTIA-SUPPLIER-NAME | 1 | `components[].supplier.name` | MISSING | 0 of 41 components |
| 2 | Component Name | NTIA-COMPONENT-NAME | 1 | `components[].name` | present | 41 of 41 components |
| 3 | Version of the Component | NTIA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 29 of 41 components |
| 4 | Other Unique Identifiers | NTIA-UNIQUE-ID | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 41 of 41 components |
| 5 | Dependency Relationship | NTIA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | PARTIAL | 3 of 41 components |
| 6 | Author of SBOM Data | NTIA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | present | OWASP Foundation |
| 7 | Timestamp | NTIA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T09:15:59Z |
| 8 | Hash of the Component | NTIA-REC-HASH | 0 | `components[].hashes[].content` | MISSING | 0 of 41 components |
| 9 | Lifecycle Phase | NTIA-REC-LIFECYCLE | 0 | `metadata.lifecycles[].phase` | present | pre-build |
| 10 | Other Component Relationships | NTIA-REC-RELATIONSHIPS | 0 | `components[].pedigree (ancestors, descendants, variants)` | MISSING | 0 of 41 components |
| 11 | License Information | NTIA-REC-LICENSE | 0 | `components[].licenses` | MISSING | 0 of 41 components |

## 3. CISA 2026

| # | Field | Rule | Minimum element | Read from | Result | Detail |
|---|---|---|---|---|---|---|
| 1 | SBOM Author | CISA-AUTHOR | 1 | `metadata.authors[].name, metadata.manufacturer.name (1.6+)` | present | OWASP Foundation |
| 2 | SBOM Author Signature | CISA-AUTHOR-SIGNATURE | 1 | `signature` | MISSING | - |
| 3 | SBOM Data Format Name | CISA-FORMAT-NAME | 1 | `bomFormat` | present | CycloneDX |
| 4 | SBOM Data Format Version | CISA-FORMAT-VERSION | 1 | `specVersion` | present | 1.7 |
| 5 | SBOM Generation Context | CISA-GENERATION-CONTEXT | 1 | `metadata.lifecycles[].phase` | present | pre-build |
| 6 | SBOM Timestamp | CISA-TIMESTAMP | 1 | `metadata.timestamp` | present | 2026-11-17T09:15:59Z |
| 7 | SBOM Tool Name | CISA-TOOL-NAME | 1 | `metadata.tools` | present | git, pnpm, cdxgen |
| 8 | SBOM Tool Version | CISA-TOOL-VERSION | 1 | `metadata.tools` | MISSING | no version for: git, pnpm |
| 9 | SBOM Version | CISA-SBOM-VERSION | 1 | `version` | present | 1 |
| 10 | Component Name | CISA-COMPONENT-NAME | 1 | `components[].name` | present | 41 of 41 components |
| 11 | Component Version | CISA-COMPONENT-VERSION | 1 | `components[].version` | PARTIAL | 29 of 41 components |
| 12 | Component Producer | CISA-PRODUCER | 1 | `components[].manufacturer.name (1.6+)` | MISSING | 0 of 41 components |
| 13 | Component Identifiers | CISA-IDENTIFIERS | 1 | `components[].purl / cpe / swid / swhid / omniborId` | present | 41 of 41 components |
| 14 | Component Hash Value | CISA-HASH-VALUE | 1 | `components[].hashes[].content` | MISSING | 0 of 41 components |
| 15 | Component Hash Algorithm | CISA-HASH-ALGORITHM | 1 | `components[].hashes[].alg` | MISSING | 0 of 41 components |
| 16 | Component License | CISA-LICENSE | 1 | `components[].licenses` | MISSING | 0 of 41 components |
| 17 | Component Dependency Relationship | CISA-DEPENDENCY | 1 | `dependencies[] (dependsOn), nested components` | PARTIAL | 3 of 41 components |

## 4. Format and internal consistency

| Rule | Kind | Count | Finding | Examples |
|---|---|---|---|---|
| C-RESTATED-REF | suspicious | 2 | one element is written at several places with the same reference | pkg:npm/@cdxgen/cdxgen@13.8.0 |
| Q-NOT-IN-GRAPH | info | 38 | components that take no part in the dependency graph | CycloneDDS, openssl, ZeroMQ |
| Q-DEFAULT-AUTHOR | suspicious | 1 | SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM | OWASP Foundation |

## 5. Dependency mechanisms of the project and the generator's documentation

This comparison is not part of the NTIA / CISA minimum-element results above and does not count towards them.

Not evaluated: no source tree was given: the input is an SBOM and --source DIR was not used. The comparison needs the source tree of the software; give it with `--source DIR`.

## 6. Findings

0 error, 13 warning, 1 note.

- `F001` **warning** NTIA-SUPPLIER-NAME (SBC011): [ntia-2021] Supplier Name: missing on 41 of 41 components. For example /components/0 (CycloneDDS): no supplier; /components/1 (openssl): no supplier.
- `F002` **warning** NTIA-COMPONENT-VERSION (SBC011): [ntia-2021] Version of the Component: missing on 12 of 41 components. For example /components/0 (CycloneDDS): no version; /components/1 (openssl): no version.
- `F003` **warning** NTIA-DEPENDENCY (SBC011): [ntia-2021] Dependency Relationship: missing on 38 of 41 components. For example /components/0 (CycloneDDS): no dependencies[] entry; /components/1 (openssl): no dependencies[] entry.
- `F004` **warning** CISA-AUTHOR-SIGNATURE (SBC010): [cisa-2026] SBOM Author Signature is missing: the document carries no signature; the person running the generator must supply it.
- `F005` **warning** CISA-TOOL-VERSION (SBC010): [cisa-2026] SBOM Tool Version is missing (no version for: git, pnpm): tool git has no version; the generator is expected to write it.
- `F006` **warning** CISA-COMPONENT-VERSION (SBC011): [cisa-2026] Component Version: missing on 12 of 41 components. For example /components/0 (CycloneDDS): no version; /components/1 (openssl): no version.
- `F007` **warning** CISA-PRODUCER (SBC011): [cisa-2026] Component Producer: missing on 41 of 41 components. For example /components/0 (CycloneDDS): no manufacturer; /components/1 (openssl): no manufacturer.
- `F008` **warning** CISA-HASH-VALUE (SBC011): [cisa-2026] Component Hash Value: missing on 41 of 41 components. For example /components/0 (CycloneDDS): no hashes; /components/1 (openssl): no hashes.
- `F009` **warning** CISA-HASH-ALGORITHM (SBC011): [cisa-2026] Component Hash Algorithm: missing on 41 of 41 components. For example /components/0 (CycloneDDS): no hashes; /components/1 (openssl): no hashes.
- `F010` **warning** CISA-LICENSE (SBC011): [cisa-2026] Component License: missing on 41 of 41 components. For example /components/0 (CycloneDDS): no licenses; /components/1 (openssl): no licenses.
- `F011` **warning** CISA-DEPENDENCY (SBC011): [cisa-2026] Component Dependency Relationship: missing on 38 of 41 components. For example /components/0 (CycloneDDS): no dependencies[] entry; /components/1 (openssl): no dependencies[] entry.
- `F012` **warning** C-RESTATED-REF (SBC020): one element is written at several places with the same reference (2). For example /metadata/tools/components/2/bom-ref (component): 'pkg:npm/@cdxgen/cdxgen@13.8.0'; /annotations/0/annotator/component/bom-ref (component): 'pkg:npm/@cdxgen/cdxgen@13.8.0'.
- `F013` **note** Q-NOT-IN-GRAPH (SBC022): components that take no part in the dependency graph (38). For example /components/0 (CycloneDDS): takes part in no declared depends-on or contains relationship; /components/1 (openssl): takes part in no declared depends-on or contains relationship; /components/2 (ZeroMQ): takes part in no declared depends-on or contains relationship.
- `F014` **warning** Q-DEFAULT-AUTHOR (SBC021): SBOM author is the generator's default value (OWASP Foundation), not the party that produced this SBOM (1). For example /metadata/authors/0: 'OWASP Foundation'.

Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every instance of every finding with its JSON Pointer into the SBOM.

A field counted as present was not compared with the source code; its value may still be wrong. The report does not say whether the SBOM lists all of the software's dependencies.
