# sbomcheck — Security Analysis

sbomcheck is an SBOM **checker**. Given an SBOM it answers four questions and shows the evidence for
each answer:

1. Does the SBOM satisfy the standard it is checked against (NTIA 2021, CISA 2026 minimum elements)?
2. Are its field values well-formed and valid for the format version it declares?
3. Is it consistent with itself?
4. Where in the document is the value each conclusion rests on?

It does not generate the SBOM's content, does not enumerate or recover dependencies, and does not say
whether the dependency list is complete. This directory holds the whole tool as one installable Python
package (MIT): the checks of this stage, and the unpacking, generator handling and parsing that
[stage 2](../../2_preprocess/sbomcheck/README.md) describes.

## What is checked

Every check is a **rule** with a stable identifier. The full table, with the standard's version and
status, the clause, the fields read in each format, and the condition, is
[`docs/rules.md`](docs/rules.md) (`sbomcheck rules`, `sbomcheck rules --json`).

| Rules | Count | Kind | Basis |
|---|---|---|---|
| `NTIA-…` | 7 + 4 | standard requirement; the 4 `NTIA-REC-…` are the standard's recommended fields and never produce a finding | NTIA 2021, sections IV and V |
| `CISA-…` | 17 | standard requirement | CISA 2026, Data Fields and Appendix A |
| `FMT-SCHEMA`, `FMT-TIMESTAMP` | 2 | format constraint | the official JSON schema of the declared version; RFC 3339 for CycloneDX, clause 6.9 for SPDX |
| `C-DUP-REF`, `C-RESTATED-REF`, `C-DANGLING-DEP`, `C-HASH-LENGTH`, `C-PURL-SYNTAX` | 5 | format constraint | uniqueness and resolution of references, digest lengths, the Package URL syntax |
| `C-PURL-VERSION`, `Q-…` | 7 | heuristic | sbomcheck's own observations; no standard says the document is wrong |

**Presence is one statement, validity another.** A field that is there with a value that cannot be
right is `MALFORMED`, with `present: true` and `valid: false` in `report.json`:

- A timestamp must name an instant in the form the format requires. `2026-99-99T25:61:61Z` is
  malformed; so is an SPDX `created` with a numeric offset.
- A signature is reported in three parts: present, structure valid (a JSON Signature Format object
  under the schema), cryptographically verified. sbomcheck does not verify signatures and says so; an
  object such as `{"unexpected": "value"}` is present and not a signature.
- A hash value must be hexadecimal; its length must match its algorithm.

**Format versions.** CycloneDX 1.4, 1.5, 1.6, 1.7 and SPDX 2.3, each read with its own schema and field
mapping. Any other version is refused. A field that a version cannot carry is `NOT EXPRESSIBLE`, not
missing.

**Results.** A document field is `present`, `MISSING`, `MALFORMED` or `NOT EXPRESSIBLE`. A component
field is counted over all components, the described one included: `present`, `PARTIAL`, `MISSING`,
`MALFORMED`, or `UNSPECIFIED` (SPDX `NOASSERTION`, or a declared license `NONE` without a conclusion).
The Result column of `report.md` writes every result in capitals (`PRESENT`, `NO COMPONENTS`);
`report.json` holds them in lower case (`present`, `no components`).

**The described (root) component is a component.** NTIA's *Framing Software Component Transparency*
(2nd edition, 2021) treats a product as a type of component, the primary component of its SBOM; CISA
2026 asks for the component data of the target component and of every enumerated subcomponent. So a
document that holds the described component and nothing else is judged on that one component: its
name is `PRESENT`, a version it does not carry is `MISSING`, and so on. One component is never
`PARTIAL`. That nothing else is listed is said separately and once per document, by the note
`Q-ROOT-ONLY` ("Only the root component is listed in the component inventory."); the note counts
towards no minimum element and says nothing about whether the software has dependencies.
`NO COMPONENTS` is kept for a document with nothing to judge: no described component and no listed
one. It comes before `NOT EXPRESSIBLE` there, and no finding is written about a component.

**Component count.** The terminal summary and `report.md` write the number of components with its two
parts, for example `22 (root: 1, additional: 21)`. The total counts the described component;
`additional` is every other component that is checked, the ones nested in the described component
included. They are not called dependencies, because a component record does not have to take part in
a declared dependency relationship. `report.json` keeps `sbom_summary.components` (the total, as
before) and adds `root_components` and `additional_components`, which sum to it.

## Evidence

Every instance of every finding carries: the rule, the status, the JSON Pointer (RFC 6901) of the
value in the SBOM, the raw value observed, the reason, and for a missing field the parent's pointer
with the name of the expected field.

| Output | What it holds |
|---|---|
| `report.json` | every instance, without a limit (`findings[].instances`, and per field in `conformance[].rows[].instances`), with pointer, line, observed value, reason. Judgements are made from the complete results; only `report.md` and SARIF shorten what they show |
| `report.md` | the tables per standard with the rule of each row; per finding a count and representative places |
| `report.sarif` | one result per finding with the specific rule as `ruleId`, the physical line and the JSON Pointer as logical location; rule metadata (kind, standard, clause) |

Findings also carry a class: `SBC010` document field, `SBC011` component field, `SBC012` not
expressible, `SBC013` format constraint, `SBC020`–`SBC022` consistency and observations.

## Files

| Path | Purpose |
|---|---|
| `src/sbomcheck/cli.py` | Command line: `check`, `compare`, `rules`, `tools`, `setup`; one run from input to reports, `status.json`, exit code |
| `src/sbomcheck/intake.py` | Input classification, input hash, safe unpacking (stage 2) |
| `src/sbomcheck/generators.py` | The generator capability table; finding, verifying and running Syft, Trivy, cdxgen, ORT, ScanCode.io (stage 2) |
| `src/sbomcheck/provision.py` | What ORT and ScanCode.io run on: release download with hash check, Java runtime, virtual environments |
| `src/sbomcheck/sbom_load.py` | CycloneDX and SPDX JSON into one model that keeps pointers, relationship types, roles and special values (stage 2) |
| `src/sbomcheck/schema_check.py`, `data/schemas/` | Validation against the official schemas (CycloneDX via `cyclonedx-python-lib`, SPDX 2.3 bundled) |
| `src/sbomcheck/conformance.py`, `data/rules.yaml` | The rules: profiles, format constraints, consistency; the rule mapping table |
| `src/sbomcheck/compare.py` | Comparison of two SBOMs by name, version and package URL; the similarity measure (below) |
| `src/sbomcheck/report.py`, `jsonpos.py` | Findings, `report.json`, `report.sarif`, `report.md` (fixed template, no LLM); pointer to line |
| `src/sbomcheck/coverage.py`, `detect_rules.py`, `mechanisms.py`, `support.py`, `data/tool_support.yaml` | The project's dependency mechanisms against the generator's documentation; runs whenever the source tree is at hand (below) |
| `src/sbomcheck/tools/bootstrap.py` | One setup for all five generators, used by the harness |
| `docs/rules.md`, `docs/generators.md` | The two tables as documents; generated, and kept identical by a test |
| `tests/` | 545 unit and end-to-end tests |
| `eval/` | The evaluations: `run_rule_cases.py`, `fetch_baselines.py`, `run_source_generators.py`, `run_real_cases.py`, `run_comparisons.py`, and the 0.3.0 generator matrix |
| `ci/` | Dockerfile and GitHub Actions example; not verified |

## Running

Use the harness, so that samples and output resolve to their stage directories:

```bash
./pipeline_harness/sbomcheck/run.sh                # example flow
./pipeline_harness/sbomcheck/run.sh check INPUT …  # your own input
./pipeline_harness/sbomcheck/run.sh test           # unit tests
```

The package can also be installed and used by itself:

```bash
pip install ./3_security_analysis/sbomcheck        # Python 3.9+
sbomcheck check sbom.json
sbomcheck check app.tar.gz --tool syft --format cyclonedx                 # Syft at its default version
sbomcheck check ./checkout --tool ort --format spdx
sbomcheck check https://github.com/lf-edge/ekuiper --tool syft --version 1.56.0 --format cyclonedx
sbomcheck compare a.cdx.json b.spdx.json
sbomcheck rules C-DANGLING-DEP
sbomcheck tools                      # each generator's default, downloaded and supported versions
```

It depends on PyYAML, `cyclonedx-python-lib[json-validation]`, `jsonschema` and `packageurl-python`.
Options, exit codes and failure handling are described in the
[harness README](../../pipeline_harness/sbomcheck/README.md).

## Comparing two SBOMs (`compare`)

`sbomcheck compare A B` compares the components of two SBOMs of the same software: from two
generators, two versions of one generator, or one generator writing CycloneDX and SPDX. Both are read
into the format-neutral model first. It writes `compare.json` (every pair and every unmatched
component, each with its place in its document) and `compare.md`.

- **Taking part**: every component except the described one, CycloneDX entries of type `file`, and
  entries with neither name nor package URL; each is counted apart. A package listed several times
  (same package URL type, namespace and name at the same version, the version being the component's
  own or else the one in its package URL) is one component.
- **Matching**, one to one: same package URL and version; same name and version; same package URL;
  same name. Package URLs are compared as normalized by packageurl-python without qualifiers, names
  without case, `v1.2.3` as `1.2.3`. Two components whose valid package URLs name different
  packages (another type, namespace or name) are never paired by name.
- **Similarity** `S = (same-version pairs + ½ · other pairs) / (|A| + |B| − pairs) = O · (1 + V) / 2`,
  with O the package overlap and V the version agreement among shared packages. S is 1 for the same
  packages at the same versions and 0 for no shared package; O, V and the package URL agreement are
  reported with it.

`compare` refuses (exit code 2) to write `compare.json` or `compare.md` over one of its inputs,
also through another spelling of the path or a link.

Neither side is ground truth. A component on one side only is not called missing or wrong. The
batch run over all projects is `run.sh evaluate compare`. It counts a project only when both runs
produced a readable SBOM with components, and lists failed runs (found from `status.json`) with the
reason. A run that failed before its generator ran records no generator; it is placed by the
generator, version and format its `config` asked for. Repeated runs with the same generator, version, format, kind of input and source snapshot
count as one: the latest that completed with an SBOM. Runs of the same kind of input with different
snapshots are not compared. Results are in
[`4_analysis_output/sbomcheck/evaluation/comparisons/`](../../4_analysis_output/sbomcheck/evaluation/comparisons/README.md).

## Dependency mechanisms and generator documentation

On by default since 0.5.4; `--no-coverage` turns it off, and `--coverage` is still accepted. Whenever
`check` has the source tree, it finds by fixed rules (file names and patterns) which dependency
mechanisms the tree uses (CMake `find_package`, FetchContent, git submodules, vendored directories,
`west.yml`, Yocto recipes, …) and looks up what the documentation of the generator version declares
about each (`data/tool_support.yaml`: Syft, Trivy and cdxgen; since 0.5.10 also ORT 99.0.0 and
ScanCode.io 38.2.0, the versions of the generator evaluation).

For ORT the table is read from the Analyzer page of its documentation, the definition files each
package manager plugin declares, and the package managers the Analyzer enables by default. For
ScanCode.io it is read from the pipeline sbomcheck runs (`inspect_packages:StaticResolver`) and the
supported package parsers page of the ScanCode Toolkit version that ScanCode.io release pins, limited
to the application package handlers that pipeline calls. Each row cites file and line at the release
tag. The entries are produced by `python -m sbomcheck.tools.extract_tool_support` (`--merge` adds
versions to the table and leaves the others as they are); `eval/run_mechanism_docs.py` compares
every project of the manifest with every generator version of the generation records, without
running a generator
([results](../../4_analysis_output/sbomcheck/evaluation/mechanism_docs/README.md)).

Two of the mechanisms are named "without lock". Since 0.5.11 a `Cargo.toml` is reported as such only
when no `Cargo.lock` applies to it: the one in the root of its workspace for a workspace member, the
one beside it for a package of no workspace. A lockfile somewhere else in the repository does not
count, and one inside a member directory does not lock the workspace. The manifests are read as text
and Cargo is not run, so this follows `members`, `exclude`, `package.workspace` and path dependencies
and nothing else Cargo may do. A manifest inside a workspace directory that is neither a member, nor
excluded, nor a path dependency of a member is judged as a package of its own. The other one,
`package.json without lock`, is still reported for every `package.json`, whether a lockfile applies to
it or not (a known limit).

| Input | What happens |
|---|---|
| source directory or source archive | runs after the SBOM is generated and checked |
| SBOM with `--source DIR` | runs; the generator and its version are read from the SBOM |
| SBOM alone | the minimum-element check runs as before; the report says `Not evaluated: no source tree was given` |
| a generator the support table does not cover, or an SBOM that names none | the mechanisms are listed with their evidence; the report says that they were not compared, and why |

`report.md` has a section and `report.json` a `coverage` block with: each mechanism, where it was
found (path, and line where there is one), the generator, the documentation version that was read
(repository, tag, commit) and what it declares: `yes`, `partial`, `not-declared`, `no`, `needs-build`,
`not-in-dir-scan` or `unknown-tool`. `coverage.status` is `evaluated`, `not_compared`,
`not_evaluated` or `off`.

How to read it:

- It compares source with documentation. `not-declared` does not show that the generator cannot
  read the mechanism, and nothing here says that a dependency is missing from the SBOM. Individual
  dependencies are never listed.
- It is no part of the NTIA / CISA minimum-element results: the same SBOM gets the same result for
  every minimum element with and without it.
- Its findings (`SBC001` to `SBC005`, `SBC030`) are listed with the others. With the default
  `--fail-on warning` its warnings count for the exit code; with `--fail-on error` they never do.
- Its results are not part of any accuracy figure of the checker.

## Extending

| To add | Where |
|---|---|
| A rule | an entry in `data/rules.yaml` (basis, fields, condition) and its check in `conformance.py`; it becomes a finding with its identifier automatically. Regenerate `docs/rules.md` |
| A standard, or a field of one | `PROFILES` and `FIELDS` in `conformance.py`, plus the rules in `data/rules.yaml` |
| A format version | `SUPPORTED` in `sbom_load.py`, its schema, and the fields that differ |
| A generator | an entry in `GENERATORS` and its steps in `build_plan` in `generators.py`. Regenerate `docs/generators.md` |
| A labelled sample | a `case(...)` in `1_analysis_object/sbomcheck/rule_cases/build_cases.py` |
| A test | `tests/`; `fake_generator` in `tests/test_sbom_and_scan.py` and `fake_runner` in `tests/test_source_generators.py` stand in for real generators |

## Readings and limits

Where a standard leaves room, the rule table marks the choice as sbomcheck's reading:

- **Identifiers** (NTIA Other Unique Identifiers, CISA Component Identifiers) are met by one usable
  identifier per component. A package URL must parse. A CPE must be well-formed (since 0.5.5): a CPE
  2.3 formatted string (`cpe:2.3:` and eleven components) or a CPE 2.2 URI (`cpe:/` and at most
  seven), checked for syntax only, without the CPE dictionary; an SPDX reference is read by its type
  (`cpe23Type`, `cpe22Type`). A component whose only identifier is malformed is reported as
  malformed, at the identifier, with the value. SWID, SWHID and OmniBOR identifiers are checked for
  presence only.
- **Component Producer (CISA 2026)** is met by the creating party only: CycloneDX `manufacturer`
  (from 1.6 on; 1.4 and 1.5 have no element for it and are reported as not expressible), SPDX
  `originator`. A supplier may be a distributor and does not count, whatever its name says; publisher
  and author do not count either. NTIA's **Supplier Name** is met by the supplier only.
- **SBOM Generation Context (CISA 2026)** of an SPDX 2.3 document is read from
  `creationInfo.comment`, where SPDX 2.3.1 Annex L.2.2 places it: one of Design, Source, Build,
  Analyzed, Deployed, Runtime, as a word of its own in any letter case. A comment that names none of
  them, or no comment, leaves the phase unstated.
- **Author** is a person or organization. `metadata.supplier` and, up to CycloneDX 1.5,
  `metadata.manufacture` describe the product and are not the author; a tool is not an author. A
  vendor-default author counts as present and is flagged by `Q-DEFAULT-AUTHOR`.
- **Dependency Relationship** is judged per component: it takes part in a declared dependency or
  containment relationship, or is declared to have none (SPDX `DEPENDS_ON NONE`, an empty CycloneDX
  `dependsOn`). Build tools, `provides`, and relationships that are only implied do not count.
  Whether the graph is complete is not checked.
- **License**: SPDX `licenseConcluded: NONE` is a statement and passes; `NOASSERTION`, and a declared
  `NONE` without a conclusion, are `UNSPECIFIED`.
- **Hash**: checked for presence, hexadecimal form and length. CISA 2026 defines the hash over the
  executable artifact; a source-package hash also passes.
- **Signature**: structure only. Nothing is verified cryptographically.
- An SBOM that lists nothing but the described component is judged on that component and gets the
  note `Q-ROOT-ONLY` (since 0.5.12; before, its component fields read `no components`). An SBOM with
  no component at all gets `no components` for component fields.
- The format and consistency checks run over every component: the listed ones, the described one and
  the components nested in it. One observation, `Q-FILE-LEVEL`, leaves the described component out.
- **References** (CycloneDX). Every `bom-ref` of the document is registered with its place and with
  what the declaring object is under the schema of the document's version: a component, a service, a
  license, an organization, a vulnerability and so on, wherever it stands. Two questions are asked of
  that registry, separately. *Uniqueness* (`C-DUP-REF`, error) compares every declaration with every
  other, whatever the objects are, and reports each declaring place. *Resolution* (`C-DANGLING-DEP`,
  error) is asked per relationship with that relationship's target types: `dependencies[].ref`,
  `dependsOn` and `provides` must name a component or a service; a `bom-ref` that only a license or
  an organization declares does not resolve, and the finding says which object declares it and where.
- **One object written twice** (`C-RESTATED-REF`, warning) is the one case taken out of `C-DUP-REF`:
  objects of the same type, identical in every field, at most one of them an entry of the inventory
  (`components`, `metadata.component`, `services`). cdxgen writes itself this way, as a tool and as
  the annotator of its annotation. Read literally the schema's sentence is violated there too; this
  level is sbomcheck's reading, and it is one line in `data/rules.yaml` to make it an error. Objects
  that differ in anything, and two inventory entries with one reference, are `C-DUP-REF`.
- Validation loads the official schemas at start-up; a run takes about one second longer than in
  0.3.0 for that reason.
