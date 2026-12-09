# sbomcheck — Evaluation results

Rule judgement was evaluated again with 0.5.5, which checks the syntax of a CPE identifier (up to
0.5.4 a malformed CPE counted as an identifier). On the 62 real SBOMs this changes nothing: all 2,646
CPE identifiers in them are well-formed. 0.5.4 turned the comparison of dependency mechanisms with
generator documentation on by default and changed no check. 0.5.3 changed two readings (the producer is the
creating party only; the SPDX generation context is read from the creator comment) and compares
`CISA-PRODUCER` with sbomqs on CycloneDX as well. 0.5.0 to 0.5.2 added the comparison of two SBOMs
and left the checks unchanged. The real cases stand as run with 0.4.2; their README says what the
two readings change on them.

sbomcheck is a checker, so its evaluation asks whether it judges rules correctly: whether it reports
that an SBOM violates a rule, where it does, and nothing else. It does not ask which dependencies a
project has; there is no ground truth of dependencies here, generator outputs are not merged into
one, and no number below speaks about the completeness of an SBOM.

| Part | Question | Ground truth | Result in one line |
|---|---|---|---|
| [`rules/`](rules/README.md) | Does the checker report the labelled violations, at their places, and no others? How do the earlier versions and other checkers do on the same samples? | 126 hand-labelled samples, 30 rules | sbomcheck 0.5.5: 186 of 186 labelled violations, no false report; 0.5.4: 176 found, 10 missed; 0.5.2: 170 found, 16 missed; 0.4.1: 165 found, 21 missed; 0.4.0: 162 found, 24 missed, 2 false; 0.3.0+local.2: 87 found, 70 missed, 13 false; on the rules they share, sbomqs 2.1.3 misses 36 and ntia-conformance-checker 6.0.0 misses 10 that sbomcheck reports |
| [`real_cases/`](real_cases/README.md) | What does it report on SBOMs of real IoT projects, and does that hold when read by hand? | none; eleven cases reviewed by hand, the official validators as a second opinion | no accuracy figure. Eight reviewed findings confirmed against the raw JSON, two are a matter of reading; 0.4.2 differs from 0.4.1 only by a new warning on the 12 cdxgen documents; where a validator can express the constraint it agrees with sbomcheck on all 62 files |
| [`source_generators/`](source_generators/README.md) | Do ORT and ScanCode.io run through the tool, in both formats, on real multi-language projects? | not an accuracy question | run with 0.4.1, the generators not run again for 0.4.2: 26 of 26 applicable runs completed and were checked, ORT on git checkouts, source archives and a plain directory; 18 not applicable; no failure |
| [`comparisons/`](comparisons/README.md) | How far do the SBOMs of one project agree across generators, generator versions, formats and inputs? (0.5.1) | none; agreement, not accuracy | 92 project pairs counted, 31 not (a side produced nothing). Same generator in two formats: syft and trivy identical (S = 1), ScanCode.io S = 0.02; cdxgen 12.8.6 against 13.8.0 mean S 0.78; ORT on checkout and archive identical; between generators mean S 0.001 to 0.63 |
| [`mechanism_docs/`](mechanism_docs/README.md) | Which dependency mechanisms do the projects use, and what does the documentation of each of the five generators declare about them? (0.5.10) | none; a comparison with documentation, no generator run and no SBOM | 20 pairs of project and mechanism on the six LF Edge projects, 16 of them C/C++ or IoT build-system mechanisms. Declared in full: Syft 1.57.1 4, Trivy 0.76.2 2, cdxgen 12.8.6 4 (and 4 in part), cdxgen 13.8.0 7 (and 5 in part), ORT 99.0.0 4, ScanCode.io 38.2.0 4. Of the 16, only cdxgen declares any |
| this file, below | Which minimum elements do Syft, Trivy and cdxgen fill in? (release 0.3.0) | none | kept as run with 0.3.0; not run again |

The 100 % on the labelled samples is to be read with its limit: the samples and the checker have
the same author. 0.4.0 and 0.4.1 each scored 100 % on the samples they were delivered with, and each
time an independent review then found misjudgements outside them: three, then two. They are fixed
in 0.4.1 and 0.4.2 and the samples now contain them. 0.5.2 scored 100 % as well; a comparison with
sbomqs then showed two of its readings to be wrong, which 0.5.3 corrects. 0.5.4 scored 100 % too,
and a review then found that it accepted a malformed CPE as an identifier, which 0.5.5 corrects. What the figure shows and what it does not is spelled out in
[`rules/README.md`](rules/README.md).

---

# Generator matrix of release 0.3.0 (run of 2026-11-17, not run again)

Six LF Edge projects at pinned commits, each packed with `git archive` and passed to
`sbomcheck check` once for each of six generator setups: 36 runs, all 36 completed. Generators ran
in pre-build mode. sbomcheck 0.3.0, Ubuntu 24.04.5, Python 3.13.18, Node.js 24.22.3 for both cdxgen
versions.

**These numbers are those of sbomcheck 0.3.0.** With 0.4.x some of them differ, because the described
component is now counted among the components and timestamps, roles and relationships are judged
more strictly; the differences on these 36 SBOMs are listed in
[`real_cases/real_verdicts.csv`](real_cases/README.md). The generated SBOMs are the same files.

Reproduce with `./pipeline_harness/sbomcheck/run.sh evaluate` (it now also runs the seventh project of
the manifest).

| File | Content |
|---|---|
| `pipeline_summary.csv` | One row per run: components, minimum elements fully present, those that are not, consistency findings |
| `reports/<project>.<generator>-<version>-<format>.report.md` | The report of each run |
| `coverage/*.csv` | Results of the optional `--coverage` check (section 2) |

## 1. Minimum elements per generator and format

A minimum element counts as fully present when the document carries it, or when every component
carries it.

| Generator | Format | NTIA 2021 minimum elements fully present | CISA 2026 minimum elements fully present | Projects where the SBOM has no components |
|---|---|---|---|---|
| syft 1.57.1 | cyclonedx | 2 / 7 | 7 / 17 | 0 / 6 |
| syft 1.57.1 | spdx | 6–7 / 7 | 10–11 / 17 | 0 / 6 |
| trivy 0.76.2 | cyclonedx | 1–3 / 7 | 6–8 / 17 | 4 / 6 |
| trivy 0.76.2 | spdx | 2–4 / 7 | 6–8 / 17 | 4 / 6 |
| cdxgen 12.8.6 | cyclonedx | 4–5 / 7 | 10–11 / 17 | 0 / 6 |
| cdxgen 13.8.0 | cyclonedx | 4–5 / 7 | 9–10 / 17 | 0 / 6 |

| Generator | Format | NTIA 2021 minimum elements not fully present in every project that has components |
|---|---|---|
| syft 1.57.1 | cyclonedx | Supplier Name, Dependency Relationship, Author of SBOM Data, Version of the Component (partial), Other Unique Identifiers (partial) |
| syft 1.57.1 | spdx | none |
| trivy 0.76.2 | cyclonedx | Supplier Name, Author of SBOM Data, Version of the Component (partial), Other Unique Identifiers (partial) |
| trivy 0.76.2 | spdx | Supplier Name, Version of the Component (partial), Other Unique Identifiers (partial) |
| cdxgen 12.8.6 | cyclonedx | Supplier Name, Dependency Relationship (missing or partial) |
| cdxgen 13.8.0 | cyclonedx | Supplier Name, Dependency Relationship (missing or partial) |

| Generator | Format | CISA 2026 minimum elements not fully present in every project that has components |
|---|---|---|
| syft 1.57.1 | cyclonedx | SBOM Author, SBOM Author Signature, SBOM Generation Context, Component Producer, Component License, Component Dependency Relationship, Component Version (partial), Component Identifiers (partial), Component Hash Value (partial), Component Hash Algorithm (partial) |
| syft 1.57.1 | spdx | Component Hash Value, Component Hash Algorithm, Component License (unspecified), SBOM Author Signature (not expressible), SBOM Generation Context (not expressible), SBOM Version (not expressible) |
| trivy 0.76.2 | cyclonedx | SBOM Author, SBOM Author Signature, SBOM Generation Context, Component Producer, Component Hash Value, Component Hash Algorithm, Component License, Component Version (partial), Component Identifiers (partial) |
| trivy 0.76.2 | spdx | Component Producer, Component Hash Value, Component Hash Algorithm, Component Version (partial), Component Identifiers (partial), Component License (unspecified), SBOM Author Signature (not expressible), SBOM Generation Context (not expressible), SBOM Version (not expressible) |
| cdxgen 12.8.6 | cyclonedx | SBOM Author Signature, Component Producer, Component Hash Value (missing or partial), Component Hash Algorithm (missing or partial), Component License (missing or partial), Component Dependency Relationship (missing or partial) |
| cdxgen 13.8.0 | cyclonedx | SBOM Author Signature, SBOM Tool Version, Component Producer, Component Hash Value (missing or partial), Component Hash Algorithm (missing or partial), Component License (missing or partial), Component Dependency Relationship (missing or partial) |

Observations:

- **The format changes the result for the same generator.** Syft 1.57.1 gives 2 of 7 NTIA minimum
  elements in CycloneDX and 6 to 7 in SPDX on the same projects: its SPDX output carries
  relationships and a supplier per package, its CycloneDX output does not.
- **SPDX 2.3 cannot express two CISA 2026 fields**: SBOM Author Signature and SBOM Version. The
  table above, made with 0.3.0, also lists SBOM Generation Context as not expressible; since 0.5.3
  it is read from the creator comment (SPDX 2.3.1 Annex L.2.2), which these documents do not have,
  so it is missing.
- **License in Syft's SPDX output is `NOASSERTION` on every component.** That value does not say
  whether the license is unknown or withheld, which CISA 2026 asks authors to distinguish.
- **"Author" is often the generator vendor's name**: "Anchore, Inc" in Syft's SPDX output,
  "aquasecurity" in Trivy's SPDX output, "OWASP Foundation" in cdxgen's output. The field counts
  as present and is flagged separately (`Q-DEFAULT-AUTHOR`).
- **Trivy 0.76.2 wrote an SBOM with no components for four of the six projects**, the C projects
  without a lockfile it reads. Component fields cannot be checked there.
- **No generator wrote an author signature.**
- cdxgen 13.8.0 lists helper tools (git, pnpm, go) without a version, so SBOM Tool Version is not
  fully present.

## 2. Optional check: generator coverage (`--coverage`)

Run on the 30 sample SBOMs with `eval/run_checks.py` and `eval/validate_declarations.py`; results
in `coverage/`. This check compares the dependency mechanisms found in the source tree with what
the generator's documentation declares.

Whether "the documentation declares at least one C/C++ mechanism the project uses" agrees with
"the SBOM holds at least one component that could be C/C++": 19 of 20 cases. The disagreeing case
is cdxgen 12.8.6 on client-sdk-fidoiot, whose SBOM lists the project's own CMake target
(`pkg:generic/client_sdk`) as a component; an earlier run of the same setup on 2026-11-16 did not
contain that component and gave 20 of 20. Where cdxgen labels how it found a component,
declaration and labelled output agreed in 8 of 8 cases. The sample is small.

## What was not evaluated

- There is no ground truth of dependencies for these projects. Nothing here measures how complete
  or how correct an SBOM is; no precision or recall is reported.
- Field values were not compared with the source code.
- This matrix makes no comparison with other SBOM checkers; [`rules/`](rules/README.md) does.
- No CBOM or AI-BOM was evaluated; sbomcheck has no checks for them.
