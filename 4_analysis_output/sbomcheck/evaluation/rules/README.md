# Rule judgement on labelled samples

Archived run of 2026-11-26 (UTC) on Ubuntu 24.04.5, x86_64, Python 3.13.18. The tool versions and commands for this run are recorded in [`rule_environment.json`](rule_environment.json).

The question: **does a checker report that an SBOM violates a rule, at the place where it does?**
The ground truth is the hand-written labels of
[`1_analysis_object/sbomcheck/rule_cases/`](../../../../1_analysis_object/sbomcheck/rule_cases/README.md):
126 samples, 30 scored rules. Nothing here concerns which dependencies a project really has.

```bash
./pipeline_harness/sbomcheck/run.sh evaluate rules
```

## Read this first

The checker and the labelled samples have the same author. The 100 % reported here measures
agreement with the labels on these documents. Independent review and comparison with other
checkers informed the cases for producer attribution, SPDX generation context and CPE syntax.

## How it is counted

The unit is one (sample, rule) pair. A pair is positive when the label says the rule is violated or
left unasserted in that sample. TP: labelled and reported. FN: labelled, not reported. FP: reported
without a label. Precision = TP / (TP + FP), recall = TP / (TP + FN).

Left out of the counts, and listed in the files:

| What | Why | Where |
|---|---|---|
| 12 rule pairs labelled `unscored`, and the validators' verdict on 2 samples | the correct outcome is a reading of the standard | `rule_case_results.csv`, outcome `unscored` |
| 109 pairs labelled `not_expressible` | whether a field the format cannot carry is a violation is a reading; compared by status only | `status_agreement.csv` |
| the 4 `version` samples | they are not rule cases; a tool is expected to refuse them | `version_gate.csv` |
| for an external tool: rules it does not implement, formats it does not read | not implementing a rule is not a miss | `baseline_rule_support.csv` |
| for any tool: samples it could not read | it gave no verdict on any rule | `could_not_read.csv` |

## Tools

| Tool | Version | Formats | Compared on |
|---|---|---|---|
| sbomcheck | [run record](rule_environment.json) | CycloneDX, SPDX | all 30 rules |
| sbomqs (Interlynk) | 2.1.3 | CycloneDX, SPDX | the 24 minimum-element rules: `compliance --ntia-2021` for NTIA, `compliance --cisa-2026` for CISA. A rule counts as reported for a document when any element of the matching data field scores below 10 |
| ntia-conformance-checker (SPDX project) | 6.0.0 | SPDX | the 7 NTIA rules and `C-DANGLING-DEP` (its unknown pointers) |
| cyclonedx-cli `validate` (CycloneDX project) | 0.33.1 | CycloneDX | one verdict per document, covering `FMT-SCHEMA` and `FMT-TIMESTAMP` |
| sbom-utility `validate` (CycloneDX project) | 0.18.1 | CycloneDX, SPDX | one verdict per document: `FMT-SCHEMA` and `FMT-TIMESTAMP` on CycloneDX, `FMT-SCHEMA` on SPDX (the SPDX 2.3 schema does not constrain `created`) |
| spdx-tools validation, as run by ntia-conformance-checker | 6.0.0 | SPDX | one verdict per document, covering the six format and consistency rules |

The external tools are fetched at these versions by `eval/fetch_baselines.py`; the exact commands
are in `baseline_rule_support.csv` and `rule_environment.json`.

## Results per rule

TP / FP / FN over the 122 rule samples. `–`: the tool does not implement the rule.

| Rule | sbomcheck | sbomqs 2.1.3 | ntia-checker 6.0.0 (SPDX only) |
|---|---|---|---|
| `NTIA-SUPPLIER-NAME` | 10 / 0 / 0 | 6 / 0 / 4 | 3 / 0 / 0 |
| `NTIA-COMPONENT-NAME` | 4 / 0 / 0 | 4 / 0 / 0 | 1 / 0 / 0 |
| `NTIA-COMPONENT-VERSION` | 3 / 0 / 0 | 3 / 0 / 0 | 2 / 0 / 0 |
| `NTIA-UNIQUE-ID` | 11 / 0 / 0 | 10 / 0 / 1 | 0 / 0 / 6 |
| `NTIA-DEPENDENCY` | 7 / 0 / 0 | 0 / 0 / 7 | 0 / 0 / 3 |
| `NTIA-AUTHOR` | 3 / 0 / 0 | 0 / 0 / 2 | 0 / 0 / 0 |
| `NTIA-TIMESTAMP` | 9 / 0 / 0 | 8 / 1 / 1 | 0 / 0 / 0 |
| `CISA-AUTHOR` | 6 / 0 / 0 | 4 / 0 / 1 | – |
| `CISA-AUTHOR-SIGNATURE` | 5 / 0 / 0 | 5 / 0 / 0 | – |
| `CISA-FORMAT-NAME` | 0 / 0 / 0 | 0 / 0 / 0 | – |
| `CISA-FORMAT-VERSION` | 0 / 0 / 0 | 0 / 0 / 0 | – |
| `CISA-GENERATION-CONTEXT` | 3 / 0 / 0 | 2 / 0 / 1 | – |
| `CISA-TIMESTAMP` | 9 / 0 / 0 | 8 / 1 / 1 | – |
| `CISA-TOOL-NAME` | 2 / 0 / 0 | 2 / 0 / 0 | – |
| `CISA-TOOL-VERSION` | 4 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-SBOM-VERSION` | 1 / 0 / 0 | 0 / 0 / 1 | – |
| `CISA-COMPONENT-NAME` | 4 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-COMPONENT-VERSION` | 3 / 0 / 0 | 3 / 0 / 0 | – |
| `CISA-PRODUCER` | 12 / 0 / 0 | 10 / 0 / 2 | – |
| `CISA-IDENTIFIERS` | 11 / 0 / 0 | 10 / 0 / 1 | – |
| `CISA-HASH-VALUE` | 11 / 0 / 0 | 3 / 0 / 7 | – |
| `CISA-HASH-ALGORITHM` | 6 / 0 / 0 | 5 / 0 / 0 | – |
| `CISA-LICENSE` | 5 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-DEPENDENCY` | 7 / 0 / 0 | 0 / 0 / 7 | – |
| `FMT-SCHEMA` | 18 / 0 / 0 | – | – |
| `FMT-TIMESTAMP` | 8 / 0 / 0 | – | – |
| `C-DUP-REF` | 6 / 0 / 0 | – | – |
| `C-DANGLING-DEP` | 9 / 0 / 0 | – | 2 / 1 / 1 |
| `C-HASH-LENGTH` | 5 / 0 / 0 | – | – |
| `C-PURL-SYNTAX` | 4 / 0 / 0 | – | – |
| **All its rules** | **186 / 0 / 0** | **95 / 2 / 36** | **8 / 1 / 10** |
| Pairs counted | 3539 | 2738 | 349 |
| Precision, recall | 1.000, 1.000 | 0.979, 0.725 | 0.889, 0.444 |

`CISA-FORMAT-NAME` and `CISA-FORMAT-VERSION` have no violating sample: a document without them is
not recognised as an SBOM at all. `FMT-SCHEMA` counts samples, not places; one of its 18 samples has
502 labelled places. Per-rule precision and recall are in `rule_metrics.csv`.

## The same pairs, tool against tool

Each external tool is compared on the pairs that were counted for it, and sbomcheck on exactly those
pairs (`rule_metrics_common.csv`).

| Compared on | Pairs | Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| sbomqs's rules | 2738 | sbomqs 2.1.3 | 95 | 2 | 36 | 0.979 | 0.725 |
|  |  | sbomcheck | 131 | 0 | 0 | 1.000 | 1.000 |
| ntia-checker's rules (SPDX) | 349 | ntia-checker 6.0.0 | 8 | 1 | 10 | 0.889 | 0.444 |
|  |  | sbomcheck | 18 | 0 | 0 | 1.000 | 1.000 |
| document validity (CycloneDX) | 67 | cyclonedx-cli 0.33.1 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck | 16 | 0 | 0 | 1.000 | 1.000 |
| document validity (both formats) | 119 | sbom-utility 0.18.1 | 22 | 1 | 0 | 0.957 | 1.000 |
|  |  | sbomcheck | 22 | 0 | 0 | 1.000 | 1.000 |
| document validity (SPDX) | 49 | spdx-tools via ntia-checker | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck | 19 | 0 | 0 | 1.000 | 1.000 |

## Places, statuses, formats, versions

| Check | Result | File |
|---|---|---|
| Labelled places that sbomcheck reports with the labelled status, at the labelled pointer or directly above or below it | 700 of 700 | `rule_places.csv` |
| Places sbomcheck reports for a scored rule without a label | 0 | `rule_places.csv` |
| `not_expressible` pairs reported as not expressible | sbomcheck: 109 of 109. sbomqs reports all 107 it covers as not met | `status_agreement.csv` |
| Facts stated in both formats and judged the same by sbomcheck | 31 of 31 | `cross_format.csv` |
| Unsupported versions (CycloneDX 1.3 and 2.0, SPDX 2.2 and 3.0) | sbomcheck refused all 4. sbomqs checked 3; ntia-checker checked the SPDX 2.2 and the SPDX 3.0 document as SPDX 2 | `version_gate.csv` |
| Rule samples a tool could not read | sbomcheck: 0. sbomqs: 3. ntia-checker: 10. sbom-utility: 1 (CycloneDX 1.7) | `could_not_read.csv` |

## Run time

One process per sample, wall clock, start-up included; seconds (`rule_runtime.csv`). This is checker
time only; no generator runs here.

| Tool | Samples | Total | Median per sample | Maximum |
|---|---|---|---|---|
| sbomcheck | 126 | 126.04 | 1.037 | 1.430 |
| sbomqs 2.1.3 (two runs per sample) | 126 | 12.31 | 0.098 | 0.280 |
| ntia-checker 6.0.0 | 56 | 15.26 | 0.275 | 0.368 |
| cyclonedx-cli 0.33.1 | 70 | 28.36 | 0.405 | 0.748 |
| sbom-utility 0.18.1 | 126 | 2.13 | 0.019 | 0.052 |

The start-up time includes loading the JSON Schema format checker used for CycloneDX validation.
Times on real SBOMs are in `../real_cases/real_sboms.csv`.

## CPE syntax

Five samples exercise `NTIA-UNIQUE-ID` and `CISA-IDENTIFIERS`, with ten labelled (sample, rule) pairs.

| Sample | The only identifier of tinycbor | sbomcheck | sbomqs 2.1.3 |
|---|---|---|---|
| `single-cpe-not-a-cpe.cdx`, `.spdx` | the CPE `foo` | reports it | reports it |
| `single-cpe-wrong-structure.cdx`, `.spdx` | `cpe:2.3:a:example:tinycbor`: the prefix, and three components where eleven are required | reports it | reports it |
| `single-cpe-uri-under-cpe23type.spdx` | a CPE 2.2 URI in a reference typed `cpe23Type` | reports it | misses it |

sbomcheck checks a CPE for syntax, offline and without the CPE dictionary: a CPE 2.3 formatted string or a
CPE 2.2 URI, with the two patterns of SPDX 2.3.1 Annex F.2.1 and F.2.2; an SPDX reference is read by
its declared type. A component whose only identifiers are malformed is reported as malformed, at the
identifier, with the value and the reason. sbomqs 2.1.3 reported the first two cases.

Against sbomqs's CISA 2026 report the 126 samples give 1910 CISA pairs on the 119 samples it reads (66
CycloneDX, 53 SPDX): sbomcheck 85 / 0 / 0, sbomqs 64 / 1 / 21 (TP / FP / FN).

One defect remains unreported. `single-malformed-cpe-beside-valid-purl` puts the CPE `foo` beside a
well-formed package URL. Neither identifier rule is violated, because one usable identifier is
enough, and sbomcheck has no rule that reports a malformed CPE for its own sake, as `C-PURL-SYNTAX`
does for a package URL. spdx-tools reports the SPDX sample as an invalid document (the locator of a
`cpe23Type` reference must match the pattern); cyclonedx-cli and sbom-utility accept both samples.
The validators' verdict on this pair is unscored.

## Component producer and SPDX generation context

sbomcheck reads the producer from `components[].manufacturer` (CycloneDX 1.6 and later) and from
`packages[].originator` (SPDX), and the generation context of an SPDX document from
`creationInfo.comment`. In `single-generation-context-unrelated-comment.spdx`, the comment names no
phase. sbomcheck reports the missing context; sbomqs accepts the comment.

The evaluation compares `CISA-PRODUCER` on CycloneDX as well as on SPDX. sbomqs 2.1.3 gives all
four components of `valid-base.cdx` a producer score of 10. In CycloneDX 1.4 and 1.5, which have no
`components[].manufacturer`, sbomcheck reports the producer as not expressible and sbomqs reports
it as missing. These pairs are compared by status only.

## Reference targets and uniqueness

sbomcheck registers every `bom-ref` with the type the schema gives the declaring object, resolves a
dependency only against components and services, and compares all declarations for uniqueness.
For example, `single-dependency-on-license.cdx` refers to a declared license where a component or
service is required. `single-duplicate-license-reference.cdx` repeats a `bom-ref` on a license.

One document is not scored: `boundary-tool-restated-as-annotator.cdx`, the generator written under
`metadata.tools.components` and again, identical, as the annotator of an annotation. Read literally
it violates the uniqueness of `bom-ref`; the reference still names one element. sbomcheck reports it
under `C-RESTATED-REF` as a warning and says in the rule table that this level is its own reading.

## What the comparison with other checkers supports

- **On the rules they share, sbomcheck reports every labelled violation that sbomqs or
  ntia-conformance-checker reports, and 36 and 10 more that they miss, with no false report of its
  own.** The misses of the two tools are not random; most come from a different reading or a
  coarser check. Both judge the dependency relationship once for the document rather than per
  component (14 pairs for sbomqs, 3 for ntia-conformance-checker). sbomqs accepts the creating party
  or `NOASSERTION` as supplier or producer (6), a non-hexadecimal or wrong-length hash (7),
  `metadata.supplier` or `metadata.manufacture` as the author (3), an SPDX `created` with a numeric
  offset (2), a CycloneDX document without `version` (1), an SPDX creator comment that names no
  generation phase (1) and a CPE 2.2 URI in an SPDX reference typed `cpe23Type` (2).
  ntia-conformance-checker does not report
  a package with no external identifier, with a malformed package URL or with a malformed CPE (6), nor
  `NONE` in the place of an element (1). Their false reports: sbomqs rejects the leap second `2016-12-31T23:59:60Z` (2);
  ntia-conformance-checker reports a declared external document reference as unknown (1).
- **On document validity**, sbomcheck agrees with cyclonedx-cli on 67 of 67 samples, with
  spdx-tools on 49 of 49, and with sbom-utility on 118 of 119. The one difference is the leap second, which sbom-utility's schema format check rejects and
  RFC 3339 allows.
- **Independent evidence varies by rule.** The external tools tested here provide no equivalent
  CycloneDX checks for `C-DUP-REF` and `C-DANGLING-DEP`. Independent review provided the outside
  assessment of these two rules.

## What it does not support

- **It is not an accuracy estimate for SBOMs in general.** The samples and the checker have the same
  author. Where the standards' text leaves room, they share a reading, so agreement there shows
  consistency with the rule table, not correctness. 12 pairs where that is plainly the case are
  unscored; others may remain. Cases absent from the sample set are outside this evaluation.
- The per-component reading of the dependency relationship is the largest single source of the
  difference to the other tools (17 of their 46 misses). A reader who takes the document-level reading
  should discount those.
- The samples are small and synthetic. They do not show how the rules behave on large documents
  with thousands of components; the [real cases](../real_cases/README.md) look at that separately,
  without labels and therefore without accuracy figures.
- The comparison of source mechanisms with generator documentation is outside these measurements.
- No generator is evaluated here, and no number says anything about the completeness of an SBOM.

## Files

| File | Content |
|---|---|
| `rule_case_results.csv` | every (tool, sample, rule): expected, reported, outcome |
| `rule_metrics.csv` | per tool and rule: pairs, TP, FP, FN, TN, precision, recall |
| `rule_metrics_common.csv` | each external tool and sbomcheck on the same pairs |
| `rule_places.csv` | sbomcheck: every labelled place and whether it was reported; every reported place without a label |
| `status_agreement.csv` | the `not_expressible` pairs |
| `cross_format.csv` | the 31 facts stated in both formats |
| `version_gate.csv` | what each tool did with the four unsupported versions |
| `could_not_read.csv` | samples on which a tool gave no verdict |
| `baseline_rule_support.csv` | which rules each tool is compared on, how its output is read, what it does not implement |
| `rule_runtime.csv`, `rule_environment.json` | run times; versions, commands, sample counts |

Paths inside the files are those of the machine the run was made on.
