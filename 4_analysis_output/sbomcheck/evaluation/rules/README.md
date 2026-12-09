# Rule judgement on labelled samples

Run of 2026-11-26 (UTC), sbomcheck 0.5.5, Ubuntu 24.04.5, x86_64, Python 3.13.18.

The question: **does a checker report that an SBOM violates a rule, at the place where it does?**
The ground truth is the hand-written labels of
[`1_analysis_object/sbomcheck/rule_cases/`](../../../../1_analysis_object/sbomcheck/rule_cases/README.md):
126 samples, 30 scored rules. Nothing here concerns which dependencies a project really has.

```bash
./pipeline_harness/sbomcheck/run.sh evaluate rules
# with earlier versions for comparison (src/ directories, ':'-separated):
SBOMCHECK_PREVIOUS_SRC=/path/to/0.4.1/3_security_analysis/sbomcheck/src:/path/to/0.4.0/3_security_analysis/sbomcheck/src \
    ./pipeline_harness/sbomcheck/run.sh evaluate rules
```

## Read this first

Twice a version agreed with every label of the samples it was delivered with, and twice an
independent review then found misjudgements that those samples did not contain: three in 0.4.0 (96
samples), two in 0.4.1 (103 samples). Each time the fixes came with new samples, seven and seven. A
third time, a reviewer's comparison with sbomqs's CISA 2026 report showed two readings of 0.5.2 (110
samples) to be wrong, and one exclusion of this evaluation to rest on a false premise; 0.5.3 corrects
them and adds seven samples. A fourth time, a review of 0.5.4 (117 samples) found that a malformed CPE
counted as a component identifier; 0.5.5 checks the syntax of a CPE and adds nine samples. The 100 %
below is therefore of the same kind as before: agreement with a set written by the checker's
author. It shows that the checker does what its rule table says on these documents. It is not an
accuracy figure for SBOMs in general, and it does not show that no further misjudgement exists.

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
| sbomcheck | 0.5.5 | CycloneDX, SPDX | all 30 rules |
| sbomcheck, as delivered before the review of the CPE check (its rule judgement is that of 0.5.3; 0.5.4 changed no rule) | 0.5.4 | CycloneDX, SPDX | all 30 rules |
| sbomcheck, as delivered before the comparison with sbomqs (its rule judgement is that of 0.4.2; 0.5.0 to 0.5.2 changed no rule) | 0.5.2 | CycloneDX, SPDX | all 30 rules |
| sbomcheck, as delivered before the second review | 0.4.1 | CycloneDX, SPDX | all 30 rules |
| sbomcheck, as delivered before the first review | 0.4.0 | CycloneDX, SPDX | all 30 rules |
| sbomcheck, the earlier baseline | 0.3.0+local.2 | CycloneDX, SPDX | 28 rules (`FMT-SCHEMA` and `FMT-TIMESTAMP` did not exist) |
| sbomqs (Interlynk) | 2.1.3 | CycloneDX, SPDX | the 24 minimum-element rules: `compliance --ntia-2021` for NTIA, `compliance --cisa-2026` for CISA. A rule counts as reported for a document when any element of the matching data field scores below 10 |
| ntia-conformance-checker (SPDX project) | 6.0.0 | SPDX | the 7 NTIA rules and `C-DANGLING-DEP` (its unknown pointers) |
| cyclonedx-cli `validate` (CycloneDX project) | 0.33.1 | CycloneDX | one verdict per document, covering `FMT-SCHEMA` and `FMT-TIMESTAMP` |
| sbom-utility `validate` (CycloneDX project) | 0.18.1 | CycloneDX, SPDX | one verdict per document: `FMT-SCHEMA` and `FMT-TIMESTAMP` on CycloneDX, `FMT-SCHEMA` on SPDX (the SPDX 2.3 schema does not constrain `created`) |
| spdx-tools validation, as run by ntia-conformance-checker | 6.0.0 | SPDX | one verdict per document, covering the six format and consistency rules |

The external tools are fetched at these versions by `eval/fetch_baselines.py`; the exact commands
are in `baseline_rule_support.csv` and `rule_environment.json`.

## Results per rule

TP / FP / FN over the 122 rule samples. `–`: the tool does not implement the rule.

| Rule | sbomcheck 0.5.5 | sbomcheck 0.5.4 | sbomcheck 0.5.2 | sbomcheck 0.4.1 | sbomcheck 0.4.0 | sbomcheck 0.3.0+local.2 | sbomqs 2.1.3 | ntia-checker 6.0.0 (SPDX only) |
|---|---|---|---|---|---|---|---|---|
| `NTIA-SUPPLIER-NAME` | 10 / 0 / 0 | 10 / 0 / 0 | 10 / 0 / 0 | 10 / 0 / 0 | 10 / 0 / 0 | 6 / 0 / 4 | 6 / 0 / 4 | 3 / 0 / 0 |
| `NTIA-COMPONENT-NAME` | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 1 / 0 / 0 |
| `NTIA-COMPONENT-VERSION` | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 2 / 0 / 0 |
| `NTIA-UNIQUE-ID` | 11 / 0 / 0 | 6 / 0 / 5 | 6 / 0 / 5 | 6 / 0 / 5 | 6 / 0 / 5 | 2 / 0 / 9 | 10 / 0 / 1 | 0 / 0 / 6 |
| `NTIA-DEPENDENCY` | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 4 / 2 / 3 | 0 / 0 / 7 | 0 / 0 / 3 |
| `NTIA-AUTHOR` | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 1 / 0 / 2 | 0 / 0 / 2 | 0 / 0 / 0 |
| `NTIA-TIMESTAMP` | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 2 / 0 / 7 | 8 / 1 / 1 | 0 / 0 / 0 |
| `CISA-AUTHOR` | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 4 / 0 / 2 | 4 / 0 / 1 | – |
| `CISA-AUTHOR-SIGNATURE` | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 4 / 0 / 1 | 1 / 0 / 4 | 5 / 0 / 0 | – |
| `CISA-FORMAT-NAME` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | – |
| `CISA-FORMAT-VERSION` | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | – |
| `CISA-GENERATION-CONTEXT` | 3 / 0 / 0 | 3 / 0 / 0 | 1 / 0 / 2 | 1 / 0 / 2 | 1 / 0 / 2 | 1 / 0 / 2 | 2 / 0 / 1 | – |
| `CISA-TIMESTAMP` | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 2 / 0 / 7 | 8 / 1 / 1 | – |
| `CISA-TOOL-NAME` | 2 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | – |
| `CISA-TOOL-VERSION` | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-SBOM-VERSION` | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 0 / 0 / 1 | – |
| `CISA-COMPONENT-NAME` | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-COMPONENT-VERSION` | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | 3 / 0 / 0 | – |
| `CISA-PRODUCER` | 12 / 0 / 0 | 12 / 0 / 0 | 8 / 0 / 4 | 8 / 0 / 4 | 8 / 0 / 4 | 6 / 0 / 6 | 10 / 0 / 2 | – |
| `CISA-IDENTIFIERS` | 11 / 0 / 0 | 6 / 0 / 5 | 6 / 0 / 5 | 6 / 0 / 5 | 6 / 0 / 5 | 2 / 0 / 9 | 10 / 0 / 1 | – |
| `CISA-HASH-VALUE` | 11 / 0 / 0 | 11 / 0 / 0 | 11 / 0 / 0 | 11 / 0 / 0 | 11 / 0 / 0 | 5 / 0 / 5 | 3 / 0 / 7 | – |
| `CISA-HASH-ALGORITHM` | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | – |
| `CISA-LICENSE` | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | – |
| `CISA-DEPENDENCY` | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 7 / 0 / 0 | 4 / 2 / 3 | 0 / 0 / 7 | – |
| `FMT-SCHEMA` | 18 / 0 / 0 | 18 / 0 / 0 | 18 / 0 / 0 | 18 / 0 / 0 | 18 / 0 / 0 | – | – | – |
| `FMT-TIMESTAMP` | 8 / 0 / 0 | 8 / 0 / 0 | 8 / 0 / 0 | 8 / 0 / 0 | 8 / 0 / 0 | – | – | – |
| `C-DUP-REF` | 6 / 0 / 0 | 6 / 0 / 0 | 6 / 0 / 0 | 4 / 0 / 2 | 3 / 0 / 3 | 3 / 3 / 3 | – | – |
| `C-DANGLING-DEP` | 9 / 0 / 0 | 9 / 0 / 0 | 9 / 0 / 0 | 6 / 0 / 3 | 9 / 2 / 0 | 9 / 6 / 0 | – | 2 / 1 / 1 |
| `C-HASH-LENGTH` | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 5 / 0 / 0 | 3 / 0 / 2 | 3 / 0 / 2 | – | – |
| `C-PURL-SYNTAX` | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 4 / 0 / 0 | 2 / 0 / 2 | 2 / 0 / 2 | – | – |
| **All its rules** | **186 / 0 / 0** | **176 / 0 / 10** | **170 / 0 / 16** | **165 / 0 / 21** | **162 / 2 / 24** | **87 / 13 / 70** | **95 / 2 / 36** | **8 / 1 / 10** |
| Pairs counted | 3539 | 3539 | 3539 | 3539 | 3539 | 3241 | 2738 | 349 |
| Precision, recall | 1.000, 1.000 | 1.000, 0.946 | 1.000, 0.914 | 1.000, 0.887 | 0.988, 0.871 | 0.870, 0.554 | 0.979, 0.725 | 0.889, 0.444 |

`CISA-FORMAT-NAME` and `CISA-FORMAT-VERSION` have no violating sample: a document without them is
not recognised as an SBOM at all. `FMT-SCHEMA` counts samples, not places; one of its 18 samples has
502 labelled places. Per-rule precision and recall are in `rule_metrics.csv`.

## The same pairs, tool against tool

Each external tool is compared on the pairs that were counted for it, and sbomcheck on exactly those
pairs (`rule_metrics_common.csv`).

| Compared on | Pairs | Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| sbomqs's rules | 2738 | sbomqs 2.1.3 | 95 | 2 | 36 | 0.979 | 0.725 |
|  |  | sbomcheck 0.5.5 | 131 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.4 | 121 | 0 | 10 | 1.000 | 0.924 |
|  |  | sbomcheck 0.5.2 | 115 | 0 | 16 | 1.000 | 0.878 |
|  |  | sbomcheck 0.4.1 | 115 | 0 | 16 | 1.000 | 0.878 |
|  |  | sbomcheck 0.4.0 | 114 | 0 | 17 | 1.000 | 0.870 |
|  |  | sbomcheck 0.3.0+local.2 | 68 | 4 | 63 | 0.944 | 0.519 |
| ntia-checker's rules (SPDX) | 349 | ntia-checker 6.0.0 | 8 | 1 | 10 | 0.889 | 0.444 |
|  |  | sbomcheck 0.5.5 | 18 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.4 | 15 | 0 | 3 | 1.000 | 0.833 |
|  |  | sbomcheck 0.5.2 | 15 | 0 | 3 | 1.000 | 0.833 |
|  |  | sbomcheck 0.4.1 | 15 | 0 | 3 | 1.000 | 0.833 |
|  |  | sbomcheck 0.4.0 | 15 | 0 | 3 | 1.000 | 0.833 |
|  |  | sbomcheck 0.3.0+local.2 | 10 | 4 | 8 | 0.714 | 0.556 |
| document validity (CycloneDX) | 67 | cyclonedx-cli 0.33.1 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.5 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.4 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.2 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.1 | 16 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.0 | 16 | 0 | 0 | 1.000 | 1.000 |
| document validity (both formats) | 119 | sbom-utility 0.18.1 | 22 | 1 | 0 | 0.957 | 1.000 |
|  |  | sbomcheck 0.5.5 | 22 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.4 | 22 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.2 | 22 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.1 | 22 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.0 | 22 | 0 | 0 | 1.000 | 1.000 |
| document validity (SPDX) | 49 | spdx-tools via ntia-checker | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.5 | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.4 | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.5.2 | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.1 | 19 | 0 | 0 | 1.000 | 1.000 |
|  |  | sbomcheck 0.4.0 | 17 | 0 | 2 | 1.000 | 0.895 |
|  |  | sbomcheck 0.3.0+local.2 (4 of the 6 rules) | 8 | 4 | 11 | 0.667 | 0.421 |

sbomcheck 0.3.0+local.2 is not compared on the first two validity rows: it had neither schema nor
timestamp validation.

## Places, statuses, formats, versions

| Check | Result | File |
|---|---|---|
| Labelled places that sbomcheck 0.5.5 reports with the labelled status, at the labelled pointer or directly above or below it | 700 of 700 | `rule_places.csv` |
| Places sbomcheck 0.5.5 reports for a scored rule without a label | 0 | `rule_places.csv` |
| `not_expressible` pairs reported as not expressible | sbomcheck 0.5.5: 109 of 109. sbomqs reports all 107 it covers as not met | `status_agreement.csv` |
| Facts stated in both formats and judged the same by sbomcheck 0.5.5 | 31 of 31 | `cross_format.csv` |
| Unsupported versions (CycloneDX 1.3 and 2.0, SPDX 2.2 and 3.0) | sbomcheck 0.5.5, 0.5.4, 0.5.2, 0.4.1 and 0.4.0 refuse all 4. 0.3.0+local.2 refused 1 and checked 3 with the mapping of another version. sbomqs checked 3; ntia-checker checked the SPDX 2.2 and the SPDX 3.0 document as SPDX 2 | `version_gate.csv` |
| Rule samples a tool could not read | sbomcheck 0.5.5, 0.5.4, 0.5.2, 0.4.1 and 0.4.0: 0. sbomcheck 0.3.0+local.2: 2 (internal error on a wrong field type). sbomqs: 3. ntia-checker: 10. sbom-utility: 1 (CycloneDX 1.7) | `could_not_read.csv` |

## Run time

One process per sample, wall clock, start-up included; seconds (`rule_runtime.csv`). This is checker
time only; no generator runs here.

| Tool | Samples | Total | Median per sample | Maximum |
|---|---|---|---|---|
| sbomcheck 0.5.5 | 126 | 126.04 | 1.037 | 1.430 |
| sbomcheck 0.5.4 | 126 | 124.33 | 1.018 | 1.429 |
| sbomcheck 0.5.2 | 126 | 126.00 | 1.037 | 1.491 |
| sbomcheck 0.4.1 | 126 | 124.51 | 1.018 | 1.487 |
| sbomcheck 0.4.0 | 126 | 125.69 | 1.041 | 1.371 |
| sbomcheck 0.3.0+local.2 | 126 | 11.66 | 0.093 | 0.140 |
| sbomqs 2.1.3 (two runs per sample) | 126 | 12.31 | 0.098 | 0.280 |
| ntia-checker 6.0.0 | 56 | 15.26 | 0.275 | 0.368 |
| cyclonedx-cli 0.33.1 | 70 | 28.36 | 0.405 | 0.748 |
| sbom-utility 0.18.1 | 126 | 2.13 | 0.019 | 0.052 |

sbomcheck 0.4.x takes about one second longer per run than 0.3.0+local.2. Nearly all of it is
start-up: loading the JSON Schema format checker that the official CycloneDX validation depends on.
Keeping every schema error and every instance (0.4.1) and walking the document with its schema to
build the reference registry (0.4.2) did not change the time measurably; the slowest sample takes
1.43 s with 0.5.5. Times on real SBOMs are in
`../real_cases/real_sboms.csv`.

## What 0.5.5 changed against 0.5.4

The ten pairs on which 0.5.4 differs from the labels (`rule_case_results.csv`): five samples, each on
`NTIA-UNIQUE-ID` and `CISA-IDENTIFIERS`. Up to 0.5.4 only a package URL was checked for syntax; any
other identifier counted as soon as it was not empty.

| Sample | The only identifier of tinycbor | 0.5.4 | sbomqs 2.1.3 |
|---|---|---|---|
| `single-cpe-not-a-cpe.cdx`, `.spdx` | the CPE `foo` | missed | reports it |
| `single-cpe-wrong-structure.cdx`, `.spdx` | `cpe:2.3:a:example:tinycbor`: the prefix, and three components where eleven are required | missed | reports it |
| `single-cpe-uri-under-cpe23type.spdx` | a CPE 2.2 URI in a reference typed `cpe23Type` | missed | misses it |

0.5.5 checks a CPE for syntax, offline and without the CPE dictionary: a CPE 2.3 formatted string or a
CPE 2.2 URI, with the two patterns of SPDX 2.3.1 Annex F.2.1 and F.2.2; an SPDX reference is read by
its declared type. A component whose only identifiers are malformed is reported as malformed, at the
identifier, with the value and the reason. sbomqs 2.1.3 already reported the first two cases.

Against sbomqs's CISA 2026 report the 126 samples give 1910 CISA pairs on the 119 samples it reads (66
CycloneDX, 53 SPDX): sbomcheck 85 / 0 / 0, sbomqs 64 / 1 / 21 (TP / FP / FN).

One defect remains unreported. `single-malformed-cpe-beside-valid-purl` puts the CPE `foo` beside a
well-formed package URL. Neither identifier rule is violated, because one usable identifier is
enough, and sbomcheck has no rule that reports a malformed CPE for its own sake, as `C-PURL-SYNTAX`
does for a package URL. spdx-tools reports the SPDX sample as an invalid document (the locator of a
`cpe23Type` reference must match the pattern); cyclonedx-cli and sbom-utility accept both samples.
The validators' verdict on this pair is unscored.

## What 0.5.3 changed against 0.5.2

The six pairs on which 0.5.2 differs from the labels (`rule_case_results.csv`). A reviewer found both
readings by comparing sbomcheck 0.5.2 with sbomqs's CISA 2026 report:

| Sample | Rule | 0.5.2 | Cause |
|---|---|---|---|
| `single-supplier-without-creator.cdx`, `.spdx` | `CISA-PRODUCER` | missed | a supplier alone was accepted as the producer. CISA 2026 renamed Supplier Name because it was read as the distributor as well; the producer is the party that created the component |
| `single-distributor-without-producer.cdx`, `.spdx` | `CISA-PRODUCER` | missed | the same; the supplier named is a distributor |
| `single-generation-context-missing.spdx` | `CISA-GENERATION-CONTEXT` | not expressible | the field was held to have no element in SPDX 2.3. SPDX 2.3.1 Annex L.2.2 places it in the creator comment |
| `single-generation-context-unrelated-comment.spdx` | `CISA-GENERATION-CONTEXT` | not expressible | the same; the comment is there and names no phase |

0.5.3 reads the producer from `components[].manufacturer` (CycloneDX 1.6 and later) and from
`packages[].originator` (SPDX), and the generation context of an SPDX document from
`creationInfo.comment`. `single-supplier-without-creator` was unscored before, because 0.5.2 and sbomqs
read it differently; it is scored now. In CycloneDX 1.4 and 1.5, which have no
`components[].manufacturer`, 0.5.3 reports the producer as not expressible and sbomqs reports it as
missing; those pairs stay unscored. 0.4.1, 0.4.0 and 0.3.0+local.2 share the two readings of 0.5.2, so
the same six pairs count as misses for them.

The evaluation itself changed in one place. Up to 0.5.2 it did not compare `CISA-PRODUCER` with sbomqs
on CycloneDX, on the premise that sbomqs scores every CycloneDX component 0. sbomqs 2.1.3 scores the
four components of `valid-base.cdx` 10. The exclusion is removed:

| Samples and labels | CISA pairs compared with sbomqs | sbomcheck TP / FP / FN | sbomqs TP / FP / FN |
|---|---|---|---|
| the 110 of 0.5.2, with the exclusion | 1557 on 103 samples | 69 / 0 / 0 | 50 / 1 / 19 |
| the 110 of 0.5.2, exclusion removed (56 pairs restored: 51 not violated, 5 violated) | 1613 on 103 samples | 74 / 0 / 0 | 55 / 1 / 19 |
| the 117 of 0.5.3 | 1767 on 110 samples (62 CycloneDX, 48 SPDX) | 80 / 0 / 0 | 60 / 1 / 20 |

The first two rows were made with sbomcheck 0.5.2 and are not in the files here. sbomqs's one new
miss is `single-generation-context-unrelated-comment.spdx`: it accepts a creator comment that names no phase.

## What 0.4.2 changed against 0.4.1

Five of the pairs on which 0.4.1 differs from the labels, all from the second review
(`rule_case_results.csv`):

| Sample | Rule | 0.4.1 | Cause |
|---|---|---|---|
| `single-dependency-on-license.cdx` | `C-DANGLING-DEP` | missed | a reference in `dependencies` was accepted when any object of the document declared it; here a license does |
| `single-dependency-on-organization.cdx` | `C-DANGLING-DEP` | missed | the same, with a supplier organization, which the registry had recorded as a component because it stood inside one |
| `single-dependency-entry-for-vulnerability.cdx` | `C-DANGLING-DEP` | missed | the same, for `ref` and `provides`, with a vulnerability |
| `single-duplicate-tool-component-reference.cdx` | `C-DUP-REF` | missed | uniqueness was compared among components and services of the inventory only; a component listed as a tool was left out |
| `single-duplicate-license-reference.cdx` | `C-DUP-REF` | missed | the same, with a license |

The first three are a regression of 0.4.1: 0.4.0 and 0.3.0+local.2 report them, because they knew no
declarations other than components and top-level services. For the same reason both wrongly report
`boundary-dependency-entry-for-tool-service.cdx`, and both miss the two duplicates.

0.4.2 registers every `bom-ref` with the type the schema gives the declaring object, resolves a
dependency only against components and services, and compares all declarations for uniqueness.

One document is not scored: `boundary-tool-restated-as-annotator.cdx`, the generator written under
`metadata.tools.components` and again, identical, as the annotator of an annotation. Read literally
it violates the uniqueness of `bom-ref`; the reference still names one element. 0.4.2 reports it
under `C-RESTATED-REF` as a warning and says in the rule table that this level is its own reading.
0.4.1 and earlier report nothing there.

## What 0.4.1 changed against 0.4.0

The seven pairs from the first review on which 0.4.0 differs from the labels:

| Sample | Rule | 0.4.0 | Cause |
|---|---|---|---|
| `boundary-nested-service-reference.cdx` | `C-DANGLING-DEP` | reported, wrongly | only top-level services were collected as declared references |
| `single-duplicate-nested-service-reference.cdx` | `C-DUP-REF` | missed | the same |
| `single-signature-behind-many-schema-errors.cdx` | `CISA-AUTHOR-SIGNATURE` | missed: signature called well-formed | the signature was judged from a schema result cut off after 500 errors |
| `single-described-component-purl-syntax.cdx`, `.spdx` | `C-PURL-SYNTAX` | missed | the package URL and hash checks ran over the listed components only |
| `single-described-component-hash-length.cdx`, `.spdx` | `C-HASH-LENGTH` | missed | the same |

## What changed against 0.3.0+local.2

Its 70 misses and 13 false reports on these samples, by cause:

| Cause | Missed | Falsely reported |
|---|---|---|
| A timestamp that names no instant, or not in the form the format requires, was accepted | 14 | |
| An object that is not a signature was accepted as one | 4 | |
| Publisher, author, manufacturer or originator was accepted in place of the supplier | 6 | |
| `metadata.supplier` or `metadata.manufacture` was taken as the SBOM author | 4 | |
| `provides` and `BUILD_TOOL_OF` counted as a dependency; a `NOASSERTION` target counted as one | 6 | |
| A package URL that does not parse, or a hash of the wrong length, satisfied its minimum element | 13 | |
| The package URL and hash checks skipped the described component | 4 | |
| A reference declared twice, once by a nested service, a tool component or a license, was not seen | 3 | |
| A supplier alone was accepted as the producer; the SPDX generation context was reported as not expressible | 6 | |
| A malformed CPE was accepted as an identifier | 10 | |
| Components without `bom-ref` and with the same name and version were reported as duplicate references | | 3 |
| SPDX `NONE` and `NOASSERTION` targets, a declared external document reference, a nested service and a service listed as a tool were reported as dangling | | 6 |
| Nested components and components without `bom-ref` were reported as lacking a relationship | | 4 |
| Two samples with a wrong field type ended in an internal error | (not counted) | |

## What the comparison with other checkers supports

- **On the rules they share, sbomcheck 0.5.5 reports every labelled violation that sbomqs or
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
- **On document validity, sbomcheck agrees with the official validators on every sample they
  could judge**: with cyclonedx-cli on 67 of 67, with spdx-tools on 49 of 49, with sbom-utility on 118
  of 119. The one difference is the leap second, which sbom-utility's schema format check rejects and
  RFC 3339 allows.
- **Comparison and review corrected the labels and the checker five times.** sbomqs was right
  about a component whose only identifier is a malformed package URL. The first independent review
  was right about three more misjudgements, the second about two. A comparison with sbomqs's CISA
  2026 report was right about two readings: sbomqs reads the producer from the creating party only and
  the SPDX generation context from the creator comment, as 0.5.3 now does. A review of 0.5.4 was right
  that a malformed CPE is no identifier, which sbomqs already reported for two of the three forms
  tried. Each time the checker had agreed with all labels beforehand. None of the external tools implements the two reference rules on
  CycloneDX, and JSON Schema cannot express them, so on those rules the reviews are the only outside
  view there has been.

## What it does not support

- **It is not an accuracy estimate for SBOMs in general.** The samples and the checker have the same
  author. Where the standards' text leaves room, they share a reading, so agreement there shows
  consistency with the rule table, not correctness. 12 pairs where that is plainly the case are
  unscored; others may remain. And where the author did not think of a case, neither the labels nor
  the checker cover it: that is how 0.4.0 scored 100 % with three misjudgements in it, 0.4.1
  with two, 0.4.2 to 0.5.2 with two readings that did not hold, and 0.5.3 and 0.5.4 with a
  CPE check that looked at nothing but presence.
- The per-component reading of the dependency relationship is the largest single source of the
  difference to the other tools (17 of their 46 misses). A reader who takes the document-level reading
  should discount those.
- The samples are small and synthetic. They do not show how the rules behave on large documents
  with thousands of components; the [real cases](../real_cases/README.md) look at that separately,
  without labels and therefore without accuracy figures.
- `--coverage` results are not part of any number here.
- No generator is evaluated here, and no number says anything about the completeness of an SBOM.

## Files

| File | Content |
|---|---|
| `rule_case_results.csv` | every (tool, sample, rule): expected, reported, outcome |
| `rule_metrics.csv` | per tool and rule: pairs, TP, FP, FN, TN, precision, recall |
| `rule_metrics_common.csv` | each external tool and sbomcheck on the same pairs |
| `rule_places.csv` | sbomcheck 0.5.5: every labelled place and whether it was reported; every reported place without a label |
| `status_agreement.csv` | the `not_expressible` pairs |
| `cross_format.csv` | the 31 facts stated in both formats |
| `version_gate.csv` | what each tool did with the four unsupported versions |
| `could_not_read.csv` | samples on which a tool gave no verdict |
| `baseline_rule_support.csv` | which rules each tool is compared on, how its output is read, what it does not implement |
| `rule_runtime.csv`, `rule_environment.json` | run times; versions, commands, sample counts |

Paths inside the files are those of the machine the run was made on.
