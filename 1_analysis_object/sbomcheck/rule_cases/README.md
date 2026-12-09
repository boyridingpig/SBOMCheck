# Labelled rule samples

Small SBOMs with a known answer to one question: **does this document violate this rule, and where?**
They are the ground truth for evaluating a checker's rule judgement. They say nothing about which
dependencies a project has, and no sample was produced by merging generator outputs.

| File | Content |
|---|---|
| `build_cases.py` | The samples and their labels, written by hand. Running it rewrites `samples/` and `labels.csv`; it does not run any checker |
| `samples/*.cdx.json`, `samples/*.spdx.json` | 126 documents: 70 CycloneDX (1.4 to 1.7), 56 SPDX 2.3 |
| `labels.csv` | One row per expected outcome: sample, format, group, rule, expected status, JSON Pointer, pair, regression note, basis |

## How a sample is made

Two base documents, one per format, describe the same product (`sensor-gateway` with three libraries)
and satisfy every scored rule the format can express. A sample is a base document plus one deliberate
change, or a few. Its label is what that change means under the standard or the format specification,
with the clause it rests on in the `basis` column.

| Group | Samples | What they are |
|---|---|---|
| `valid` | 5 | nothing is wrong (both formats; CycloneDX 1.4, 1.5, 1.6, 1.7) |
| `boundary` | 21 | nothing is wrong, but the document holds something a checker easily misreads: components without `bom-ref`, `provides`, `DEPENDS_ON NONE`, `DEV_DEPENDENCY_OF`, an external document reference, a reference to a nested service or to a service listed as a tool, a leap second, a distributor named as supplier beside the creating party, a generation phase stated inside a sentence, a CPE 2.2 URI as the only identifier; and one document on which the outcome is a reading (a tool restated as the annotator, below) |
| `single` | 92 | one fact is wrong |
| `multi` | 4 | several facts are wrong at once |
| `version` | 4 | CycloneDX 1.3 and 2.0, SPDX 2.2 and 3.0: outside the supported versions, expected to be refused |

39 samples are marked `regression`: 17 reproduce a misjudgement of sbomcheck 0.3.0+local.2, 6 one of
sbomcheck 0.4.0, 3 one of sbomcheck 0.4.1, 8 one of the two readings 0.5.3 changed, 5 the malformed CPE that 0.5.4 accepted (below). 31 facts are stated once in each format (`pair`); both samples of a pair
must lead to the same conclusion.

## Labels

| Expected | Meaning |
|---|---|
| `pass` | (rule `*`) no scored rule reports anything for this sample |
| `violation` | the rule is violated at the pointer: a field is missing, malformed or inconsistent. For a missing field the pointer is the parent object |
| `unspecified` | the document explicitly makes no assertion there (SPDX `NOASSERTION`) |
| `not_expressible` | the format version has no element for the field |
| `refused` | the format version is unsupported; the document must be refused, not checked with another version's mapping |
| `unscored` | the correct outcome depends on a reading of the standard; the pair is left out of all counts |

Every scored rule without a label for a sample is expected to report nothing. 30 rules are scored: the
24 minimum-element rules of NTIA 2021 and CISA 2026 and the six format and consistency rules
(`FMT-SCHEMA`, `FMT-TIMESTAMP`, `C-DUP-REF`, `C-DANGLING-DEP`, `C-HASH-LENGTH`, `C-PURL-SYNTAX`).
NTIA's four recommended fields and the heuristics (`Q-…`, `C-PURL-VERSION`) are not scored.

## How the labels were kept independent of the checker

- Each label is derived from the text of the standard or the format specification and written before
  the sample is run. The script that writes the samples does not import sbomcheck.
- The `FMT-SCHEMA` labels were compared with the official validators (the CycloneDX JSON schemas via
  `cyclonedx-python-lib`, the SPDX 2.3 JSON schema). Two sample designs were corrected because of it:
  two byte-identical components violate the schema's `uniqueItems`, so the "twins" now differ in
  their hash. That comparison is repeated by `tests/test_rule_cases.py`.
- Two labels were changed after the first comparison with sbomqs, which was right where the first
  labels (and the checker) were not: a component whose only identifier is a package URL that does not
  parse has no usable identifier (`single-purl-syntax`), and a "SHA-256" value of four characters is
  not a hash value (`single-hash-wrong-length`). Before that change sbomcheck agreed with every label;
  the comparison with another checker is what exposed the shared blind spot.
- Seven samples were added after an independent review of 0.4.0 found three misjudgements that the
  set did not contain, although 0.4.0 agreed with every label it did contain: an invalid signature
  behind more than 500 schema errors, a reference declared by a service nested in a service, and
  package URL and hash checks that skipped the described component. The review, not this set, found
  them; the set now holds them so that they stay found.
- Seven more were added after the review of 0.4.1, which found two misjudgements about references,
  again outside the set: a dependency was accepted when its target was the `bom-ref` of a license or
  of a supplier organization, and a component listed as a tool was left out of the uniqueness
  comparison. Five samples hold violations (a dependency on a license, on an organization, a
  dependency entry for a vulnerability; a tool component and a license that each declare the
  reference of a listed component), one a legal reference to a service listed as a tool, and one is
  unscored: the generator written under `metadata.tools.components` and again, identical, as the
  annotator of an annotation.
- Seven more were added with 0.5.3, after a reviewer compared 0.5.2 with sbomqs's CISA 2026 report and
  two readings did not hold. A supplier alone was accepted as CISA's Component Producer: two samples
  name a distributor as the supplier of tinycbor without a creating party (violation), two name it
  beside the creating party (both rules met), and `single-supplier-without-creator`, unscored until
  then, is scored as a violation. The SPDX generation context was reported as not expressible: SPDX
  2.3.1 Annex L.2.2 places it in the creator comment, so the SPDX base document now states `Source`,
  one sample states the phase inside a sentence, one has an unrelated comment and one has none.
- Nine more were added with 0.5.5, after a review found that a malformed CPE counted as an identifier:
  up to 0.5.4 only a package URL was checked for syntax. In the base documents the only identifier of
  tinycbor is a CPE. Five samples make it malformed (the string `foo`; `cpe:2.3:a:example:tinycbor`,
  which has the prefix and three of eleven components; in SPDX, a CPE 2.2 URI under `cpe23Type`), two
  make it a well-formed CPE 2.2 URI (no violation), and two put a malformed CPE beside the well-formed
  package URL of libmqtt. There neither identifier rule is violated, because one usable identifier is
  enough; but the malformed CPE is still a defect that no rule of sbomcheck reports, and spdx-tools
  calls the SPDX document invalid. The document-level verdict of the validators is unscored on that
  pair (`DOCUMENT-VALID` in `labels.csv`).
- Where the correct outcome is a reading of the standard rather than its text, the pair is `unscored`
  and the `basis` says which reading sbomcheck takes. This applies to 12 pairs: whether a tool-only
  SPDX creator is an NTIA author; whether CISA's Component Producer is unmet or not expressible in
  CycloneDX 1.4 and 1.5, which have no `manufacturer` on components; whether the text
  `NOASSERTION` in `versionInfo` is a version; whether a concluded license `NONE` meets CISA's
  Component License; whether an RFC 9557 zone suffix is acceptable where the format asks for RFC 3339; whether one
  CycloneDX object written at two places with the same `bom-ref` breaks the uniqueness of `bom-ref`
  (read literally it does; sbomcheck reports it under `C-RESTATED-REF`, one level lower).
- The base documents name both supplier and creating party on every component, and give the
  described component every field, so that a sample does not depend on which of them a checker reads.

**What these samples cannot show.** They were written by the author of the checker, so both share one
reading of the standards wherever the text leaves room. Agreement between sbomcheck and the labels
shows that the checker does what its rule table says, on these 126 documents; it is not an estimate of
accuracy on SBOMs in general. That is not a formality: 0.4.0 scored 151 of 151 on the 96 samples it
was delivered with, and an independent review then found three misjudgements outside them; 0.4.1
scored 165 of 165 on 103 samples, and the next review found two more; 0.5.2 scored 170 of 170 on 110,
and a comparison with sbomqs then showed two of its readings to be wrong. The comparison with other checkers in
`4_analysis_output/sbomcheck/evaluation/rules/` is the outside view.

## Use

```bash
python3 1_analysis_object/sbomcheck/rule_cases/build_cases.py     # rewrite samples/ and labels.csv
./pipeline_harness/sbomcheck/run.sh evaluate rules                # judge them with sbomcheck and the baselines
./pipeline_harness/sbomcheck/run.sh test tests/test_rule_cases.py # the same samples as unit tests
```
