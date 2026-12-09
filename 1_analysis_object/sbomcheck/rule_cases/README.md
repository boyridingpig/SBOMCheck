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

39 samples are marked `regression`. 31 facts are stated once in each format (`pair`); both samples of a pair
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
- The comparison with sbomqs checks two labels against concrete examples: a component whose only
  identifier is an unparseable package URL has no usable identifier (`single-purl-syntax`), and a
  four-character value labelled SHA-256 has the wrong digest length (`single-hash-wrong-length`).
- Independently reviewed cases include an invalid signature behind more than 500 schema errors,
  a reference to a nested service, and package URL and hash checks on the described component.
- Reference cases distinguish a valid dependency on a service from a dependency on a license,
  organization or vulnerability. They also cover a tool component or license that reuses another
  component's reference. A generator restated as the annotator with the same reference is unscored.
- Producer cases name a distributor alone or alongside the creating party. SPDX generation-context
  cases use a creator comment stating the phase, an unrelated comment, or no comment
  (SPDX 2.3.1 Annex L.2.2).
- In the base documents the only identifier of tinycbor is a CPE. Five samples make it malformed,
  two use a well-formed CPE 2.2 URI, and two put a malformed CPE beside the well-formed package
  URL of libmqtt. In the last two samples, one usable identifier satisfies the identifier rules.
  The document-level verdict of the validators is unscored for that pair
  (`DOCUMENT-VALID` in `labels.csv`).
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
accuracy on SBOMs in general. The comparison with other checkers in
`4_analysis_output/sbomcheck/evaluation/rules/` is the outside view.

## Use

```bash
python3 1_analysis_object/sbomcheck/rule_cases/build_cases.py     # rewrite samples/ and labels.csv
./pipeline_harness/sbomcheck/run.sh evaluate rules                # judge them with sbomcheck and the baselines
./pipeline_harness/sbomcheck/run.sh test tests/test_rule_cases.py # the same samples as unit tests
```
