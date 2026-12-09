"""The labelled samples in 1_analysis_object/sbomcheck/rule_cases, judged in-process.

The labels are written by hand in build_cases.py from the standards and format specifications. These
tests fail when sbomcheck's judgement of a sample differs from its label, when a sample is not what
its label says it is under the official schemas, or when a fact stated in both formats is judged
differently. The same samples are run against other checkers by eval/run_rule_cases.py.
"""
import csv
import importlib.util
import json
import os

import pytest

from sbomcheck import conformance, schema_check
from sbomcheck.sbom_load import SbomError, parse

CASES_DIR = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "1_analysis_object",
                                          "sbomcheck", "rule_cases"))
pytestmark = pytest.mark.skipif(not os.path.exists(os.path.join(CASES_DIR, "build_cases.py")),
                                reason="the labelled samples are part of the pipeline repository, not of the package")


def _load():
    spec = importlib.util.spec_from_file_location("build_cases", os.path.join(CASES_DIR, "build_cases.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILD = _load() if os.path.exists(os.path.join(CASES_DIR, "build_cases.py")) else None
CASES = BUILD.CASES if BUILD else []
RULE_CASES = [c for c in CASES if not any(k == "refused" for lst in c["expect"].values() for k, _ in lst)]
KLASS = {"missing": "violation", "malformed": "violation", "violation": "violation", "unspecified": "unspecified",
         "not_expressible": "not_expressible"}


def judged(doc):
    """{rule: [(class, pointer)]} for the scored rules, as sbomcheck reports them."""
    sbom = parse(doc)
    out = {}
    for prof in ("ntia-2021", "cisa-2026"):
        for row in conformance.check_profile(sbom, prof)["rows"]:
            if row["rule"] in BUILD.SCORED:
                out[row["rule"]] = [(KLASS[i["status"]], i["pointer"]) for i in row["instances"]]
    for issue in conformance.check_format(sbom) + conformance.check_consistency(sbom):
        if issue["rule"] in BUILD.SCORED:          # the heuristics (Q-...) are not scored
            out[issue["rule"]] = [(KLASS[i["status"]], i["pointer"]) for i in issue["instances"]]
    return {r: v for r, v in out.items() if v}


def related(a, b):
    return a == b or a.startswith(b + "/") or b.startswith(a + "/") or "" in (a, b)


def test_the_committed_samples_and_labels_are_what_build_cases_writes(tmp_path):
    BUILD.write(str(tmp_path))
    for name in sorted(os.listdir(tmp_path / "samples")):
        assert (tmp_path / "samples" / name).read_text() == open(os.path.join(CASES_DIR, "samples", name)).read(), name
    assert (tmp_path / "labels.csv").read_text() == open(os.path.join(CASES_DIR, "labels.csv")).read()
    assert sorted(os.listdir(tmp_path / "samples")) == sorted(os.listdir(os.path.join(CASES_DIR, "samples")))


def test_the_set_has_every_kind_of_sample_and_every_scored_rule():
    groups = {c["group"] for c in CASES}
    assert groups == {"valid", "boundary", "single", "multi", "version"}
    assert sum(1 for c in CASES if c["regression"]) >= 12
    violated = {r for c in RULE_CASES for r, lst in c["expect"].items() if any(k == "violation" for k, _ in lst)}
    not_tested = set(BUILD.SCORED) - violated
    # the two format-name rules cannot be violated by a document that is recognised at all
    assert not_tested == {"CISA-FORMAT-NAME", "CISA-FORMAT-VERSION"}
    with open(os.path.join(CASES_DIR, "labels.csv"), encoding="utf8", newline="") as fh:
        assert all(r["basis"] for r in csv.DictReader(fh))


@pytest.mark.parametrize("case", RULE_CASES, ids=lambda c: c["sample"])
def test_schema_labels_agree_with_the_official_schemas(case):
    """Independent of sbomcheck's own rules: the labelled FMT-SCHEMA places are where the schema fails."""
    sbom = parse(case["doc"])
    got = {e["pointer"] for e in schema_check.schema_errors(sbom)
           if not (e["keyword"] == "format" and e["pointer"] == sbom["timestamp_pointer"])}
    want = {p for k, p in case["expect"].get("FMT-SCHEMA", [])}
    assert bool(got) == bool(want), (sorted(got), sorted(want))
    assert all(any(related(g, w) for g in got) for w in want) and all(any(related(g, w) for w in want) for g in got)


@pytest.mark.parametrize("case", RULE_CASES, ids=lambda c: c["sample"])
def test_sample_is_judged_as_labelled(case):
    got = judged(case["doc"])
    for rule in BUILD.SCORED:
        if rule in case["unscored"]:
            continue
        want = case["expect"].get(rule, [])
        have = got.get(rule, [])
        for k, ptr in want:
            assert any(g[0] == k and related(g[1], ptr) for g in have), (rule, k, ptr, have)
        for k, ptr in have:
            assert any(w[0] == k and related(ptr, w[1]) for w in want), (rule, "reported without a label", k, ptr)


@pytest.mark.parametrize("case", [c for c in CASES if c not in RULE_CASES], ids=lambda c: c["sample"])
def test_unsupported_versions_are_refused(case):
    with pytest.raises(SbomError):
        parse(case["doc"])


def _pairs():
    by = {}
    for c in RULE_CASES:
        if c["pair"]:
            by.setdefault(c["pair"], {})[c["format"]] = c
    return [(name, both) for name, both in sorted(by.items()) if len(both) == 2]


@pytest.mark.parametrize("name, both", _pairs(), ids=lambda v: v if isinstance(v, str) else "")
def test_the_same_fact_is_judged_the_same_in_both_formats(name, both):
    """A fact both formats can state leads to the same conclusion, whichever format states it.

    Left out of the comparison: FMT-SCHEMA (the two schemas constrain different things, each labelled on
    its own) and the fields one of the formats cannot express.
    """
    skip = {"FMT-SCHEMA"} | {r for c in both.values() for r, lst in c["expect"].items()
                             if any(k == "not_expressible" for k, _ in lst)} \
        | {r for c in both.values() for r in c["unscored"]}

    def facts(found):
        return sorted({(r, k) for r, lst in found.items() if r not in skip for k, _ in lst if k != "not_expressible"})
    cdx, spdx = (facts(judged(both[f]["doc"])) for f in ("CycloneDX", "SPDX"))
    assert cdx == spdx
    assert cdx == facts(both["CycloneDX"]["expect"]) == facts(both["SPDX"]["expect"])


def test_there_are_cross_format_pairs_for_the_shared_facts():
    names = {name for name, _ in _pairs()}
    assert len(names) >= 20
    samples = json.dumps(sorted(names))
    for word in ("supplier", "name", "version", "identifier", "relationship", "author", "timestamp", "tool", "hash",
                 "license", "reference"):
        assert word in samples, word


# ------------------------------------------------------------------ the evaluator (eval/run_rule_cases.py)
def _evaluator():
    path = os.path.join(os.path.dirname(__file__), "..", "eval", "run_rule_cases.py")
    spec = importlib.util.spec_from_file_location("run_rule_cases", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sbomqs_report(name):
    with open(os.path.join(os.path.dirname(__file__), "data", name), encoding="utf8") as fh:
        return json.load(fh)


# Changed with 0.5.3. Up to 0.5.2 the evaluator left CISA-PRODUCER out of the comparison with sbomqs on
# CycloneDX, on the premise that sbomqs scores every CycloneDX component 0. It does not: the two reports
# below are what sbomqs 2.1.3 (`compliance --cisa-2026 --json`) prints for the two samples named.
@pytest.mark.parametrize("report, sample, below_10, counted_as", [
    ("sbomqs-2.1.3-cisa2026-producer-all-10.json", "valid-base.cdx", 0, "TN"),
    ("sbomqs-2.1.3-cisa2026-producer-one-below-10.json", "single-supplier-without-creator.cdx", 1, "TP")])
def test_cyclonedx_producer_is_compared_with_sbomqs_like_every_other_field(report, sample, below_10, counted_as):
    ev = _evaluator()
    assert "not_comparable" not in ev.BASELINES["sbomqs"] and "CISA-PRODUCER" in ev.BASELINES["sbomqs"]["rules"]
    doc = _sbomqs_report(report)
    scores = [e["score"] for e in doc["sections"] if e["section_data_field"] == "Producer"]
    assert len(scores) == 4 and sum(1 for s in scores if s < 10) == below_10
    reported = ev.sbomqs_reported(doc, ev.SBOMQS_2026)
    # one SBOM and one rule: reported when any component scores below 10
    assert ("CISA-PRODUCER" in reported) == bool(below_10)
    case = next(c for c in CASES if c["sample"] == sample)
    result = {"refused": False, "rules": reported}
    assert ev.rule_outcome(case, result, "CISA-PRODUCER") == counted_as


def test_the_remaining_exclusions_of_the_evaluator_keep_their_meaning():
    ev = _evaluator()
    reported = {"CISA-PRODUCER": [("violation", None)]}
    old = next(c for c in CASES if c["sample"] == "valid-cdx-1.5.cdx")              # no components[].manufacturer
    assert ev.rule_outcome(old, {"refused": False, "rules": reported}, "CISA-PRODUCER") == "unscored"
    spdx = next(c for c in CASES if c["sample"] == "valid-base.spdx")
    assert ev.rule_outcome(spdx, {"refused": False, "rules": {}}, "CISA-SBOM-VERSION") == "status only"
    assert ev.rule_outcome(spdx, {"refused": False, "rules": {}}, "CISA-GENERATION-CONTEXT") == "TN"
    assert ev.rule_outcome(spdx, {"refused": True, "rules": {}}, "CISA-PRODUCER") == "no verdict"
    assert ev.rule_outcome(spdx, {"refused": False, "no_verdict": True, "rules": {}}, "CISA-PRODUCER") == "no verdict"
