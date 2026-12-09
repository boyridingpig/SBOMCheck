"""The text of report.md as changed with 0.5.7. No rule, condition, count or value in report.json changed."""
import json
import os
import re

import pytest

from sbomcheck import cli, conformance

from test_sbom_and_scan import cdx, fake_generator, software_zip, spdx, write


def _run(tmp_path, capsys, *args, expect=0):
    out = str(tmp_path / "out")
    threshold = [] if "--fail-on" in args else ["--fail-on", "error"]
    assert cli.main(["check", *args, "--out-dir", out, "--quiet", *threshold]) == expect
    capsys.readouterr()
    md = open(os.path.join(out, "report.md"), encoding="utf8").read()
    return md, json.load(open(os.path.join(out, "report.json"), encoding="utf8")), out


def _section(md, title):
    start = md.index(title)
    nxt = re.search(r"^## \d+\. ", md[start + len(title):], re.M)
    return md[start:start + len(title) + nxt.start()] if nxt else md[start:]


def _result_cells(md, heading):
    rows = [ln for ln in _section(md, heading).splitlines() if re.match(r"\| \d+ \|", ln)]
    return [ln.split(" | ")[5] for ln in rows]


# ------------------------------------------------------------------ 1. the Result column
def test_every_result_in_the_two_tables_is_written_in_capitals(tmp_path, capsys):
    doc = cdx()
    del doc["components"][1]["version"]                       # PARTIAL
    del doc["metadata"]["authors"]                            # MISSING
    md, res, _ = _run(tmp_path, capsys, write(tmp_path, "s.json", doc), "--fail-on", "never")
    ntia, cisa = _result_cells(md, "## 2. NTIA 2021"), _result_cells(md, "## 3. CISA 2026")
    assert len(ntia) == 11 and len(cisa) == 17
    assert all(c == c.upper() and c in set(conformance_marks()) for c in ntia + cisa)
    assert {"PRESENT", "PARTIAL", "MISSING"} <= set(ntia + cisa)
    assert not re.search(r"\| present \||\| no components \|", md)
    # report.json keeps its values
    values = {r["result"] for p in res["conformance"] for r in p["rows"] + p["other_fields"]}
    assert {"present", "partial", "missing"} <= values and all(v == v.lower() for v in values)
    # only the column: a status named in the text of a finding is written as before
    assert re.search(r"^- `F\d+` \*\*\w+\*\* NTIA-AUTHOR \(SBC010\): \[ntia-2021\] Author of SBOM Data is missing", md, re.M)


def conformance_marks():
    from sbomcheck.report import RESULT_MARK
    assert set(RESULT_MARK) == {"present", "partial", "missing", "malformed", "unspecified", "not expressible",
                                "no components"}
    assert all(v == k.upper() for k, v in RESULT_MARK.items())
    return RESULT_MARK.values()


def test_an_sbom_without_components_reads_no_components_in_capitals(tmp_path, capsys):
    # 0.5.12: a document that still names a described component is no longer "without components" (its
    # fields are judged on that component), so the sample drops metadata.component as well.
    doc = cdx(components=[], dependencies=[])
    del doc["metadata"]["component"]
    md, res, _ = _run(tmp_path, capsys, write(tmp_path, "s.json", doc), "--fail-on", "never")
    assert "NO COMPONENTS" in _result_cells(md, "## 2. NTIA 2021") and "NO COMPONENTS" in _result_cells(md, "## 3. CISA 2026")
    assert "no components" in {r["result"] for p in res["conformance"] for r in p["rows"]}
    assert "| no components |" not in md


def test_unspecified_not_expressible_and_malformed_stay_in_capitals(tmp_path, capsys):
    doc = spdx()
    doc["packages"][0]["supplier"] = "NOASSERTION"
    md, res, _ = _run(tmp_path, capsys, write(tmp_path, "s.spdx.json", doc), "--fail-on", "never")
    cells = _result_cells(md, "## 2. NTIA 2021") + _result_cells(md, "## 3. CISA 2026")
    assert "UNSPECIFIED" in cells and "NOT EXPRESSIBLE" in cells and all(c == c.upper() for c in cells)


# ------------------------------------------------------------------ 2. the title of section 4
def test_section_four_is_called_format_issues_and_keeps_its_number_table_and_empty_text(tmp_path, capsys):
    md, _, _ = _run(tmp_path, capsys, write(tmp_path, "s.json", cdx()))
    assert "## 4. Format Issues\n\nNo issue found.\n" in md and "Format and internal consistency" not in md
    (tmp_path / "one").mkdir()
    md1, _, _ = _run(tmp_path / "one", capsys, write(tmp_path, "s1.json", cdx()), "--profile", "cisa-2026")
    assert "## 3. Format Issues\n" in md1 and "## 5. Findings\n" in md1          # numbered as before
    anchore = cdx()
    anchore["metadata"]["authors"] = [{"name": "Anchore, Inc"}]
    (tmp_path / "two").mkdir()
    md2, _, _ = _run(tmp_path / "two", capsys, write(tmp_path, "s2.json", anchore))
    assert "## 4. Format Issues\n\n| Rule | Kind | Count | Finding | Examples |\n|---|---|---|---|---|\n" in md2


# ------------------------------------------------------------------ 3. Q-DEFAULT-AUTHOR
@pytest.mark.parametrize("tool, vendor, recorded", [("syft", "Anchore, Inc", "Anchore, Inc"),
                                                     ("trivy", "aquasecurity", "aquasecurity"),
                                                     ("cdxgen", "OWASP Foundation", "OWASP Foundation"),
                                                     ("syft", "Anchore, Inc", "ANCHORE, INC")])
def test_the_default_author_finding_says_what_was_seen_and_no_more(tmp_path, capsys, tool, vendor, recorded):
    doc = cdx()
    doc["metadata"]["authors"] = [{"name": recorded}]
    doc["metadata"]["tools"] = {"components": [{"type": "application", "name": tool, "version": "1.0.0"}]}
    md, res, out = _run(tmp_path, capsys, write(tmp_path, "s.json", doc))
    sentence = f"The recorded SBOM author matches the generator's default organization name ({recorded})"
    (issue,) = [i for i in res["consistency"] if i["rule"] == "Q-DEFAULT-AUTHOR"]
    assert issue["message"] == sentence + "." and (issue["kind"], issue["count"]) == ("suspicious", 1)
    assert issue["instances"][0]["pointer"] == "/metadata/authors/0" and issue["instances"][0]["observed"] == recorded
    # the same words in the table of section 4 and in the list of findings
    assert f"| Q-DEFAULT-AUTHOR | suspicious | 1 | {sentence}. | {recorded} |" in _section(md, "## 4. Format Issues")
    (line,) = [ln for ln in _section(md, "## 6. Findings").splitlines() if "Q-DEFAULT-AUTHOR" in ln]
    assert f"**warning** Q-DEFAULT-AUTHOR (SBC021): {sentence} (1). For example " in line
    (finding,) = [f for f in res["findings"] if f.get("check") == "Q-DEFAULT-AUTHOR"]
    assert finding["message"].startswith(sentence + " (1).") and finding["level"] == "warning"
    sarif = json.load(open(os.path.join(out, "report.sarif"), encoding="utf8"))
    assert any(r["message"]["text"].startswith(sentence + " (1).") for r in sarif["runs"][0]["results"])
    for text in (md, json.dumps(res), json.dumps(sarif)):
        assert "not the party that produced" not in text and "generator's default value" not in text


def test_the_default_author_rule_fires_when_it_did_before(tmp_path):
    from sbomcheck.sbom_load import load
    def rules(doc, name):
        return [i["rule"] for i in conformance.check_consistency(load(write(tmp_path, name, doc)))]
    other = cdx()
    other["metadata"]["authors"] = [{"name": "Example Org"}]
    assert rules(other, "a.json") == []
    two = cdx()
    two["metadata"]["authors"] = [{"name": "Anchore, Inc"}, {"name": "Example Org"}]
    assert rules(two, "b.json") == []
    table = conformance.rule_table()["rules"]["Q-DEFAULT-AUTHOR"] if hasattr(conformance, "rule_table") else None
    if table:
        assert (table["level"], table["kind"], table["class"]) == ("warning", "heuristic", "SBC021")


# ------------------------------------------------------------------ 4. and 5. two paragraphs are gone
def test_the_closing_paragraphs_of_the_mechanisms_and_findings_sections_are_gone(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, version="1.57.1"))
    md, res, _ = _run(tmp_path, capsys, software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx")
    for gone in ("Each row compares the source tree with documentation", "is not shown to be unsupported",
                 "no row says that a dependency is", "A field counted as present was not compared",
                 "its value may still be wrong", "does not say whether the SBOM lists all"):
        assert gone not in md
    mech = _section(md, "## 5. Dependency mechanisms of the project and the generator's documentation")
    # what stays: the table with file and line, the documentation read, the legend
    assert "| CMake FetchContent | `CMakeLists.txt:2` | 1 | `not-declared` |" in mech and "- Documentation read: syft 1.57.1" in mech
    assert "`yes`: the documentation declares that the generator reads it" in mech
    assert mech.rstrip().endswith("`not-declared`: the documentation of that version does not mention it.")
    assert res["coverage"]["status"] == "evaluated" and len(res["coverage"]["rows"]) == 3
    findings = _section(md, "## 6. Findings")
    assert len(re.findall(r"^- `F\d+` \*\*", findings, re.M)) == len(res["findings"]) > 0
    assert md.endswith("Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists "
                       "every instance of every finding with its JSON Pointer into the SBOM.\n")
    assert not md.endswith("\n\n")
