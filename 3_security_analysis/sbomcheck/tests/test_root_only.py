"""0.5.12: a document whose only component is the described (root) one.

The described component is a component (NTIA Framing, 2nd edition 2021: a product is a type of component,
the primary component of its SBOM; CISA 2026: the component data cover the target component and every
enumerated subcomponent). Up to 0.5.11 its fields were checked, findings were written for them, and then
every component row was overwritten with "no components" when nothing else was listed. These tests fix
the three cases apart: only the described component, nothing at all, and other components present.
"""
import copy
import json
import os

import pytest

from sbomcheck import cli, conformance
from sbomcheck.sbom_load import load

from test_sbom_and_scan import SHA256, cdx, row, spdx, write

MESSAGE = "Only the root component is listed in the component inventory."
COMPONENT_FIELDS = {"ntia-2021": 5, "cisa-2026": 8}       # minimum elements asked of every component


# ---------------------------------------------------------------- samples
def cdx_root_only(spec="1.6", **root):
    """CycloneDX with metadata.component and nothing else. The root has a name and, unless given, no version."""
    doc = cdx(components=[], dependencies=[], specVersion=spec)
    doc["metadata"]["component"] = {"bom-ref": "root", "type": "application", "name": "app", **root}
    if spec == "1.4":
        del doc["metadata"]["lifecycles"]                  # metadata.lifecycles exists from 1.5 on
    return doc


def cdx_empty(spec="1.6"):
    doc = cdx(components=[], dependencies=[], specVersion=spec)
    del doc["metadata"]["component"]
    return doc


def spdx_root_only(**root):
    """SPDX 2.3 with the described package and nothing else. The root has a name and no version."""
    doc = spdx()
    pkg = {"SPDXID": "SPDXRef-root", "name": "app", "downloadLocation": "NOASSERTION", **root}
    doc["packages"] = [pkg]
    doc.pop("files", None)
    doc["relationships"] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                             "relatedSpdxElement": "SPDXRef-root"}]
    return doc


def full_root():
    """A described component that carries every field the two standards ask of a component."""
    return {"version": "1.0", "purl": "pkg:generic/app@1.0", "supplier": {"name": "Example Org"},
            "manufacturer": {"name": "Example Org"}, "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": SHA256}]}


def check(tmp_path, capsys, doc, *args):
    """Run `sbomcheck check` the way a user does; return (exit code, terminal text, json, markdown, sarif)."""
    out = str(tmp_path / "out")
    code = cli.main(["check", write(tmp_path, "s.json", doc), "--out-dir", out, "--fail-on", "never", *args])
    text = capsys.readouterr().out
    read = lambda name: open(os.path.join(out, name), encoding="utf8").read()
    return code, text, json.loads(read("report.json")), read("report.md"), json.loads(read("report.sarif"))


def root_only_findings(res):
    return [f for f in res["findings"] if f.get("check") == "Q-ROOT-ONLY"]


def results(sbom, profile):
    return {r["field"]: r["result"] for r in conformance.check_profile(sbom, profile)["component"]}


# ---------------------------------------------------------------- 1, 2: only the described component
def test_cyclonedx_root_only_is_judged_on_the_root(tmp_path, capsys):
    code, text, res, md, sarif = check(tmp_path, capsys, cdx_root_only())
    assert code == 0
    for prof in res["conformance"]:
        got = {r["field"]: r for r in prof["component"]}
        assert got["name"]["result"] == "present" and got["name"]["detail"] == "1 of 1 components"
        assert got["version"]["result"] == "missing" and got["version"]["detail"] == "0 of 1 components"
        assert "no components" not in {r["result"] for r in prof["rows"] + prof["other_fields"]}
        assert prof["summary"]["no_components"] == []
        assert "Component Name" in " ".join(r["label"] for r in prof["rows"] if r["result"] == "present")
    version = [f for f in res["findings"] if f.get("field") == "version"]
    assert len(version) == 2 and {f["rule"] for f in version} == {"SBC011"}          # one per profile, as before
    assert all(f["locations"][0]["pointer"] == "/metadata/component" and f["instance_count"] == 1 for f in version)
    assert all("missing on 1 of 1 components" in f["message"] for f in version)
    notes = root_only_findings(res)
    assert len(notes) == 1 and notes[0]["level"] == "note" and notes[0]["rule"] == "SBC022"
    assert notes[0]["message"] == MESSAGE and notes[0]["locations"][0]["pointer"] == "/metadata/component"
    assert "NO COMPONENTS" not in md


def test_spdx_root_only_is_judged_on_the_root(tmp_path, capsys):
    code, text, res, md, sarif = check(tmp_path, capsys, spdx_root_only())
    assert code == 0 and res["sbom_summary"]["format"] == "SPDX"
    for prof in res["conformance"]:
        got = {r["field"]: r["result"] for r in prof["component"]}
        assert got["name"] == "present" and got["version"] == "missing"
        assert prof["summary"]["no_components"] == []
    version = [f for f in res["findings"] if f.get("field") == "version"]
    assert len(version) == 2 and all(f["locations"][0]["pointer"] == "/packages/0" for f in version)
    notes = root_only_findings(res)
    assert len(notes) == 1 and notes[0]["message"] == MESSAGE and notes[0]["level"] == "note"
    assert notes[0]["locations"][0]["pointer"] == "/packages/0"
    assert res["sbom_summary"]["components"] == 1 and res["sbom_summary"]["root_components"] == 1
    assert "| Components | 1 (root: 1, additional: 0) |" in md and "NO COMPONENTS" not in md


@pytest.mark.parametrize("make", [cdx_root_only, spdx_root_only])
def test_table_summary_and_findings_agree_for_a_root_only_document(tmp_path, capsys, make):
    """The contradiction of 0.5.11: the table said NO COMPONENTS, the finding said missing on 1 of 1."""
    _, _, res, md, _ = check(tmp_path, capsys, make())
    for prof in res["conformance"]:
        found = {f["check"]: f for f in res["findings"] if f.get("profile") == prof["profile"] and f["rule"] == "SBC011"}
        for r in prof["component"]:
            assert r["total"] == 1 and r["result"] != "partial"               # one component is never partial
            if r["result"] in ("missing", "malformed", "unspecified"):
                assert found[r["rule"]]["instance_count"] == 1 == r["instance_count"]
                assert f"{r['result'].upper()} | {r['detail']}" in md
            elif r["result"] == "present":
                assert r["rule"] not in found and r["label"] not in prof["summary"]["missing"]
        s = prof["summary"]
        assert s["present"] == sum(r["result"] == "present" for r in prof["rows"])
        assert s["present"] + sum(len(s[k]) for k in ("missing", "partial", "malformed", "unspecified",
                                                       "not_expressible", "no_components")) == s["required"]


# ---------------------------------------------------------------- 3, 4, 5: the other results stay what they were
def test_a_malformed_field_of_the_root_is_malformed(tmp_path, capsys):
    doc = cdx_root_only(hashes=[{"alg": "SHA-256", "content": "abc"}])
    _, _, res, _, _ = check(tmp_path, capsys, doc)
    cisa = next(p for p in res["conformance"] if p["profile"] == "cisa-2026")
    assert row(cisa, "hash_value")["result"] == "malformed"
    f = next(f for f in res["findings"] if f.get("check") == "CISA-HASH-VALUE")
    assert "malformed on 1 of 1 components" in f["message"] and f["level"] == "warning"
    assert f["locations"][0]["pointer"].startswith("/metadata/component/hashes/0")
    assert any(i["rule"] == "C-HASH-LENGTH" for i in res["format"] + res["consistency"])        # the format rule too
    assert len(root_only_findings(res)) == 1


def test_noassertion_on_the_root_is_unspecified(tmp_path):
    doc = spdx_root_only(versionInfo="1.0", supplier="NOASSERTION", licenseConcluded="NOASSERTION",
                         licenseDeclared="NOASSERTION")
    s = load(write(tmp_path, "s.json", doc))
    assert results(s, "ntia-2021")["supplier"] == "unspecified"
    assert results(s, "cisa-2026")["license"] == "unspecified"
    assert results(s, "cisa-2026")["version"] == "present"
    # a missing value is not turned into "unknown": without versionInfo the version is missing, not unspecified
    del doc["packages"][0]["versionInfo"]
    assert results(load(write(tmp_path, "t.json", doc)), "cisa-2026")["version"] == "missing"


@pytest.mark.parametrize("spec", ["1.4", "1.5"])
def test_a_field_the_format_version_cannot_express_stays_not_expressible(tmp_path, capsys, spec):
    _, _, res, md, _ = check(tmp_path, capsys, cdx_root_only(spec))
    cisa = next(p for p in res["conformance"] if p["profile"] == "cisa-2026")
    assert row(cisa, "producer")["result"] == "not expressible" and row(cisa, "name")["result"] == "present"
    assert any(f["rule"] == "SBC012" and f.get("check") == "CISA-PRODUCER" for f in res["findings"])
    assert "Component Producer" in cisa["summary"]["not_expressible"] and len(root_only_findings(res)) == 1


# ---------------------------------------------------------------- 6: a complete root that declares no dependency
def test_a_complete_root_that_declares_no_dependency_counts_as_fully_present(tmp_path, capsys):
    doc = cdx_root_only(**full_root())
    doc["dependencies"] = [{"ref": "root", "dependsOn": []}]
    _, _, res, _, _ = check(tmp_path, capsys, doc)
    for prof in res["conformance"]:
        assert {r["result"] for r in prof["component"]} == {"present"}, prof["profile"]
        assert sum(r["scope"] == "component" and r["result"] == "present" for r in prof["rows"]) \
            == COMPONENT_FIELDS[prof["profile"]]
        assert prof["summary"]["present"] >= COMPONENT_FIELDS[prof["profile"]]
    assert not [f for f in res["findings"] if f["rule"] == "SBC011"]
    notes = root_only_findings(res)
    assert len(notes) == 1 and notes[0]["level"] == "note"            # still said, and still only a note


def test_no_listed_component_is_neither_a_declared_absence_nor_a_missing_relationship_by_itself(tmp_path):
    """The dependency element follows the document, as before: nothing declared is missing, an empty
    dependsOn is a statement. Having no other component decides neither."""
    silent = load(write(tmp_path, "a.json", cdx_root_only()))
    assert results(silent, "cisa-2026")["dependency_relationship"] == "missing"
    doc = cdx_root_only()
    doc["dependencies"] = [{"ref": "root", "dependsOn": []}]
    assert results(load(write(tmp_path, "b.json", doc)), "cisa-2026")["dependency_relationship"] == "present"


# ---------------------------------------------------------------- 7: nothing at all
@pytest.mark.parametrize("spec", ["1.6", "1.5"])
def test_a_document_with_no_component_at_all_keeps_no_components(tmp_path, capsys, spec):
    _, text, res, md, _ = check(tmp_path, capsys, cdx_empty(spec))
    summ = res["sbom_summary"]
    assert (summ["components"], summ["root_components"], summ["additional_components"]) == (0, 0, 0)
    assert summ["described_component"] is None
    for prof in res["conformance"]:
        rows = prof["component"] + [r for r in prof["other_fields"] if r["scope"] == "component"]
        # also the field CycloneDX 1.5 cannot express: with nothing to judge, the answer is "no components"
        assert {r["result"] for r in rows} == {"no components"}
        assert all(r["total"] == 0 and r["instances"] == [] and r["instance_count"] == 0 for r in rows)
        assert len(prof["summary"]["no_components"]) == COMPONENT_FIELDS[prof["profile"]]
        assert not set(prof["summary"]["no_components"]) & set(prof["summary"]["not_expressible"])
    assert not [f for f in res["findings"] if f["rule"] == "SBC011"]                  # no finding about a component
    assert not [f for f in res["findings"] if f["rule"] == "SBC012" and f.get("field") == "producer"]
    assert root_only_findings(res) == []
    assert "| Components | 0 (root: 0, additional: 0) |" in md and "NO COMPONENTS" in md
    assert "components: 0 (root: 0, additional: 0)" in text
    # the document-level checks still run
    assert any(r["result"] == "present" for p in res["conformance"] for r in p["document"])


def test_an_empty_spdx_document_keeps_no_components(tmp_path):
    doc = spdx_root_only()
    doc["packages"], doc["relationships"] = [], []
    s = load(write(tmp_path, "s.json", doc))
    assert set(results(s, "ntia-2021").values()) == {"no components"}
    assert not [i for i in conformance.check_consistency(s) if i["rule"] == "Q-ROOT-ONLY"]


# ---------------------------------------------------------------- 8, 9: other components present
def test_components_nested_in_the_root_are_other_components(tmp_path, capsys):
    doc = cdx_root_only(version="1.0")
    doc["metadata"]["component"]["components"] = [{"bom-ref": "n", "type": "library", "name": "nested"}]
    _, text, res, md, _ = check(tmp_path, capsys, doc)
    assert root_only_findings(res) == []
    summ = res["sbom_summary"]
    assert (summ["components"], summ["root_components"], summ["additional_components"]) == (2, 1, 1)
    cisa = next(p for p in res["conformance"] if p["profile"] == "cisa-2026")
    assert row(cisa, "name")["result"] == "present" and row(cisa, "version")["result"] == "partial"
    assert row(cisa, "version")["detail"] == "1 of 2 components"
    assert "| Components | 2 (root: 1, additional: 1) |" in md


def test_a_root_with_other_components_is_judged_as_before(tmp_path, capsys):
    """The expectations of the shared sample (tests/test_sbom_and_scan.py) at 0.5.11."""
    _, text, res, md, _ = check(tmp_path, capsys, cdx())
    assert root_only_findings(res) == []
    summ = res["sbom_summary"]
    assert (summ["components"], summ["root_components"], summ["additional_components"]) == (3, 1, 2)
    ntia = {r["field"]: (r["result"], r["detail"]) for r in res["conformance"][0]["component"]}
    assert ntia == {"supplier": ("partial", "1 of 3 components"), "name": ("present", "3 of 3 components"),
                    "version": ("present", "3 of 3 components"), "identifiers": ("partial", "2 of 3 components"),
                    "dependency_relationship": ("present", "3 of 3 components")}
    assert "components: 3 (root: 1, additional: 2)" in text


def test_components_without_a_root_are_judged_as_before(tmp_path, capsys):
    doc = cdx()
    del doc["metadata"]["component"]
    doc["dependencies"] = [{"ref": "a", "dependsOn": []}]
    _, _, res, md, _ = check(tmp_path, capsys, doc)
    assert root_only_findings(res) == []
    summ = res["sbom_summary"]
    assert (summ["components"], summ["root_components"], summ["additional_components"]) == (2, 0, 2)
    ntia = {r["field"]: (r["result"], r["detail"]) for r in res["conformance"][0]["component"]}
    assert ntia["name"] == ("present", "2 of 2 components") and ntia["supplier"] == ("partial", "1 of 2 components")
    assert "| Components | 2 (root: 0, additional: 2) |" in md


def test_spdx_root_with_another_package_is_not_root_only(tmp_path):
    s = load(write(tmp_path, "s.json", spdx()))
    assert not [i for i in conformance.check_consistency(s) if i["rule"] == "Q-ROOT-ONLY"]
    assert results(s, "cisa-2026")["name"] == "present"


# ---------------------------------------------------------------- 10: one note, the same in every output
@pytest.mark.parametrize("profiles", [[], ["--profile", "ntia-2021"], ["--profile", "cisa-2026"],
                                      ["--profile", "ntia-2021", "--profile", "cisa-2026"]])
def test_the_note_is_written_once_whatever_profiles_run(tmp_path, capsys, profiles):
    _, text, res, md, sarif = check(tmp_path, capsys, cdx_root_only(), *profiles)
    assert len(root_only_findings(res)) == 1
    assert [i["message"] for i in res["consistency"] if i["rule"] == "Q-ROOT-ONLY"] == [MESSAGE]
    assert md.count("Q-ROOT-ONLY (SBC022): " + MESSAGE) == 1
    assert md.count(f"| Q-ROOT-ONLY | info | 1 | {MESSAGE} |") == 1
    hits = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "Q-ROOT-ONLY"]
    assert len(hits) == 1 and hits[0]["level"] == "note" and hits[0]["message"]["text"] == MESSAGE
    assert hits[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "/metadata/component"
    assert [r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]].count("Q-ROOT-ONLY") == 1


def test_the_component_count_reads_the_same_everywhere(tmp_path, capsys):
    _, text, res, md, _ = check(tmp_path, capsys, cdx_root_only())
    summ = res["sbom_summary"]
    assert type(summ["components"]) is int and summ["components"] == 1          # the old field, its old meaning
    assert summ["components"] == summ["root_components"] + summ["additional_components"]
    assert summ["described_component"]
    assert "| Components | 1 (root: 1, additional: 0) |" in md
    assert "components: 1 (root: 1, additional: 0)" in text


def test_the_note_does_not_count_towards_the_minimum_elements_or_the_exit_code(tmp_path, capsys):
    doc = cdx_root_only(**full_root())
    doc["dependencies"] = [{"ref": "root", "dependsOn": []}]
    before = copy.deepcopy(doc)
    out = str(tmp_path / "out")
    path = write(tmp_path, "s.json", doc)
    # a complete, signed-off document: the note alone does not fail --fail-on warning
    code = cli.main(["check", path, "--out-dir", out, "--fail-on", "warning", "--quiet", "--profile", "ntia-2021"])
    capsys.readouterr()
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    assert [f["level"] for f in res["findings"]] == ["note"] and code == 0
    assert res["conformance"][0]["summary"]["present"] == 7
    assert json.load(open(path, encoding="utf8")) == before                   # the SBOM is read, never rewritten


def test_the_rule_is_registered_as_a_heuristic_note():
    r = conformance.rule("Q-ROOT-ONLY")
    assert (r["class"], r["level"], r["kind"]) == ("SBC022", "note", "heuristic")
    assert conformance.ROOT_ONLY_MESSAGE == MESSAGE
    errors = {k for k, v in conformance.rule_table()["rules"].items() if v["level"] == "error"}
    assert errors == {"FMT-SCHEMA", "FMT-TIMESTAMP", "C-DUP-REF", "C-DANGLING-DEP", "C-HASH-LENGTH", "C-PURL-SYNTAX"}
