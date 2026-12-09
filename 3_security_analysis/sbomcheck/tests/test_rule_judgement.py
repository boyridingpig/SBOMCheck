"""Rule judgement: what the document declares, what a value means, and where each conclusion points.

Each test names the misjudgement it guards against. The larger labelled set is in
1_analysis_object/sbomcheck/rule_cases and is run by test_rule_cases.py.
"""
import json

import pytest

from sbomcheck import cli, conformance, report, sbom_load
from sbomcheck.sbom_load import SbomError, parse

SHA = "a" * 64


def cdx(**over):
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555", "version": 1,
        "metadata": {"timestamp": "2026-10-01T08:30:00Z", "authors": [{"name": "Example Org"}],
                     "lifecycles": [{"phase": "pre-build"}],
                     "tools": {"components": [{"type": "application", "name": "gen", "version": "1.0"}]},
                     "component": {"bom-ref": "app", "type": "application", "name": "app", "version": "1.0",
                                   "supplier": {"name": "Example Org"}, "manufacturer": {"name": "Example Org"},
                                   "purl": "pkg:generic/app@1.0",
                                   "hashes": [{"alg": "SHA-256", "content": SHA}],
                                   "licenses": [{"license": {"id": "MIT"}}]}},
        "components": [{"bom-ref": "a", "type": "library", "name": "liba", "version": "1.0",
                        "supplier": {"name": "A Ltd"}, "manufacturer": {"name": "A Ltd"},
                        "purl": "pkg:generic/liba@1.0",
                        "hashes": [{"alg": "SHA-256", "content": SHA}], "licenses": [{"license": {"id": "MIT"}}]}],
        "dependencies": [{"ref": "app", "dependsOn": ["a"]}, {"ref": "a", "dependsOn": []}],
        "signature": {"algorithm": "ES256", "value": "AQID"},
    }
    doc.update(over)
    return doc


def spdx(**over):
    def pkg(ref, name):
        return {"SPDXID": ref, "name": name, "versionInfo": "1.0", "downloadLocation": "NOASSERTION",
                "supplier": "Organization: A Ltd", "originator": "Organization: A Ltd",
                "licenseConcluded": "MIT", "licenseDeclared": "MIT",
                "checksums": [{"algorithm": "SHA256", "checksumValue": SHA}],
                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                  "referenceLocator": f"pkg:generic/{name}@1.0"}]}
    doc = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "app",
           "documentNamespace": "https://example.com/app",
           "creationInfo": {"created": "2026-10-01T08:30:00Z", "comment": "Source",
                            "creators": ["Organization: Example Org", "Tool: gen-1.0"]},
           "documentDescribes": ["SPDXRef-app"],
           "packages": [pkg("SPDXRef-app", "app"), pkg("SPDXRef-a", "liba")],
           "relationships": [{"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": "SPDXRef-a"}]}
    doc.update(over)
    return doc


def instances(sbom, rule_id):
    out = []
    for prof in ("ntia-2021", "cisa-2026"):
        for row in conformance.check_profile(sbom, prof)["rows"]:
            if row["rule"] == rule_id:
                out += row["instances"]
    for issue in conformance.check_format(sbom) + conformance.check_consistency(sbom):
        if issue["rule"] == rule_id:
            out += issue["instances"]
    return out


def places(sbom, rule_id):
    return sorted((i["status"], i["pointer"]) for i in instances(sbom, rule_id))


def reported_rules(sbom):
    """Every rule with at least one instance that is not a 'not expressible' note."""
    found = set()
    for prof in ("ntia-2021", "cisa-2026"):
        for row in conformance.check_profile(sbom, prof)["rows"]:
            if any(i["status"] != "not_expressible" for i in row["instances"]):
                found.add(row["rule"])
    for issue in conformance.check_format(sbom) + conformance.check_consistency(sbom):
        if issue["kind"] == "error":
            found.add(issue["rule"])
    return found


def test_the_fixtures_violate_nothing():
    assert reported_rules(parse(cdx())) == set()
    assert reported_rules(parse(spdx())) == set()


# ------------------------------------------------------------------ references the document declares
def test_components_without_bom_ref_do_not_share_a_reference():
    twin = {"type": "library", "name": "twin", "version": "2.0"}
    s = parse(cdx(components=cdx()["components"] + [dict(twin, description="one"), dict(twin, description="two")]))
    assert instances(s, "C-DUP-REF") == []
    assert [c["ref"] for c in s["components"]] == ["a", None, None]
    # each is still told apart by where it stands in the document
    assert [c["pointer"] for c in s["components"]] == ["/components/0", "/components/1", "/components/2"]
    # nothing can refer to them, so they have no dependency relationship
    assert places(s, "NTIA-DEPENDENCY") == [("missing", "/components/1"), ("missing", "/components/2")]


def test_a_declared_reference_used_twice_is_reported_at_both_places():
    doc = cdx()
    doc["components"].append(dict(doc["components"][0], name="other"))
    assert places(parse(doc), "C-DUP-REF") == [("violation", "/components/0/bom-ref"),
                                               ("violation", "/components/1/bom-ref")]


def test_spdx_package_without_spdxid_is_a_schema_violation_not_a_duplicate():
    doc = spdx()
    del doc["packages"][1]["SPDXID"]
    s = parse(doc)
    assert instances(s, "C-DUP-REF") == []
    assert ("violation", "/packages/1") in places(s, "FMT-SCHEMA")


# ------------------------------------------------------------------ relationship type and direction
def test_provides_is_kept_apart_from_depends_on():
    doc = cdx()
    doc["components"].append({"bom-ref": "spec", "type": "library", "name": "spec", "version": "1"})
    doc["dependencies"][1]["provides"] = ["spec"]
    s = parse(doc)
    entry = next(g for g in s["graph_entries"] if g["ref"] == "a")
    assert entry["depends_on"] == 0 and entry["provides"] == 1          # how many of each the entry declares
    assert [(e["category"], e["raw_type"]) for e in s["edges"] if e["to"] == "spec"] == [("provision", "provides")]
    assert "provision" not in sbom_load.INCLUSION
    assert ("missing", "/components/1") in places(s, "NTIA-DEPENDENCY")       # implemented, not depended on


def test_spdx_relationship_types_keep_their_meaning_and_direction():
    doc = spdx()
    doc["packages"] += [dict(doc["packages"][1], SPDXID="SPDXRef-gcc", name="gcc"),
                        dict(doc["packages"][1], SPDXID="SPDXRef-unity", name="unity")]
    doc["relationships"] += [
        {"spdxElementId": "SPDXRef-gcc", "relationshipType": "BUILD_TOOL_OF", "relatedSpdxElement": "SPDXRef-app"},
        {"spdxElementId": "SPDXRef-unity", "relationshipType": "DEV_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-app"}]
    s = parse(doc)
    by_type = {e["raw_type"]: e for e in s["edges"]}
    assert by_type["BUILD_TOOL_OF"]["category"] == "tooling"
    dev = by_type["DEV_DEPENDENCY_OF"]
    assert dev["category"] == "dependency" and (dev["from"], dev["to"]) == ("SPDXRef-app", "SPDXRef-unity")
    assert dev["scope"] == "dev"
    assert (by_type["DEPENDS_ON"]["from"], by_type["DEPENDS_ON"]["to"]) == ("SPDXRef-app", "SPDXRef-a")
    # a compiler is used to build the software, not included in it
    assert places(s, "NTIA-DEPENDENCY") == [("missing", "/packages/2")]


def test_only_declared_relationships_are_used():
    doc = cdx()
    doc["components"].append({"bom-ref": "b", "type": "library", "name": "libb", "version": "1.0"})
    s = parse(doc)                    # libb is listed next to liba; nothing says what includes it
    assert ("missing", "/components/1") in places(s, "NTIA-DEPENDENCY")
    assert len(s["edges"]) == 1


# ------------------------------------------------------------------ NONE and NOASSERTION
def test_none_as_related_element_is_a_statement_not_a_dangling_reference():
    doc = spdx()
    doc["relationships"].append({"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON",
                                 "relatedSpdxElement": "NONE"})
    s = parse(doc)
    assert instances(s, "C-DANGLING-DEP") == [] and instances(s, "NTIA-DEPENDENCY") == []
    assert [e["special"] for e in s["edges"]] == [None, "NONE"]


def test_noassertion_as_related_element_leaves_the_dependency_unspecified():
    doc = spdx()
    doc["packages"].append(dict(doc["packages"][1], SPDXID="SPDXRef-b", name="libb"))
    doc["relationships"].append({"spdxElementId": "SPDXRef-b", "relationshipType": "DEPENDS_ON",
                                 "relatedSpdxElement": "NOASSERTION"})
    s = parse(doc)
    assert instances(s, "C-DANGLING-DEP") == []
    assert places(s, "NTIA-DEPENDENCY") == [("unspecified", "/packages/2")]


def test_none_is_not_an_element_and_a_missing_element_is_dangling():
    doc = spdx()
    doc["relationships"] += [
        {"spdxElementId": "NONE", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"},
        {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-gone"}]
    assert places(parse(doc), "C-DANGLING-DEP") == [("violation", "/relationships/1/spdxElementId"),
                                                    ("violation", "/relationships/2/relatedSpdxElement")]


def test_element_of_a_declared_external_document_is_not_dangling():
    doc = spdx()
    rel = {"spdxElementId": "SPDXRef-a", "relationshipType": "DEPENDS_ON",
           "relatedSpdxElement": "DocumentRef-base:SPDXRef-libc"}
    doc["relationships"].append(rel)
    assert places(parse(doc), "C-DANGLING-DEP") == [("violation", "/relationships/1/relatedSpdxElement")]
    doc["externalDocumentRefs"] = [{"externalDocumentId": "DocumentRef-base", "spdxDocument": "https://example.com/b",
                                    "checksum": {"algorithm": "SHA1", "checksumValue": "d" * 40}}]
    assert instances(parse(doc), "C-DANGLING-DEP") == []


def test_license_none_is_a_statement_and_noassertion_is_not():
    doc = spdx()
    doc["packages"][1]["licenseConcluded"] = doc["packages"][1]["licenseDeclared"] = "NONE"
    assert instances(parse(doc), "CISA-LICENSE") == []                    # the author concludes: no license
    # what ORT 99.0.0 writes when a package declares nothing: the author concludes nothing either
    doc["packages"][1]["licenseConcluded"], doc["packages"][1]["licenseDeclared"] = "NOASSERTION", "NONE"
    (i,) = instances(parse(doc), "CISA-LICENSE")
    assert (i["status"], i["pointer"], i["observed"]) == ("unspecified", "/packages/1/licenseDeclared", "NONE")
    doc["packages"][1]["licenseConcluded"], doc["packages"][1]["licenseDeclared"] = "NOASSERTION", "MIT"
    assert instances(parse(doc), "CISA-LICENSE") == []
    doc["packages"][1]["licenseConcluded"] = doc["packages"][1]["licenseDeclared"] = "NOASSERTION"
    assert places(parse(doc), "CISA-LICENSE") == [("unspecified", "/packages/1/licenseConcluded")]
    del doc["packages"][1]["licenseConcluded"], doc["packages"][1]["licenseDeclared"]
    assert places(parse(doc), "CISA-LICENSE") == [("missing", "/packages/1")]


# ------------------------------------------------------------------ identity roles
@pytest.mark.parametrize("role, value", [("publisher", "A Ltd"), ("author", "A Ltd"),
                                         ("authors", [{"name": "A Ltd"}])])
def test_publisher_and_author_do_not_stand_in_for_the_supplier(role, value):
    doc = cdx()
    del doc["components"][0]["supplier"], doc["components"][0]["manufacturer"]
    doc["components"][0][role] = value
    s = parse(doc)
    assert places(s, "NTIA-SUPPLIER-NAME") == [("missing", "/components/0")]
    assert places(s, "CISA-PRODUCER") == [("missing", "/components/0")]
    assert s["components"][0]["roles"][role]["pointer"] == f"/components/0/{role}"


def test_manufacturer_answers_the_producer_but_not_the_supplier():
    doc = cdx()
    del doc["components"][0]["supplier"]
    s = parse(doc)
    assert places(s, "NTIA-SUPPLIER-NAME") == [("missing", "/components/0")]
    assert instances(s, "CISA-PRODUCER") == []


def test_spdx_originator_answers_the_producer_but_not_the_supplier():
    doc = spdx()
    del doc["packages"][1]["supplier"]
    s = parse(doc)
    assert places(s, "NTIA-SUPPLIER-NAME") == [("missing", "/packages/1")]
    assert instances(s, "CISA-PRODUCER") == []


# Changed with 0.5.3. Up to 0.5.2 a supplier alone satisfied CISA-PRODUCER. CISA 2026 renamed Supplier Name
# to Component Producer because the old term was read as the distributor as well, and SPDX 2.3.1 Annex
# L.2.2 maps the producer to the originator; the supplier field does not say who created the component.
@pytest.mark.parametrize("supplier", ["A Ltd", "DifferentCo Distributor, LLC"])
def test_a_supplier_alone_is_not_the_producer(supplier):
    """The role decides, not the wording of the name: both rules are judged on the same document."""
    doc = cdx()
    doc["components"][0]["supplier"] = {"name": supplier}
    assert instances(parse(doc), "CISA-PRODUCER") == [] and instances(parse(doc), "NTIA-SUPPLIER-NAME") == []
    del doc["components"][0]["manufacturer"]
    s = parse(doc)
    assert instances(s, "NTIA-SUPPLIER-NAME") == []
    (i,) = instances(s, "CISA-PRODUCER")
    assert (i["status"], i["pointer"], i["expected"]) == ("missing", "/components/0", "manufacturer")
    assert "supplier is given, but that is a different role" in i["reason"]

    doc = spdx()
    doc["packages"][1]["supplier"] = "Organization: " + supplier
    assert instances(parse(doc), "CISA-PRODUCER") == [] and instances(parse(doc), "NTIA-SUPPLIER-NAME") == []
    del doc["packages"][1]["originator"]
    s = parse(doc)
    assert instances(s, "NTIA-SUPPLIER-NAME") == []
    (i,) = instances(s, "CISA-PRODUCER")
    assert (i["status"], i["pointer"], i["expected"]) == ("missing", "/packages/1", "originator")


def test_a_missing_producer_and_an_unasserted_one_stay_apart():
    doc = spdx()
    doc["packages"][1]["originator"] = "NOASSERTION"          # the supplier is still named
    s = parse(doc)
    assert places(s, "CISA-PRODUCER") == [("unspecified", "/packages/1/originator")]
    assert instances(s, "NTIA-SUPPLIER-NAME") == []
    doc["packages"][1]["supplier"] = "NOASSERTION"
    del doc["packages"][1]["originator"]                       # an unasserted supplier says nothing about the producer
    s = parse(doc)
    assert places(s, "CISA-PRODUCER") == [("missing", "/packages/1")]
    assert places(s, "NTIA-SUPPLIER-NAME") == [("unspecified", "/packages/1/supplier")]


@pytest.mark.parametrize("version", ["1.4", "1.5"])
def test_cyclonedx_before_1_6_cannot_express_the_producer(version):
    """components[].manufacturer exists from 1.6 on; the supplier is not read in its place."""
    doc = cdx(specVersion=version)
    for c in doc["components"] + [doc["metadata"]["component"]]:
        del c["manufacturer"]
    if version == "1.4":
        del doc["metadata"]["lifecycles"]
    doc["metadata"]["tools"] = [{"name": "gen", "version": "1.0"}]
    s = parse(doc)
    row = next(r for r in conformance.check_profile(s, "cisa-2026")["rows"] if r["rule"] == "CISA-PRODUCER")
    assert row["result"] == "not expressible" and [i["status"] for i in row["instances"]] == ["not_expressible"]
    assert row["detail"] == f"CycloneDX {version} has no element for this field"
    assert instances(s, "NTIA-SUPPLIER-NAME") == []


def test_metadata_supplier_is_not_the_sbom_author():
    doc = cdx()
    del doc["metadata"]["authors"]
    doc["metadata"]["supplier"] = {"name": "Example Org"}
    s = parse(doc)
    assert s["authors"] == [] and s["other_roles"]["metadata.supplier"]["pointer"] == "/metadata/supplier"
    assert places(s, "NTIA-AUTHOR") == [("missing", "/metadata")]
    assert places(s, "CISA-AUTHOR") == [("missing", "/metadata")]


def test_metadata_manufacturer_is_the_bom_creator_from_1_6_on_and_manufacture_never_is():
    doc = cdx()
    del doc["metadata"]["authors"]
    doc["metadata"]["manufacturer"] = {"name": "Example Org"}
    s = parse(doc)
    assert s["authors"] == ["Example Org"] and s["author_entries"][0]["pointer"] == "/metadata/manufacturer"
    assert instances(s, "CISA-AUTHOR") == []
    old = cdx(specVersion="1.5")
    del old["metadata"]["authors"]
    old["metadata"]["manufacture"] = {"name": "Example Org"}
    assert places(parse(old), "CISA-AUTHOR") == [("missing", "/metadata")]


def test_spdx_tool_creator_is_a_tool_not_an_author():
    s = parse(spdx(creationInfo={"created": "2026-10-01T08:30:00Z", "creators": ["Tool: gen-1.0"]}))
    assert s["authors"] == [] and [(t["name"], t["version"]) for t in s["tools"]] == [("gen", "1.0")]
    assert places(s, "CISA-AUTHOR") == [("missing", "/creationInfo")]


# ------------------------------------------------------------------ timestamp
@pytest.mark.parametrize("value", ["2026-99-99T25:61:61Z", "2026-02-30T10:00:00Z", "2026-10-01T24:00:00Z",
                                   "2026-10-01T08:30:60Z", "2026-10-01 08:30:00Z", "2026-10-01T08:30:00",
                                   "2026-10-01T08:30:00+25:00", "yesterday", 1790843400])
def test_a_timestamp_that_names_no_instant_is_present_but_not_valid(value):
    doc = cdx()
    doc["metadata"]["timestamp"] = value
    s = parse(doc)
    row = next(r for r in conformance.check_profile(s, "ntia-2021")["rows"] if r["rule"] == "NTIA-TIMESTAMP")
    assert row["result"] == "malformed" and row["present"] is True and row["valid"] is False
    assert places(s, "NTIA-TIMESTAMP") == [("malformed", "/metadata/timestamp")]
    assert places(s, "FMT-TIMESTAMP") == [("violation", "/metadata/timestamp")]
    assert instances(s, "FMT-TIMESTAMP")[0]["observed"] == value


@pytest.mark.parametrize("value", ["2026-10-01T08:30:00Z", "2026-10-01T10:30:00.250+02:00", "2016-12-31T23:59:60Z",
                                   "2024-02-29T00:00:00Z", "2026-10-01t08:30:00z"])
def test_rfc_3339_timestamps_are_valid_in_cyclonedx(value):
    doc = cdx()
    doc["metadata"]["timestamp"] = value
    s = parse(doc)
    assert instances(s, "FMT-TIMESTAMP") == [] and instances(s, "NTIA-TIMESTAMP") == []
    assert instances(s, "FMT-SCHEMA") == []


def test_spdx_created_is_utc_in_the_form_the_specification_gives():
    for value, ok in (("2026-10-01T08:30:00Z", True), ("2026-10-01T10:30:00+02:00", False),
                      ("2026-10-01T08:30:00.5Z", False), ("2026-02-30T08:30:00Z", False)):
        doc = spdx()
        doc["creationInfo"]["created"] = value
        assert (instances(parse(doc), "FMT-TIMESTAMP") == []) is ok, value


def test_a_missing_timestamp_points_at_its_parent_and_names_the_field():
    doc = cdx()
    del doc["metadata"]["timestamp"]
    i = instances(parse(doc), "NTIA-TIMESTAMP")[0]
    assert (i["status"], i["pointer"], i["expected"], i["present"]) == ("missing", "/metadata", "timestamp", False)


# ------------------------------------------------------------------ signature
def test_signature_presence_structure_and_verification_are_three_things():
    unsigned = cdx()
    del unsigned["signature"]
    none = conformance.signature_state(parse(unsigned))
    assert none == {"present": False, "structure_valid": None, "verified": "not applicable", "problems": []}
    junk = parse(cdx(signature={"unexpected": "value"}))
    state = conformance.signature_state(junk)
    assert state["present"] is True and state["structure_valid"] is False and state["verified"] == "not performed"
    assert places(junk, "CISA-AUTHOR-SIGNATURE") == [("malformed", "/signature")]
    assert any(p.startswith("/signature") for _s, p in places(junk, "FMT-SCHEMA"))
    good = parse(cdx(signature={"algorithm": "ES256", "value": "AQID"}))
    state = conformance.signature_state(good)
    assert state["present"] is True and state["structure_valid"] is True and state["verified"] == "not performed"
    assert instances(good, "CISA-AUTHOR-SIGNATURE") == []


# ------------------------------------------------------------------ versions
@pytest.mark.parametrize("doc, word", [
    (cdx(specVersion="1.3"), "1.3"), (cdx(specVersion="2.0"), "2.0"), (cdx(specVersion="1.60"), "1.60"),
    (spdx(spdxVersion="SPDX-2.2"), "SPDX-2.2"), (spdx(spdxVersion="SPDX-2.30"), "SPDX-2.30"),
    ({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}, "SPDX 3"),
    ({"spdxVersion": "SPDX-3.0", "SPDXID": "SPDXRef-DOCUMENT"}, "SPDX-3.0")])
def test_versions_outside_the_supported_set_are_refused(doc, word):
    with pytest.raises(SbomError) as e:
        parse(doc)
    assert word in str(e.value) and "unsupported" in str(e.value)


@pytest.mark.parametrize("version", sbom_load.SUPPORTED["CycloneDX"])
def test_every_supported_cyclonedx_version_is_read_with_its_own_schema(version):
    doc = cdx(specVersion=version)
    if version in ("1.4", "1.5"):                              # components[].manufacturer exists from 1.6 on
        for c in doc["components"] + [doc["metadata"]["component"]]:
            del c["manufacturer"]
    if version == "1.4":
        del doc["metadata"]["lifecycles"]
        doc["metadata"]["tools"] = [{"name": "gen", "version": "1.0"}]
    s = parse(doc)
    assert s["spec_version"] == version and instances(s, "FMT-SCHEMA") == []
    row = next(r for r in conformance.check_profile(s, "cisa-2026")["rows"] if r["rule"] == "CISA-GENERATION-CONTEXT")
    assert row["result"] == ("not expressible" if version == "1.4" else "present")


def test_a_field_of_a_later_version_is_not_read_into_an_earlier_one():
    doc = cdx(specVersion="1.5")
    del doc["metadata"]["authors"]
    doc["metadata"]["manufacturer"] = {"name": "Example Org"}          # exists from 1.6 on
    s = parse(doc)
    assert s["authors"] == []
    assert any(p == "/metadata" or p.startswith("/metadata/manufacturer") for _s, p in places(s, "FMT-SCHEMA"))


# ------------------------------------------------------------------ wrong types
def test_wrong_types_are_located_and_do_not_stop_the_check():
    doc = cdx()
    doc["metadata"]["authors"] = "Example Org"
    doc["components"][0]["licenses"] = "MIT"
    doc["components"][0]["hashes"] = {"alg": "SHA-256"}
    doc["dependencies"] = {"ref": "app"}
    doc["components"].append("not a component")
    s = parse(doc)
    schema = dict((p, s_) for s_, p in places(s, "FMT-SCHEMA"))
    for ptr in ("/metadata/authors", "/components/0/licenses", "/components/0/hashes", "/dependencies", "/components/1"):
        assert ptr in schema, ptr
    assert places(s, "CISA-AUTHOR") == [("missing", "/metadata")]
    assert places(s, "CISA-LICENSE") == [("missing", "/components/0")]
    assert {t["pointer"] for t in s["type_problems"]} >= {"/metadata/authors", "/components/0/licenses"}
    observed = next(i for i in instances(s, "FMT-SCHEMA") if i["pointer"] == "/metadata/authors")["observed"]
    assert observed == "Example Org"


def test_spdx_wrong_types_are_located():
    doc = spdx()
    doc["packages"][1]["checksums"] = SHA
    doc["relationships"] = "none"
    s = parse(doc)
    assert {"/packages/1/checksums", "/relationships"} <= {p for _s, p in places(s, "FMT-SCHEMA")}
    assert ("missing", "/packages/1") in places(s, "CISA-HASH-VALUE")


def test_presence_and_validity_are_counted_separately():
    doc = cdx()
    doc["components"][0]["hashes"][0]["content"] = "z" * 64
    row = next(r for r in conformance.check_profile(parse(doc), "cisa-2026")["rows"] if r["rule"] == "CISA-HASH-VALUE")
    i = row["instances"][0]
    assert (i["status"], i["present"], i["valid"]) == ("malformed", True, False)
    assert i["pointer"] == "/components/0/hashes/0/content" and i["observed"] == "z" * 64
    assert row["malformed"] == 1 and row["missing"] == 0


# ------------------------------------------------------------------ the rule table
def test_every_rule_has_a_source_and_a_kind():
    table = conformance.rule_table()
    used = {rid for spec in conformance.PROFILES.values() for _f, _l, rid in spec["fields"] + spec["other_fields"]}
    assert used <= set(table["rules"])
    for rid, r in table["rules"].items():
        assert r["kind"] in ("standard-requirement", "standard-recommendation", "format-constraint", "heuristic"), rid
        if r["kind"] == "heuristic":                   # sbomcheck's own observation: no standard says so
            assert "standard" not in r and r["clause"].startswith("none"), rid
        else:
            assert all(k.strip() in table["standards"] for k in r["standard"].split(",")), rid
        assert r["clause"] and r["condition"], rid
        assert r["class"].startswith("SBC") and r["class"] in report.RULES, rid
    assert table["rules"]["NTIA-SUPPLIER-NAME"]["kind"] == "standard-requirement"
    assert table["rules"]["NTIA-REC-HASH"]["kind"] == "standard-recommendation"
    assert table["rules"]["FMT-SCHEMA"]["kind"] == "format-constraint"
    assert table["rules"]["Q-DEFAULT-AUTHOR"]["kind"] == "heuristic"
    for std in table["standards"].values():
        assert std["source"].startswith("https://") and std["status"]


def test_the_described_component_is_checked_like_any_other():
    doc = cdx()
    del doc["metadata"]["component"]["version"]
    assert places(parse(doc), "NTIA-COMPONENT-VERSION") == [("missing", "/metadata/component")]
    sp = spdx()
    del sp["packages"][0]["versionInfo"]
    assert places(parse(sp), "NTIA-COMPONENT-VERSION") == [("missing", "/packages/0")]


# ------------------------------------------------------------------ reports
def run_check(tmp_path, doc, name="s.json"):
    path = tmp_path / name
    path.write_text(json.dumps(doc, indent=2), encoding="utf8")
    out = tmp_path / "out"
    # --fail-on error: these tests are about what counts as an error (the default threshold is warning)
    code = cli.main(["check", str(path), "--out-dir", str(out), "--quiet", "--fail-on", "error"])
    return code, out


def test_json_markdown_and_sarif_carry_rule_ids_and_places(tmp_path):
    doc = cdx(signature={"unexpected": "value"})
    doc["metadata"]["timestamp"] = "2026-99-99T25:61:61Z"
    del doc["components"][0]["supplier"]
    code, out = run_check(tmp_path, doc)
    assert code == 1                                            # format violations are errors
    rep = json.loads((out / "report.json").read_text())
    finding = next(f for f in rep["findings"] if f["check"] == "NTIA-SUPPLIER-NAME")
    assert finding["rule"] == "SBC011" and finding["instances"][0]["pointer"] == "/components/0"
    assert finding["instances"][0]["expected"] == "supplier" and finding["locations"][0]["line"] > 1
    ts = next(f for f in rep["findings"] if f["check"] == "FMT-TIMESTAMP")
    assert ts["rule"] == "SBC013" and ts["instances"][0]["observed"] == "2026-99-99T25:61:61Z"
    sig = rep["sbom_summary"]["signature"]
    assert (sig["present"], sig["structure_valid"], sig["verified"]) == (True, False, "not performed") and sig["problems"]
    sarif = json.loads((out / "report.sarif").read_text())
    run = sarif["runs"][0]
    ids = {r["ruleId"] for r in run["results"]}
    assert {"NTIA-SUPPLIER-NAME", "CISA-AUTHOR-SIGNATURE", "FMT-TIMESTAMP", "FMT-SCHEMA"} <= ids
    declared = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert ids <= set(declared) and declared["FMT-TIMESTAMP"]["properties"]["kind"] == "format-constraint"
    res = next(r for r in run["results"] if r["ruleId"] == "FMT-TIMESTAMP")
    loc = res["locations"][0]
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "/metadata/timestamp"
    assert loc["physicalLocation"]["region"]["startLine"] > 1
    md = (out / "report.md").read_text()
    assert "FMT-TIMESTAMP" in md and "/metadata/timestamp" in md and "NTIA-SUPPLIER-NAME" in md


def test_rules_command_prints_the_mapping(capsys):
    assert cli.main(["rules", "--json"]) == 0
    table = json.loads(capsys.readouterr().out)
    assert table["rules"]["CISA-PRODUCER"]["read_from"]["spdx"] and table["standards"]["cisa-2026"]["version"]
    assert cli.main(["rules", "C-DANGLING-DEP"]) == 0
    assert "C-DANGLING-DEP" in capsys.readouterr().out
    assert cli.main(["rules", "NO-SUCH-RULE"]) == 2


def test_the_documents_are_the_tables(capsys):
    """docs/rules.md and docs/generators.md are generated; regenerate them when a table changes:
    sbomcheck rules --markdown > docs/rules.md; sbomcheck tools --markdown > docs/generators.md"""
    import os
    docs = os.path.join(os.path.dirname(__file__), "..", "docs")
    assert open(os.path.join(docs, "rules.md"), encoding="utf8").read() == cli.rules_markdown()
    assert open(os.path.join(docs, "generators.md"), encoding="utf8").read() == cli.tools_markdown()
    assert cli.main(["rules", "--markdown"]) == 0 and capsys.readouterr().out == cli.rules_markdown()
    for rid in conformance.rule_table()["rules"]:
        assert f"| `{rid}` |" in cli.rules_markdown()


def test_a_value_that_cannot_be_what_the_field_says_does_not_satisfy_the_minimum_element():
    doc = cdx()
    doc["components"][0]["purl"] = "liba@1.0"                      # not a package URL
    s = parse(doc)
    assert places(s, "NTIA-UNIQUE-ID") == [("malformed", "/components/0/purl")]
    assert places(s, "C-PURL-SYNTAX") == [("violation", "/components/0/purl")]
    doc["components"][0]["cpe"] = "cpe:2.3:a:a_ltd:liba:1.0:*:*:*:*:*:*:*"   # another identifier is there
    assert instances(parse(doc), "NTIA-UNIQUE-ID") == []
    doc = cdx()
    doc["components"][0]["hashes"][0]["content"] = "ab12"         # called SHA-256, four characters long
    s = parse(doc)
    assert places(s, "CISA-HASH-VALUE") == [("malformed", "/components/0/hashes/0/content")]
    assert places(s, "C-HASH-LENGTH") == [("violation", "/components/0/hashes/0")]
    assert instances(s, "CISA-HASH-ALGORITHM") == []


# ------------------------------------------------------------------ found in the review of 0.4.0
def issue(sbom, rule_id):
    return next((i for i in conformance.check_format(sbom) + conformance.check_consistency(sbom)
                 if i["rule"] == rule_id), None)


def many_invalid_components(n):
    return [{"bom-ref": f"x{i}", "type": "invalid-type", "name": f"x{i}", "version": "1"} for i in range(n)]


def test_an_invalid_signature_is_seen_behind_any_number_of_other_schema_errors():
    """0.4.0 kept the first 500 schema errors and judged the signature from that list."""
    doc = cdx(signature={"unexpected": "value"})
    doc["components"] = many_invalid_components(501)
    s = parse(doc)
    state = conformance.signature_state(s)
    assert state["present"] is True and state["structure_valid"] is False and state["problems"]
    assert places(s, "CISA-AUTHOR-SIGNATURE") == [("malformed", "/signature")]
    schema = issue(s, "FMT-SCHEMA")
    assert schema["count"] == len(schema["instances"]) >= 502          # every one of them, none dropped
    pointers = {i["pointer"] for i in schema["instances"]}
    assert {"/components/0/type", "/components/500/type"} <= pointers and any(p.startswith("/signature") for p in pointers)


def test_a_valid_signature_stays_valid_behind_the_same_errors():
    doc = cdx()
    doc["components"] = many_invalid_components(501)
    s = parse(doc)
    assert conformance.signature_state(s)["structure_valid"] is True
    assert instances(s, "CISA-AUTHOR-SIGNATURE") == []
    assert issue(s, "FMT-SCHEMA")["count"] == 501


def test_report_json_holds_every_instance_however_many(tmp_path):
    doc = cdx()
    doc["components"] = [{"bom-ref": f"c{i}", "type": "library", "name": f"c{i}", "version": "1"} for i in range(2500)]
    doc["dependencies"] = [{"ref": "app", "dependsOn": [f"c{i}" for i in range(2500)]}]
    code, out = run_check(tmp_path, doc)
    rep = json.loads((out / "report.json").read_text())
    finding = next(f for f in rep["findings"] if f["check"] == "NTIA-SUPPLIER-NAME")
    assert finding["instance_count"] == len(finding["instances"]) == 2500
    assert finding["instances"][-1]["pointer"] == "/components/2499"
    # the readable report shows a few and says how many there are
    md = (out / "report.md").read_text()
    assert md.count("/components/") < 200 and "2500" in md


def nested_services():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{"type": "library", "bom-ref": "a", "name": "a"}],
            "services": [{"bom-ref": "outer", "name": "outer",
                          "services": [{"bom-ref": "inner", "name": "inner",
                                        "services": [{"bom-ref": "innermost", "name": "innermost"}]}]}],
            "dependencies": [{"ref": "a", "dependsOn": ["inner", "innermost"]}, {"ref": "inner", "dependsOn": []}]}


def test_a_service_nested_in_a_service_can_be_referenced():
    """0.4.0 collected the references of top-level services only and called `inner` dangling."""
    s = parse(nested_services())
    assert issue(s, "C-DANGLING-DEP") is None and issue(s, "FMT-SCHEMA") is None
    where = {e["ref"]: e["pointer"] for e in s["other_elements"]}
    assert where == {"outer": "/services/0", "inner": "/services/0/services/0",
                     "innermost": "/services/0/services/0/services/0"}
    assert {e["kind"] for e in s["other_elements"]} == {"service"}


def test_a_reference_no_service_declares_is_still_dangling():
    doc = nested_services()
    doc["dependencies"][0]["dependsOn"].append("no-such-service")
    assert places(parse(doc), "C-DANGLING-DEP") == [("violation", "/dependencies/0/dependsOn/2")]


def test_a_nested_service_that_repeats_a_reference_is_a_duplicate_at_its_own_place():
    doc = nested_services()
    doc["services"][0]["services"][0]["bom-ref"] = "a"               # the component's reference
    doc["dependencies"] = [{"ref": "a", "dependsOn": ["innermost"]}]
    s = parse(doc)
    assert places(s, "C-DUP-REF") == [("violation", "/components/0/bom-ref"),
                                      ("violation", "/services/0/services/0/bom-ref")]
    assert issue(s, "C-DANGLING-DEP") is None


def test_components_listed_as_tools_declare_references_too():
    doc = cdx()
    doc["metadata"]["tools"]["components"][0]["bom-ref"] = "the-generator"
    doc["dependencies"].append({"ref": "the-generator", "dependsOn": []})
    s = parse(doc)
    assert issue(s, "C-DANGLING-DEP") is None                       # a component, wherever it is listed
    assert {"ref": "the-generator", "pointer": "/metadata/tools/components/0", "kind": "component"} in s["other_elements"]


# ------------------------------------------------------------------ found in the review of 0.4.1
def minimal(**over):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "components": [{"type": "library", "bom-ref": "app", "name": "app"}]}
    doc.update(over)
    return doc


def test_the_registry_records_what_each_declaring_object_is_not_what_its_parent_is():
    """0.4.1 gave a nested object the kind of the list it was found under: a component's supplier
    became a component."""
    doc = minimal(services=[{"bom-ref": "outer", "name": "outer", "services": [{"bom-ref": "inner", "name": "inner"}]}],
                  vulnerabilities=[{"bom-ref": "vuln", "id": "CVE-2026-0001"}],
                  compositions=[{"bom-ref": "comp", "aggregate": "complete"}],
                  metadata={"supplier": {"bom-ref": "doc-org", "name": "Maker"},
                            "tools": {"components": [{"type": "application", "bom-ref": "tool", "name": "gen"}],
                                      "services": [{"bom-ref": "tool-svc", "name": "gen-api"}]}})
    doc["components"][0].update({"supplier": {"bom-ref": "org", "name": "Supplier Inc."},
                                 "licenses": [{"license": {"bom-ref": "lic", "id": "MIT"}}],
                                 "evidence": {"licenses": [{"license": {"bom-ref": "ev-lic", "id": "MIT"}}]}})
    kinds = {e["pointer"]: e["kind"] for e in parse(doc)["other_elements"]}
    assert kinds == {"/components/0/supplier": "organizationalEntity", "/components/0/licenses/0/license": "license",
                     "/components/0/evidence/licenses/0/license": "license", "/services/0": "service",
                     "/services/0/services/0": "service", "/vulnerabilities/0": "vulnerability",
                     "/compositions/0": "compositions", "/metadata/supplier": "organizationalEntity",
                     "/metadata/tools/components/0": "component", "/metadata/tools/services/0": "service"}


@pytest.mark.parametrize("extra, declared_by, where", [
    ({"licenses": [{"license": {"bom-ref": "target", "id": "MIT"}}]}, "a license", "/components/0/licenses/0/license"),
    ({"supplier": {"bom-ref": "target", "name": "Supplier Inc."}}, "an organization", "/components/0/supplier")])
def test_a_dependency_cannot_reference_a_license_or_an_organization(extra, declared_by, where):
    """0.4.1 accepted any reference that some object of the document declared."""
    doc = minimal(dependencies=[{"ref": "app", "dependsOn": ["target"]}])
    doc["components"][0].update(extra)
    s = parse(doc)
    (i,) = issue(s, "C-DANGLING-DEP")["instances"]
    assert (i["status"], i["pointer"], i["observed"]) == ("violation", "/dependencies/0/dependsOn/0", "target")
    assert declared_by in i["reason"] and where in i["reason"] and "a component or a service" in i["reason"]
    assert issue(s, "FMT-SCHEMA") is None                      # the schema cannot see it: both are strings


def test_the_target_type_is_checked_for_ref_and_provides_as_well():
    doc = minimal(vulnerabilities=[{"bom-ref": "vuln", "id": "CVE-2026-0001"}],
                  dependencies=[{"ref": "vuln", "dependsOn": []}, {"ref": "app", "provides": ["vuln"]}])
    assert places(parse(doc), "C-DANGLING-DEP") == [("violation", "/dependencies/0/ref"),
                                                    ("violation", "/dependencies/1/provides/0")]


def test_nested_services_and_components_are_valid_targets_wherever_they_stand():
    doc = minimal(services=[{"bom-ref": "outer", "name": "outer", "services": [{"bom-ref": "inner", "name": "inner"}]}],
                  metadata={"component": {"type": "application", "bom-ref": "root", "name": "root",
                                          "components": [{"type": "library", "bom-ref": "part", "name": "part"}]}},
                  dependencies=[{"ref": "app", "dependsOn": ["inner", "outer", "part", "root"]},
                                {"ref": "inner", "dependsOn": []}])
    assert issue(parse(doc), "C-DANGLING-DEP") is None


def test_a_reference_declared_by_a_component_and_by_something_else_resolves_and_is_a_duplicate():
    doc = minimal(dependencies=[{"ref": "app", "dependsOn": ["b"]}])
    doc["components"].append({"type": "library", "bom-ref": "b", "name": "b",
                              "licenses": [{"license": {"bom-ref": "b", "id": "MIT"}}]})
    s = parse(doc)
    assert issue(s, "C-DANGLING-DEP") is None                                 # the component answers it
    assert [p for _s, p in places(s, "C-DUP-REF")] == ["/components/1/bom-ref", "/components/1/licenses/0/license/bom-ref"]


def test_a_bom_ref_where_the_format_version_defines_none_declares_nothing():
    doc = minimal(specVersion="1.4", dependencies=[{"ref": "app", "dependsOn": ["lic"]}])
    doc["components"][0]["licenses"] = [{"license": {"bom-ref": "lic", "id": "MIT"}}]      # 1.5 and later
    s = parse(doc)
    assert s["other_elements"] == []
    (i,) = issue(s, "C-DANGLING-DEP")["instances"]
    assert "no element of the document declares this reference" in i["reason"]
    assert any(p.startswith("/components/0/licenses/0") for _s, p in places(s, "FMT-SCHEMA"))


def test_two_different_objects_with_one_reference_are_a_duplicate_whatever_they_are():
    """0.4.1 compared components and services only; a tool component was left out."""
    doc = minimal(metadata={"tools": {"components": [{"type": "application", "bom-ref": "app",
                                                      "name": "unrelated-generator", "version": "1.0"}]}})
    s = parse(doc)
    dup = issue(s, "C-DUP-REF")
    assert dup["kind"] == "error" and [i["pointer"] for i in dup["instances"]] == [
        "/components/0/bom-ref", "/metadata/tools/components/0/bom-ref"]
    assert all("/components/0, /metadata/tools/components/0" in i["reason"] for i in dup["instances"])
    assert issue(s, "C-RESTATED-REF") is None
    # the same between other kinds of object
    doc = minimal(vulnerabilities=[{"bom-ref": "x", "id": "CVE-2026-0001"}])
    doc["components"][0]["licenses"] = [{"license": {"bom-ref": "x", "id": "MIT"}}]
    assert [p for _s, p in places(parse(doc), "C-DUP-REF")] == ["/components/0/licenses/0/license/bom-ref",
                                                                "/vulnerabilities/0/bom-ref"]


def test_one_object_written_at_two_places_is_reported_apart_from_a_duplicate():
    """What cdxgen 12 and 13 write: the generator under metadata.tools and again, field for field, as
    the annotator of an annotation. The reference still names one element; reported one level lower."""
    doc = cdx()
    tool = {"type": "application", "name": "gen", "version": "1.0", "bom-ref": "pkg:npm/gen@1.0"}
    doc["metadata"]["tools"]["components"][0] = dict(tool)
    doc["annotations"] = [{"bom-ref": "note-1", "subjects": ["a"], "annotator": {"component": dict(tool)},
                           "timestamp": "2026-10-01T08:30:00Z", "text": "generated"}]
    s = parse(doc)
    assert issue(s, "C-DUP-REF") is None and issue(s, "FMT-SCHEMA") is None
    again = issue(s, "C-RESTATED-REF")
    assert again["kind"] == "suspicious" and sorted(i["pointer"] for i in again["instances"]) == [
        "/annotations/0/annotator/component/bom-ref", "/metadata/tools/components/0/bom-ref"]
    # one field differs: two objects, one reference
    doc["annotations"][0]["annotator"]["component"]["version"] = "2.0"
    s = parse(doc)
    assert issue(s, "C-RESTATED-REF") is None
    assert sorted(p for _s, p in places(s, "C-DUP-REF")) == ["/annotations/0/annotator/component/bom-ref",
                                                             "/metadata/tools/components/0/bom-ref"]


def test_two_entries_of_the_inventory_with_one_reference_are_a_duplicate_even_when_identical():
    doc = minimal()
    doc["components"].append(dict(doc["components"][0]))
    s = parse(doc)
    assert issue(s, "C-RESTATED-REF") is None
    assert [p for _s, p in places(s, "C-DUP-REF")] == ["/components/0/bom-ref", "/components/1/bom-ref"]
    doc = minimal(services=[{"bom-ref": "svc", "name": "api", "services": [{"bom-ref": "svc", "name": "api"}]},
                            {"bom-ref": "svc", "name": "api"}])
    doc["services"][0]["services"][0] = dict(doc["services"][1])
    s = parse(doc)
    assert issue(s, "C-RESTATED-REF") is None
    assert len(places(s, "C-DUP-REF")) == 3


def test_one_license_object_repeated_on_two_components_is_a_restatement():
    doc = minimal()
    doc["components"].append({"type": "library", "bom-ref": "b", "name": "b"})
    for c in doc["components"]:
        c["licenses"] = [{"license": {"bom-ref": "license-mit", "id": "MIT"}}]
    s = parse(doc)
    assert issue(s, "C-DUP-REF") is None
    assert sorted(p for _s, p in places(s, "C-RESTATED-REF")) == ["/components/0/licenses/0/license/bom-ref",
                                                                  "/components/1/licenses/0/license/bom-ref"]
    doc["components"][1]["licenses"][0]["license"]["id"] = "Apache-2.0"         # another license, same reference
    s = parse(doc)
    assert issue(s, "C-RESTATED-REF") is None and len(places(s, "C-DUP-REF")) == 2


def test_a_restated_element_is_a_warning_and_a_duplicate_an_error_on_the_command_line(tmp_path):
    doc = cdx()
    tool = {"type": "application", "name": "gen", "version": "1.0", "bom-ref": "pkg:npm/gen@1.0"}
    doc["metadata"]["tools"]["components"][0] = dict(tool)
    doc["annotations"] = [{"bom-ref": "note-1", "subjects": ["a"], "annotator": {"component": dict(tool)},
                           "timestamp": "2026-10-01T08:30:00Z", "text": "generated"}]
    code, out = run_check(tmp_path, doc)
    rep = json.loads((out / "report.json").read_text())
    finding = next(f for f in rep["findings"] if f["check"] == "C-RESTATED-REF")
    assert code == 0 and finding["level"] == "warning" and finding["instance_count"] == 2
    doc["metadata"]["tools"]["components"][0]["name"] = "another-generator"
    code, out = run_check(tmp_path, doc, "t.json")
    rep = json.loads((out / "report.json").read_text())
    assert code == 1 and next(f for f in rep["findings"] if f["check"] == "C-DUP-REF")["level"] == "error"


# The four documents of the review of 0.4.1, as it sent them (reference-cases/*.json).
_APP = {"type": "library", "bom-ref": "app", "name": "app"}
REVIEW_CASES = {
    "dependency-to-license": (
        minimal(components=[dict(_APP, licenses=[{"license": {"bom-ref": "lic", "id": "MIT"}}])],
                dependencies=[{"ref": "app", "dependsOn": ["lic"]}]),
        1, {"C-DANGLING-DEP": ["/dependencies/0/dependsOn/0"]}),
    "dependency-to-supplier": (
        minimal(components=[dict(_APP, supplier={"bom-ref": "supplier-org", "name": "Supplier Inc."})],
                dependencies=[{"ref": "app", "dependsOn": ["supplier-org"]}]),
        1, {"C-DANGLING-DEP": ["/dependencies/0/dependsOn/0"]}),
    "duplicate-tool-component-ref": (
        minimal(components=[{"type": "library", "bom-ref": "shared", "name": "app"}],
                metadata={"tools": {"components": [{"type": "application", "bom-ref": "shared",
                                                    "name": "unrelated-generator", "version": "1.0"}]}}),
        1, {"C-DUP-REF": ["/components/0/bom-ref", "/metadata/tools/components/0/bom-ref"]}),
    "nested-service-valid": (
        minimal(services=[{"bom-ref": "outer", "name": "outer", "services": [{"bom-ref": "inner", "name": "inner"}]}],
                dependencies=[{"ref": "app", "dependsOn": ["inner"]}, {"ref": "inner", "dependsOn": []}]),
        0, {}),
}


@pytest.mark.parametrize("name", sorted(REVIEW_CASES))
def test_the_documents_of_the_review_of_0_4_1_on_the_command_line(tmp_path, name):
    doc, exit_code, expected = REVIEW_CASES[name]
    code, out = run_check(tmp_path, doc)
    rep = json.loads((out / "report.json").read_text())
    errors = {f["check"]: [i["pointer"] for i in f["instances"]] for f in rep["findings"] if f["level"] == "error"}
    assert (code, errors) == (exit_code, expected)
    sarif = json.loads((out / "report.sarif").read_text())
    assert sorted({r["ruleId"] for r in sarif["runs"][0]["results"] if r["level"] == "error"}) == sorted(expected)


def test_spdx_references_are_not_typed_and_duplicates_are_always_duplicates():
    doc = spdx()
    doc["files"] = [{"SPDXID": "SPDXRef-f", "fileName": "./a.c", "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}]}]
    doc["relationships"].append({"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-f"})
    assert issue(parse(doc), "C-DANGLING-DEP") is None
    doc["packages"].append(dict(doc["packages"][1]))                      # the same package, written twice
    s = parse(doc)
    assert issue(s, "C-RESTATED-REF") is None
    assert [p for _s, p in places(s, "C-DUP-REF")] == ["/packages/1/SPDXID", "/packages/2/SPDXID"]


def test_the_described_component_is_part_of_the_consistency_checks():
    """0.4.0 ran the package URL and hash checks over the listed components only."""
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "bom-ref": "root", "name": "sample", "version": "1.0",
                                      "purl": "pkg:npm/sample@2.0"}}}
    (i,) = issue(parse(doc), "C-PURL-VERSION")["instances"]
    assert (i["status"], i["pointer"], i["observed"]) == ("observation", "/metadata/component/purl", "pkg:npm/sample@2.0")
    doc["metadata"]["component"]["purl"] = "pkg:npm/sample@1.0"
    assert issue(parse(doc), "C-PURL-VERSION") is None                 # the two agree: nothing to say
    doc["metadata"]["component"]["purl"] = "sample@1.0"
    assert places(parse(doc), "C-PURL-SYNTAX") == [("violation", "/metadata/component/purl")]
    doc["metadata"]["component"]["purl"] = "pkg:npm/sample@1.0"
    doc["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": "ab12"}]
    assert places(parse(doc), "C-HASH-LENGTH") == [("violation", "/metadata/component/hashes/0")]


def test_components_nested_in_the_described_component_are_part_of_them_too():
    doc = cdx()
    doc["metadata"]["component"]["components"] = [{"type": "library", "bom-ref": "part", "name": "part",
                                                   "version": "3.0", "purl": "pkg:generic/part@4.0"}]
    (i,) = issue(parse(doc), "C-PURL-VERSION")["instances"]
    assert i["pointer"] == "/metadata/component/components/0/purl"


def test_the_described_spdx_package_is_checked_the_same_way():
    doc = spdx()
    doc["packages"][0]["externalRefs"][0]["referenceLocator"] = "pkg:generic/app@2.0"      # versionInfo is 1.0
    (i,) = issue(parse(doc), "C-PURL-VERSION")["instances"]
    assert i["pointer"] == "/packages/0/externalRefs/0" and i["observed"] == "pkg:generic/app@2.0"
    doc["packages"][0]["externalRefs"][0]["referenceLocator"] = "pkg:generic/app@1.0"
    doc["packages"][0]["checksums"][0]["checksumValue"] = "ab12"
    s = parse(doc)
    assert issue(s, "C-PURL-VERSION") is None
    assert places(s, "C-HASH-LENGTH") == [("violation", "/packages/0/checksums/0")]


def test_observations_cover_the_described_component_except_the_one_about_inventory_entries():
    doc = cdx()
    doc["metadata"]["component"]["type"] = "machine-learning-model"
    assert [i["pointer"] for i in issue(parse(doc), "Q-UNCHECKED-TYPE")["instances"]] == ["/metadata/component"]
    # Syft describes a scanned directory as a component of type file; that is not a file listed in the inventory
    doc["metadata"]["component"]["type"] = "file"
    assert issue(parse(doc), "Q-FILE-LEVEL") is None
    doc["components"][0]["type"] = "file"
    assert [i["pointer"] for i in issue(parse(doc), "Q-FILE-LEVEL")["instances"]] == ["/components/0"]
    # a described component that the dependency graph does not mention
    doc = cdx(dependencies=[{"ref": "a", "dependsOn": []}])
    assert [i["pointer"] for i in issue(parse(doc), "Q-NOT-IN-GRAPH")["instances"]] == ["/metadata/component"]


# ------------------------------------------------------------------ SPDX 2.3 generation context
# Changed with 0.5.3. Up to 0.5.2 the generation context was "not expressible" for every SPDX 2.3 document.
# SPDX 2.3.1 Annex L.2.2 maps CISA 2026's SBOM Generation Context to the creator comment (clause 6.10),
# which contains one of Design, Source, Build, Analyzed, Deployed, Runtime. Each case changes that field only.
@pytest.mark.parametrize("comment, phases", [
    ("Source", ["Source"]),
    ("Lifecycle phase: pre-build. SBOM type: Source", ["Source"]),         # "pre-build" is not Build
    ("analyzed", ["Analyzed"]),
    ("Design and Runtime", ["Design", "Runtime"]),
    ("An SBOM of an open-source project", []),                             # not Source
    ("Contact the release team for documentation.", []),
    ("", [])])
def test_spdx_generation_context_is_read_from_the_creator_comment(comment, phases):
    doc = spdx()
    doc["creationInfo"]["comment"] = comment
    s = parse(doc)
    assert s["lifecycles"] == phases
    row = next(r for r in conformance.check_profile(s, "cisa-2026")["rows"] if r["rule"] == "CISA-GENERATION-CONTEXT")
    if phases:
        assert (row["result"], row["value"], row["instances"]) == ("present", ", ".join(phases), [])
    else:
        (i,) = row["instances"]
        assert row["result"] == "missing" and (i["status"], i["pointer"], i["present"]) == \
            ("missing", "/creationInfo/comment", True)
    assert row["where"].startswith("creationInfo.comment")


def test_spdx_without_a_creator_comment_states_no_generation_context():
    doc = spdx()
    del doc["creationInfo"]["comment"]
    s = parse(doc)
    assert places(s, "CISA-GENERATION-CONTEXT") == [("missing", "/creationInfo")]      # the parent that exists
    assert conformance.is_pre_build(s) is None
    assert conformance.is_pre_build(parse(spdx())) is True                               # "Source"
    doc["creationInfo"]["comment"] = "Deployed"
    assert conformance.is_pre_build(parse(doc)) is False
    del doc["creationInfo"]
    (i,) = instances(parse(doc), "CISA-GENERATION-CONTEXT")
    assert (i["status"], i["pointer"]) == ("missing", "")


# ------------------------------------------------------------------ CPE as a component identifier
# Changed with 0.5.5. Up to 0.5.4 only a package URL was checked for syntax; any other identifier counted as
# soon as it was not empty, so a component whose only identifier was the CPE "foo" had an identifier. The two
# patterns are those of SPDX 2.3.1 Annex F.2.1 and F.2.2 (NIST's CPE naming schema).
CPE23 = "cpe:2.3:a:example:liba:1.0:*:*:*:*:*:*:*"
CPE22 = "cpe:/a:example:liba:1.0"


@pytest.mark.parametrize("value", [
    CPE23, "cpe:2.3:o:linux:linux_kernel:6.1:-:*:*:*:*:arm64:*", "cpe:2.3:a:vendor:prod:1.?:*:*:en-us:*:*:*:*",
    r"cpe:2.3:a:foo\\bar:big\$money_2010:*:*:*:*:special:ipod_touch:80gb:*",          # NISTIR 7695, 6.2.3.3
    r"cpe:2.3:a:vendor:pro\:duct:1.0:*:*:*:*:*:*:*",                                   # an escaped colon
    CPE22, "cpe:/o:microsoft:windows_xp:::pro", "cpe:/a:hp:insight_diagnostics:7.4.0.1570:-:~~online~win2003~x64~",
    "cpe:/a:foo%5cbar:big%24money_manager_2010:::~~special~ipod_touch~80gb~"])
def test_well_formed_cpe_names_of_both_bindings_are_accepted(value):
    assert conformance.cpe_problem(value) is None


@pytest.mark.parametrize("value, says", [
    ("foo", "neither a CPE 2.3 formatted string"),
    ("zlib:1.3.1", "neither a CPE 2.3 formatted string"),
    ("cpe:", "neither a CPE 2.3 formatted string"),
    ("cpe:2.2:a:zlib:zlib", "neither a CPE 2.3 formatted string"),
    ("cpe:2.3:a:example:liba", "has 11 components after cpe:2.3:"),                    # the prefix alone is not enough
    ("cpe:2.3:", "has 11 components after cpe:2.3:"),
    ("cpe:2.3:a:example:liba:1.0:*:*:*:*:*:*:*:*", "this one has 12"),
    ("cpe:2.3:x:example:liba:1.0:*:*:*:*:*:*:*", "the part is 'x'"),
    ("cpe:2.3:a:acme inc:liba:1.0:*:*:*:*:*:*:*", "the vendor component 'acme inc' is not valid"),
    ("cpe:2.3:a:acme:lib+a:1.0:*:*:*:*:*:*:*", "the product component 'lib+a' is not valid"),
    ("cpe:2.3:a:ac*me:liba:1.0:*:*:*:*:*:*:*", "the vendor component 'ac*me' is not valid"),
    ("cpe:2.3:a:example::1.0:*:*:*:*:*:*:*", "the product component '' is not valid: it is empty"),
    ("cpe:2.3:a:example:liba:1.0:*:*:english:*:*:*:*", "the language component 'english' is not valid"),
    ("cpe:/x:example:liba", "the part is 'x'"),
    ("cpe:/a:example:li ba", "the product component 'li ba' is not valid"),
    ("cpe:/a:b:c:d:e:f:g:h", "at most 7 components"),
    ("CPE:/a:example:liba", "neither a CPE 2.3 formatted string")])
def test_malformed_cpe_names_are_refused_with_the_reason(value, says):
    assert says in conformance.cpe_problem(value)


def _only_cpe(doc, value, ref_type="cpe23Type"):
    """Give liba this CPE as its only identifier, in the document's own format."""
    if "bomFormat" in doc:
        doc["components"][0].pop("purl", None)
        doc["components"][0]["cpe"] = value
        return "/components/0/cpe"
    doc["packages"][1]["externalRefs"] = [{"referenceCategory": "SECURITY", "referenceType": ref_type,
                                           "referenceLocator": value}]
    return "/packages/1/externalRefs/0"


@pytest.mark.parametrize("make", [cdx, spdx])
@pytest.mark.parametrize("value", ["foo", "cpe:2.3:a:example:liba"])
def test_a_component_whose_only_identifier_is_a_malformed_cpe_has_no_identifier(make, value):
    doc = make()
    at = _only_cpe(doc, CPE23)
    assert instances(parse(doc), "NTIA-UNIQUE-ID") == [] and instances(parse(doc), "CISA-IDENTIFIERS") == []
    _only_cpe(doc, value)
    s = parse(doc)
    for rule in ("NTIA-UNIQUE-ID", "CISA-IDENTIFIERS"):
        (i,) = instances(s, rule)
        assert (i["status"], i["pointer"], i["observed"]) == ("malformed", at, value)
        assert (i["present"], i["valid"]) == (True, False)                   # filled in, and the value is not valid
        assert i["reason"].startswith("CPE format invalid: ") and "package URL" not in i["reason"]
        assert i["reason"].endswith("; the component has no other identifier")
        assert i["expected"].startswith("a CPE 2.3 formatted string (cpe:2.3:...) or a CPE 2.2 URI")
    row = next(r for r in conformance.check_profile(s, "cisa-2026")["rows"] if r["rule"] == "CISA-IDENTIFIERS")
    assert (row["result"], row["pass"], row["malformed"], row["missing"], row["total"]) == ("partial", 1, 1, 0, 2)
    assert instances(s, "C-PURL-SYNTAX") == []                               # no package URL is involved


@pytest.mark.parametrize("make", [cdx, spdx])
def test_one_usable_identifier_is_enough_and_a_component_counts_once(make):
    doc = make()
    if make is cdx:
        doc["components"][0]["cpe"] = "foo"                                  # beside the well-formed package URL
    else:
        doc["packages"][1]["externalRefs"].append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                                   "referenceLocator": "foo"})
    s = parse(doc)
    assert instances(s, "NTIA-UNIQUE-ID") == [] and instances(s, "CISA-IDENTIFIERS") == []
    row = next(r for r in conformance.check_profile(s, "cisa-2026")["rows"] if r["rule"] == "CISA-IDENTIFIERS")
    assert (row["result"], row["pass"], row["total"]) == ("present", 2, 2)
    # both identifiers unusable: still one component, one instance, at the first of them
    if make is cdx:
        doc["components"][0]["purl"] = "liba@1.0"
        first, text = "/components/0/purl", "the package URL does not parse; none of the component's 2 identifiers"
    else:
        doc["packages"][1]["externalRefs"][0]["referenceLocator"] = "liba@1.0"
        first, text = "/packages/1/externalRefs/0", "the package URL does not parse; none of the component's 2"
    (i,) = instances(parse(doc), "CISA-IDENTIFIERS")
    assert (i["status"], i["pointer"]) == ("malformed", first) and i["reason"].startswith(text)


def test_an_empty_or_absent_cpe_is_missing_as_before_and_a_malformed_purl_keeps_its_wording():
    doc = cdx()
    del doc["components"][0]["purl"]
    assert places(parse(doc), "CISA-IDENTIFIERS") == [("missing", "/components/0")]
    doc["components"][0]["cpe"] = ""
    (i,) = instances(parse(doc), "CISA-IDENTIFIERS")
    assert (i["status"], i["pointer"], i["reason"]) == ("missing", "/components/0/cpe", "the cpe identifier is empty")
    doc = cdx()
    doc["components"][0]["purl"] = "liba@1.0"
    (i,) = instances(parse(doc), "NTIA-UNIQUE-ID")
    assert i["reason"] == "the only identifier is a package URL that does not parse"


def test_an_spdx_cpe_reference_is_read_by_its_declared_type():
    doc = spdx()
    _only_cpe(doc, CPE22, "cpe22Type")
    assert instances(parse(doc), "CISA-IDENTIFIERS") == []
    _only_cpe(doc, CPE22, "cpe23Type")
    (i,) = instances(parse(doc), "CISA-IDENTIFIERS")
    assert i["reason"].startswith("CPE format invalid: the reference type is cpe23Type and the value is a CPE 2.2 URI")
    _only_cpe(doc, CPE23, "cpe22Type")
    (i,) = instances(parse(doc), "NTIA-UNIQUE-ID")
    assert "the reference type is cpe22Type and the value is a CPE 2.3 formatted string" in i["reason"]
    doc = cdx()                                                              # CycloneDX takes either binding
    _only_cpe(doc, CPE22)
    assert instances(parse(doc), "CISA-IDENTIFIERS") == []


@pytest.mark.parametrize("make, name", [(cdx, "s.cdx.json"), (spdx, "s.spdx.json")])
def test_the_reports_name_the_malformed_cpe_its_value_and_its_place(tmp_path, capsys, make, name):
    doc = make()
    at = _only_cpe(doc, "foo")
    code, out = run_check(tmp_path, doc, name)
    capsys.readouterr()
    res = json.loads((out / "report.json").read_text(encoding="utf8"))
    found = [f for f in res["findings"] if f.get("check") in ("NTIA-UNIQUE-ID", "CISA-IDENTIFIERS")]
    assert len(found) == 2 and all(f["level"] == "warning" for f in found)
    for f in found:
        (i,) = f["instances"]
        assert (i["status"], i["pointer"], i["observed"]) == ("malformed", at, "foo")
        assert (f["locations"][0]["pointer"], f["locations"][0]["line"] > 0) == (at, True)
        assert "malformed on 1 of 2 components" in f["message"]
        assert f"For example {at} (liba): 'foo' (CPE format invalid: it is neither a CPE 2.3 formatted string " \
               "(cpe:2.3:...) nor a CPE 2.2 URI (cpe:/...); the component has no other identifier)." in f["message"]
    md = (out / "report.md").read_text(encoding="utf8")
    assert md.count("| PARTIAL | 1 of 2 components; 1 malformed |") == 2
    assert md.count("CPE format invalid: it is neither a CPE 2.3 formatted string") == 2 and at in md
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf8"))
    assert any("CPE format invalid" in r["message"]["text"] for r in sarif["runs"][0]["results"])
