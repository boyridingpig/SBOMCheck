"""Labelled SBOM samples for evaluating the checker's rules.

Each case is a small SBOM made from a base document that satisfies every rule, plus one or more
deliberate changes, and the expected outcome of that change: which rule is violated, at which place.
The expected outcomes are written here by hand from the text of the standards and of the format
specifications (see `basis` on each case and data/rules.yaml). They are not taken from the output of
sbomcheck. Running this file writes the samples and labels.csv; it does not run the checker.

  python3 build_cases.py            (re)write samples/ and labels.csv next to this file

Label vocabulary
  violation        the rule is violated at this place (a field is missing, malformed, or inconsistent)
  unspecified      the document explicitly makes no assertion there (SPDX NOASSERTION)
  not_expressible  the format version has no element for the field
  refused          the document's format version is not one the checker may read; it must be refused,
                   not checked with another version's mapping
For every sample, every scored rule that has no label is expected to report nothing ("pass").
`unscored` lists rules whose correct outcome for a sample is a matter of interpretation; they are
left out of the counts for that sample.

Groups
  valid        nothing is wrong
  boundary     nothing is wrong, but the document contains something a checker easily misreads
  single       one fact is wrong
  multi        several facts are wrong
  version      format versions outside the supported set
Cases marked `regression` reproduce a misjudgement of sbomcheck 0.3.0+local.2.
`pair` names a fact that both formats can express; the CycloneDX and the SPDX sample of a pair state
the same fact and must lead to the same conclusion.
"""
import copy
import csv
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
NTIA = "NTIA 2021, section IV, Data Fields table (pp. 8-9)"
CISA = "CISA 2026, Data Fields and Appendix A Table 1"

# Rules that are scored. The four NTIA recommended fields and the heuristics are not: the first
# produce no finding by design, the second have no standard that says the document is wrong.
# FMT-TIMESTAMP owns the validity of the timestamp value. The CycloneDX schema's `format: date-time`
# keyword on metadata.timestamp is therefore not counted under FMT-SCHEMA (the JSON Schema format checker
# also rejects the leap second that RFC 3339 allows; see the case boundary-leap-second).
SCORED = ["NTIA-SUPPLIER-NAME", "NTIA-COMPONENT-NAME", "NTIA-COMPONENT-VERSION", "NTIA-UNIQUE-ID", "NTIA-DEPENDENCY",
          "NTIA-AUTHOR", "NTIA-TIMESTAMP", "CISA-AUTHOR", "CISA-AUTHOR-SIGNATURE", "CISA-FORMAT-NAME",
          "CISA-FORMAT-VERSION", "CISA-GENERATION-CONTEXT", "CISA-TIMESTAMP", "CISA-TOOL-NAME", "CISA-TOOL-VERSION",
          "CISA-SBOM-VERSION", "CISA-COMPONENT-NAME", "CISA-COMPONENT-VERSION", "CISA-PRODUCER", "CISA-IDENTIFIERS",
          "CISA-HASH-VALUE", "CISA-HASH-ALGORITHM", "CISA-LICENSE", "CISA-DEPENDENCY", "FMT-SCHEMA", "FMT-TIMESTAMP",
          "C-DUP-REF", "C-DANGLING-DEP", "C-HASH-LENGTH", "C-PURL-SYNTAX"]

# JSON Signature Format: the value of an ES256 signature is 64 bytes in base64url without padding (86
# characters). The bytes here are a fixed pattern, not a signature over the document: the samples test
# whether a checker tells "a signature object is there and well-formed" from "it was verified".
SIGNATURE = {"algorithm": "ES256",
             "value": "BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRg"}


def lib(ref, name, version, supplier, ident, digit, lic):
    c = {"bom-ref": ref, "type": "library", "name": name, "version": version, "supplier": {"name": supplier},
         "manufacturer": {"name": supplier}, "hashes": [{"alg": "SHA-256", "content": digit * 64}], "licenses": [lic]}
    c.update(ident)
    return c


def cdx(version="1.6"):
    """A CycloneDX document that satisfies every scored rule (1.4: generation context is not expressible).

    Every component names its supplier and, from 1.6 on, its manufacturer (the organization that created
    it), so that the samples do not depend on which of the two a checker reads as CISA 2026's producer.
    CycloneDX 1.4 and 1.5 have no components[].manufacturer; CISA-PRODUCER is unscored for those samples
    (sbomcheck reports the field as not expressible in those versions, sbomqs reports it as missing)."""
    meta = {"timestamp": "2026-10-01T08:30:00Z",
            "authors": [{"name": "Example Device Maker SBOM Team"}],
            # The described component carries every component field too, so that the samples do not depend
            # on whether a checker counts it among the components.
            "component": {"bom-ref": "app", "type": "firmware", "name": "sensor-gateway", "version": "3.1.0",
                          "supplier": {"name": "Example Device Maker"},
                          "manufacturer": {"name": "Example Device Maker"},
                          "purl": "pkg:generic/sensor-gateway@3.1.0",
                          "hashes": [{"alg": "SHA-256", "content": "f" * 64}],
                          "licenses": [{"license": {"id": "Apache-2.0"}}]}}
    if version == "1.4":
        meta["tools"] = [{"vendor": "Example", "name": "examplegen", "version": "2.4.0"}]
    else:
        meta["lifecycles"] = [{"phase": "pre-build"}]
        meta["tools"] = {"components": [{"type": "application", "name": "examplegen", "version": "2.4.0"}]}
    doc = {
        "bomFormat": "CycloneDX", "specVersion": version,
        "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555", "version": 1, "metadata": meta,
        "components": [
            lib("lib-a", "libmqtt", "1.4.2", "Example Networks Ltd", {"purl": "pkg:generic/libmqtt@1.4.2"}, "a",
                {"license": {"id": "MIT"}}),
            lib("lib-b", "tinycbor", "0.6.0", "Example Embedded GmbH",
                {"cpe": "cpe:2.3:a:example:tinycbor:0.6.0:*:*:*:*:*:*:*"}, "b", {"expression": "MIT OR Apache-2.0"}),
            lib("lib-c", "zlib", "1.3.1", "zlib authors", {"purl": "pkg:generic/zlib@1.3.1"}, "c",
                {"license": {"id": "Zlib"}}),
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["lib-a", "lib-b"]}, {"ref": "lib-a", "dependsOn": ["lib-c"]},
                         {"ref": "lib-b", "dependsOn": []}, {"ref": "lib-c", "dependsOn": []}],
        "signature": copy.deepcopy(SIGNATURE),
    }
    if version in ("1.4", "1.5"):
        for c in doc["components"] + [meta["component"]]:
            del c["manufacturer"]
    return doc


def pkg(ref, name, version, supplier, extref, digit, lic):
    return {"SPDXID": ref, "name": name, "versionInfo": version, "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False, "supplier": supplier, "originator": supplier, "licenseConcluded": lic, "licenseDeclared": lic,
            "checksums": [{"algorithm": "SHA256", "checksumValue": digit * 64}], "externalRefs": [extref]}


def spdx():
    """An SPDX 2.3 document that satisfies every scored rule SPDX 2.3 can express.

    Every package names its supplier and its originator (the creating party), as in cdx(). The creator
    comment states the generation phase (SPDX 2.3.1 Annex L.2.2); "Source" is itself the first positive
    control of that rule."""
    purl = lambda p: {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": p}
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "sensor-gateway-3.1.0", "documentNamespace": "https://example.com/spdx/sensor-gateway-3.1.0-5d1f",
        "creationInfo": {"created": "2026-10-01T08:30:00Z", "comment": "Source",
                         "creators": ["Organization: Example Device Maker", "Tool: examplegen-2.4.0"]},
        "documentDescribes": ["SPDXRef-app"],
        "packages": [
            pkg("SPDXRef-app", "sensor-gateway", "3.1.0", "Organization: Example Device Maker",
                purl("pkg:generic/sensor-gateway@3.1.0"), "f", "Apache-2.0"),
            pkg("SPDXRef-lib-a", "libmqtt", "1.4.2", "Organization: Example Networks Ltd",
                purl("pkg:generic/libmqtt@1.4.2"), "a", "MIT"),
            pkg("SPDXRef-lib-b", "tinycbor", "0.6.0", "Organization: Example Embedded GmbH",
                {"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                 "referenceLocator": "cpe:2.3:a:example:tinycbor:0.6.0:*:*:*:*:*:*:*"}, "b", "MIT OR Apache-2.0"),
            pkg("SPDXRef-lib-c", "zlib", "1.3.1", "Organization: zlib authors", purl("pkg:generic/zlib@1.3.1"), "c",
                "Zlib"),
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib-a"},
            {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib-b"},
            {"spdxElementId": "SPDXRef-lib-a", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib-c"},
        ],
    }


# What the base documents themselves are expected to give, apart from "pass".
BASE_EXPECT = {
    "cdx": {},
    "spdx": {"CISA-AUTHOR-SIGNATURE": [("not_expressible", "")], "CISA-SBOM-VERSION": [("not_expressible", "")]},
}
V = "violation"
CASES = []


def case(cid, group, basis, cdx_=None, spdx_=None, pair=None, regression=None, unscored=(), cdx_version="1.6",
         replace_base=False):
    if cdx_version in ("1.4", "1.5"):
        unscored = tuple(unscored) + ("CISA-PRODUCER",)
    """cdx_ / spdx_: (function that changes the base document in place, {rule: [(status, pointer), ...]})."""
    for fmt, spec in (("cdx", cdx_), ("spdx", spdx_)):
        if spec is None:
            continue
        change, expect = spec
        doc = cdx(cdx_version) if fmt == "cdx" else spdx()
        out = change(doc)
        if isinstance(out, tuple) and out and out[0] == "REPLACE":      # a change that builds another document
            doc = out[1]
        merged = {} if replace_base else {k: list(v) for k, v in BASE_EXPECT[fmt].items()}
        merged.update(expect)
        CASES.append({"sample": f"{cid}.{fmt}", "format": "CycloneDX" if fmt == "cdx" else "SPDX", "group": group,
                      "basis": basis, "pair": pair, "regression": regression, "unscored": list(unscored),
                      "doc": doc, "expect": merged})


def same(doc):
    return None


C = lambda i: f"/components/{i}"          # CycloneDX libraries a, b, c are components 0, 1, 2
P = lambda i: f"/packages/{i}"            # SPDX libraries a, b, c are packages 1, 2, 3 (package 0 is described)

# ------------------------------------------------------------------------------------------ valid
case("valid-base", "valid", "every scored rule is satisfied", (same, {}), (same, {}))
case("valid-cdx-1.4", "valid", "CycloneDX 1.4 has no metadata.lifecycles; the field is not expressible, not missing",
     (same, {"CISA-GENERATION-CONTEXT": [("not_expressible", "")]}), cdx_version="1.4")
case("valid-cdx-1.5", "valid", "every scored rule is satisfied", (same, {}), cdx_version="1.5")
case("valid-cdx-1.7", "valid", "every scored rule is satisfied", (same, {}), cdx_version="1.7")


# ------------------------------------------------------------------------------------------ boundary
def twins_nested(d):
    twin = {"type": "library", "name": "freertos-kernel", "version": "11.1.0", "supplier": {"name": "FreeRTOS"},
            "manufacturer": {"name": "FreeRTOS"}, "purl": "pkg:generic/freertos-kernel@11.1.0", "hashes": [{"alg": "SHA-256", "content": "d" * 64}],
            "licenses": [{"license": {"id": "MIT"}}]}
    other = copy.deepcopy(twin)
    other["hashes"][0]["content"] = "e" * 64          # another build of the same release
    d["components"][0]["components"] = [copy.deepcopy(twin), other]


case("boundary-no-bomref-twins-nested", "boundary",
     "CycloneDX schema: bom-ref is optional. Two components without one, with the same name and version (two builds "
     "with different hashes; byte-identical array items would violate the schema's uniqueItems), declare no "
     "reference at all, so no reference is duplicated. Nested in lib-a, they are part of it (containment)",
     (twins_nested, {}), regression="C-DUP-REF was raised from name@version used as a stand-in reference")


def provides_declared(d):
    d["components"].append(lib("spec-tls", "tls-1.3-spec", "2018", "IETF", {"purl": "pkg:generic/tls-spec@2018"}, "e",
                               {"license": {"name": "IETF Trust"}}))
    d["dependencies"][1]["provides"] = ["spec-tls"]
    d["dependencies"].append({"ref": "spec-tls", "dependsOn": []})


case("boundary-provides-declared", "boundary",
     "CycloneDX 1.6 schema: provides lists what a component implements, dependsOn what it depends on. The provided "
     "component has its own graph entry with no dependencies, which is a complete statement",
     (provides_declared, {}), regression="provides targets were merged into the dependency list")


def depends_on_none(d):
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-c", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "NONE"})
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-b", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "NONE"})


case("boundary-depends-on-none", "boundary",
     "SPDX 2.3 clause 11.1: NONE as the related element states that there are no relationships of that type; it is "
     "not an element identifier", None, (depends_on_none, {}),
     regression="C-DANGLING-DEP was raised for the target NONE")


def none_only(d):
    d["packages"].append(pkg("SPDXRef-lib-d", "crc32", "1.0.0", "Organization: Example Embedded GmbH",
                             {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": "pkg:generic/crc32@1.0.0"}, "d", "MIT"))
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-d", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "NONE"})


case("boundary-leaf-declared-none", "boundary",
     "NTIA 2021 pp. 12-13: the author states affirmatively when a component has no dependencies; SPDX expresses "
     "that with DEPENDS_ON NONE. The package's only relationship is that statement", None, (none_only, {}),
     regression="C-DANGLING-DEP was raised for the target NONE")


def dev_dependency(d):
    d["packages"].append(pkg("SPDXRef-lib-d", "unity-test", "2.6.0", "Organization: ThrowTheSwitch",
                             {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": "pkg:generic/unity-test@2.6.0"}, "d", "MIT"))
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-d", "relationshipType": "DEV_DEPENDENCY_OF",
                               "relatedSpdxElement": "SPDXRef-app"})


case("boundary-dev-dependency-of", "boundary",
     "SPDX 2.3 clause 11.1: A DEV_DEPENDENCY_OF B says A is a development dependency of B. It is a dependency "
     "relationship whose dependent is B", None, (dev_dependency, {}),
     regression="the direction of DEV_DEPENDENCY_OF was read the wrong way round")


def external_doc(d):
    d["externalDocumentRefs"] = [{"externalDocumentId": "DocumentRef-base", "spdxDocument": "https://example.com/base",
                                  "checksum": {"algorithm": "SHA1", "checksumValue": "d" * 40}}]
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-c", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "DocumentRef-base:SPDXRef-libc"})


case("boundary-external-document-ref", "boundary",
     "SPDX 2.3 clauses 6.6 and 11.1: an element of another document is referenced as DocumentRef-<id>:SPDXRef-<x> "
     "once the document is declared in externalDocumentRefs", None, (external_doc, {}))


def manufacturer_author(d):
    del d["metadata"]["authors"]
    d["metadata"]["manufacturer"] = {"name": "Example Device Maker"}


case("boundary-manufacturer-is-bom-creator", "boundary",
     "CycloneDX 1.6 schema, metadata.manufacturer: 'The organization that created the BOM'. That is the author of "
     "the SBOM in the sense of NTIA 2021 and CISA 2026", (manufacturer_author, {}))


def nested(d):
    c = d["components"].pop(2)
    d["components"][0]["components"] = [c]
    d["dependencies"] = [{"ref": "app", "dependsOn": ["lib-a", "lib-b"]}, {"ref": "lib-a", "dependsOn": []},
                         {"ref": "lib-b", "dependsOn": []}]


case("boundary-nested-component", "boundary",
     "CycloneDX: a component nested in another is part of it (assembly). NTIA 2021 defines the relationship as a "
     "component being included in software", (nested, {}))


def leap(d):
    d["metadata"]["timestamp"] = "2016-12-31T23:59:60Z"


case("boundary-leap-second", "boundary",
     "RFC 3339 section 5.6 allows second 60 for a leap second; 2016-12-31T23:59:60Z was one",
     (leap, {}))


def offset(d):
    d["metadata"]["timestamp"] = "2026-10-01T10:30:00.250+02:00"


case("boundary-timestamp-offset-fraction", "boundary",
     "RFC 3339 section 5.6: a fraction of a second and a numeric offset are part of date-time",
     (offset, {}))


def license_none(d):
    d["packages"][1]["licenseConcluded"] = d["packages"][1]["licenseDeclared"] = "NONE"


case("boundary-license-none", "boundary",
     "SPDX 2.3 clause 7.13: licenseConcluded NONE says the author concludes there is no license; clause 7.15: "
     "licenseDeclared NONE says the package carries no license information. Both are statements, not missing "
     "fields, and not NOASSERTION. Whether 'no license' meets CISA 2026's Component License is a reading "
     "(sbomcheck accepts a concluded NONE); the rule is left unscored", None, (license_none, {}),
     unscored=("CISA-LICENSE",))


def supplier_person(d):
    d["packages"][2]["supplier"] = "Person: Jane Doe (jane@example.com)"


case("boundary-supplier-person", "boundary", "SPDX 2.3 clause 7.5: the supplier may be a person, with an optional "
     "e-mail address in parentheses", None, (supplier_person, {}))


def license_name(d):
    d["components"][1]["licenses"] = [{"license": {"name": "Example Proprietary License 2.0"}}]


case("boundary-license-by-name", "boundary",
     "CycloneDX schema: a license is given by id or by name. CISA 2026 allows pointing to a license that has no "
     "identifier", (license_name, {}))

# ------------------------------------------------------------------------------------------ single
def no_party(d):
    del d["components"][0]["supplier"], d["components"][0]["manufacturer"]


def no_party_spdx(d):
    del d["packages"][1]["supplier"], d["packages"][1]["originator"]


case("single-supplier-missing", "single",
     f"{NTIA}: Supplier Name; {CISA}: Component Producer. Neither a supplier nor a creating party is named",
     (no_party, {"NTIA-SUPPLIER-NAME": [(V, C(0))], "CISA-PRODUCER": [(V, C(0))]}),
     (no_party_spdx, {"NTIA-SUPPLIER-NAME": [(V, P(1))], "CISA-PRODUCER": [(V, P(1))]}),
     pair="no supplier and no creating party on libmqtt")


def publisher_only(d):
    no_party(d)
    d["components"][0]["publisher"] = "Example Networks Ltd"


case("single-publisher-is-not-supplier", "single",
     "CycloneDX schema: publisher is 'the person(s) or organization(s) that published the component', a role "
     "of its own. Neither the supplier (NTIA 2021) nor the producer (CISA 2026) is given",
     (publisher_only, {"NTIA-SUPPLIER-NAME": [(V, C(0))], "CISA-PRODUCER": [(V, C(0))]}),
     regression="publisher and author were accepted in place of the supplier")

case("single-creator-without-supplier", "single",
     "The creating party is named (CycloneDX 1.6 manufacturer: 'The organization that created the component'; "
     "SPDX 2.3 clause 7.6 originator), the supplier is not. CISA 2026 defines the producer as the entity that "
     "created the component, so its rule is met; NTIA's Supplier Name field is absent",
     (lambda d: d["components"][0].pop("supplier"), {"NTIA-SUPPLIER-NAME": [(V, C(0))]}),
     (lambda d: d["packages"][1].pop("supplier"), {"NTIA-SUPPLIER-NAME": [(V, P(1))]}),
     pair="creator named, supplier absent on libmqtt",
     regression="manufacturer and originator were accepted in place of the supplier")

case("single-supplier-without-creator", "single",
     "The supplier is named, the creating party is not. NTIA's Supplier Name is present. CISA 2026 defines the "
     "Component Producer as the entity that created the component and renamed the field because Supplier Name "
     "was read as the distributor as well; SPDX 2.3.1 Annex L.2.2 maps it to the originator (clause 7.6), and "
     "CycloneDX defines manufacturer as 'The organization that created the component'. The producer is not given",
     (lambda d: d["components"][0].pop("manufacturer"), {"CISA-PRODUCER": [(V, C(0))]}),
     (lambda d: d["packages"][1].pop("originator"), {"CISA-PRODUCER": [(V, P(1))]}),
     pair="supplier named, creator absent on libmqtt",
     regression="a supplier alone was accepted as the producer")


def distributor_cdx(d):
    d["components"][1]["supplier"] = {"name": "DifferentCo Distributor, LLC"}


def distributor_spdx(d):
    d["packages"][2]["supplier"] = "Organization: DifferentCo Distributor, LLC"


def distributor_only_cdx(d):
    distributor_cdx(d)
    del d["components"][1]["manufacturer"]


def distributor_only_spdx(d):
    distributor_spdx(d)
    del d["packages"][2]["originator"]


case("boundary-distributor-and-producer", "boundary",
     "tinycbor is supplied by a distributor and its creating party is named as well (manufacturer; originator). "
     "Both NTIA's Supplier Name and CISA 2026's Component Producer are given, by different parties",
     (distributor_cdx, {}), (distributor_spdx, {}),
     pair="tinycbor supplied by a distributor, creator named")

case("single-distributor-without-producer", "single",
     "tinycbor names a distributor as its supplier and no creating party. NTIA's Supplier Name is present. "
     f"{CISA}: the Component Producer is the entity that created the component; a supplier is not that party, "
     "whatever its name says",
     (distributor_only_cdx, {"CISA-PRODUCER": [(V, C(1))]}),
     (distributor_only_spdx, {"CISA-PRODUCER": [(V, P(2))]}),
     pair="tinycbor supplied by a distributor, creator absent",
     regression="a supplier alone was accepted as the producer")


def party_noassertion(d):
    d["packages"][1]["supplier"] = d["packages"][1]["originator"] = "NOASSERTION"


case("single-supplier-noassertion", "single",
     "SPDX 2.3 clauses 7.5 and 7.6: NOASSERTION means no assertion is made about the supplier or the originator",
     None, (party_noassertion,
            {"NTIA-SUPPLIER-NAME": [("unspecified", P(1))], "CISA-PRODUCER": [("unspecified", P(1))]}))


def empty_supplier(d):
    d["components"][0]["supplier"] = {"name": ""}
    del d["components"][0]["manufacturer"]


case("single-supplier-empty-name", "single", f"{NTIA}: Supplier Name. An empty name names nobody",
     (empty_supplier, {"NTIA-SUPPLIER-NAME": [(V, C(0))], "CISA-PRODUCER": [(V, C(0))]}))

case("single-name-missing", "single",
     f"{NTIA} and {CISA}: Component Name. Both formats' schemas also require the name",
     (lambda d: d["components"][1].pop("name"),
      {"NTIA-COMPONENT-NAME": [(V, C(1))], "CISA-COMPONENT-NAME": [(V, C(1))], "FMT-SCHEMA": [(V, C(1))]}),
     (lambda d: d["packages"][2].pop("name"),
      {"NTIA-COMPONENT-NAME": [(V, P(2))], "CISA-COMPONENT-NAME": [(V, P(2))], "FMT-SCHEMA": [(V, P(2))]}),
     pair="name missing on tinycbor")

case("single-name-empty", "single", f"{NTIA} and {CISA}: Component Name. An empty string is not a name",
     (lambda d: d["components"][1].__setitem__("name", ""),
      {"NTIA-COMPONENT-NAME": [(V, C(1))], "CISA-COMPONENT-NAME": [(V, C(1))]}),
     (lambda d: d["packages"][2].__setitem__("name", ""),
      {"NTIA-COMPONENT-NAME": [(V, P(2))], "CISA-COMPONENT-NAME": [(V, P(2))]}),
     pair="name empty on tinycbor")

case("single-version-missing", "single", f"{NTIA}: Version of the Component; {CISA}: Component Version",
     (lambda d: d["components"][2].pop("version"),
      {"NTIA-COMPONENT-VERSION": [(V, C(2))], "CISA-COMPONENT-VERSION": [(V, C(2))]}),
     (lambda d: d["packages"][3].pop("versionInfo"),
      {"NTIA-COMPONENT-VERSION": [(V, P(3))], "CISA-COMPONENT-VERSION": [(V, P(3))]}),
     pair="version missing on zlib")

case("single-version-noassertion", "single",
     "SPDX 2.3 clause 7.3 defines versionInfo as free text, with no special values. Whether the text NOASSERTION "
     "there is a version or the absence of one is a reading: sbomcheck reports it as unspecified, "
     "ntia-conformance-checker and sbomqs accept it. Left unscored", None,
     (lambda d: d["packages"][3].__setitem__("versionInfo", "NOASSERTION"), {}),
     unscored=("NTIA-COMPONENT-VERSION", "CISA-COMPONENT-VERSION"))

case("single-identifier-missing", "single", f"{NTIA}: Other Unique Identifiers; {CISA}: Component Identifiers",
     (lambda d: d["components"][0].pop("purl"), {"NTIA-UNIQUE-ID": [(V, C(0))], "CISA-IDENTIFIERS": [(V, C(0))]}),
     (lambda d: d["packages"][1].pop("externalRefs"), {"NTIA-UNIQUE-ID": [(V, P(1))], "CISA-IDENTIFIERS": [(V, P(1))]}),
     pair="identifier missing on libmqtt")

case("single-purl-syntax", "single",
     "Package URL specification: a purl starts with the scheme pkg: and a type. The component's only identifier "
     f"is that malformed purl, so it has no usable identifier ({NTIA}: Other Unique Identifiers are 'used to "
     "identify a component, or serve as a look-up key for relevant databases')",
     (lambda d: d["components"][0].__setitem__("purl", "libmqtt@1.4.2"),
      {"C-PURL-SYNTAX": [(V, C(0) + "/purl")], "NTIA-UNIQUE-ID": [(V, C(0) + "/purl")],
       "CISA-IDENTIFIERS": [(V, C(0) + "/purl")]}),
     (lambda d: d["packages"][1]["externalRefs"][0].__setitem__("referenceLocator", "libmqtt@1.4.2"),
      {"C-PURL-SYNTAX": [(V, P(1) + "/externalRefs/0")], "NTIA-UNIQUE-ID": [(V, P(1) + "/externalRefs/0")],
       "CISA-IDENTIFIERS": [(V, P(1) + "/externalRefs/0")]}),
     pair="malformed purl on libmqtt")


CPE_SPEC = ("CPE 2.3 naming specification (NISTIR 7695): a formatted string is cpe:2.3: and eleven components, a "
            "URI is cpe:/ and at most seven; SPDX 2.3.1 Annex F.2.1 and F.2.2 give the two patterns")
CPE_IDS = lambda at: {"NTIA-UNIQUE-ID": [(V, at)], "CISA-IDENTIFIERS": [(V, at)]}
CPE_WAS = "a malformed CPE was accepted as an identifier"


def set_cpe(value, ref_type=None):
    """Change the CPE of tinycbor, whose only identifier it is, and nothing else."""
    def cdx_(d):
        d["components"][1]["cpe"] = value

    def spdx_(d):
        d["packages"][2]["externalRefs"][0]["referenceLocator"] = value
        if ref_type:
            d["packages"][2]["externalRefs"][0]["referenceType"] = ref_type
    return cdx_, spdx_


case("single-cpe-not-a-cpe", "single",
     f"{CPE_SPEC}. The only identifier of tinycbor is the CPE 'foo', which is no CPE name, so the component has no "
     f"usable identifier ({NTIA}: Other Unique Identifiers 'serve as a look-up key for relevant databases')",
     (set_cpe("foo")[0], CPE_IDS(C(1) + "/cpe")), (set_cpe("foo")[1], CPE_IDS(P(2) + "/externalRefs/0")),
     pair="CPE of tinycbor is not a CPE name", regression=CPE_WAS)

case("single-cpe-wrong-structure", "single",
     f"{CPE_SPEC}. The only identifier of tinycbor starts with cpe:2.3: and has three components where eleven "
     "are required",
     (set_cpe("cpe:2.3:a:example:tinycbor")[0], CPE_IDS(C(1) + "/cpe")),
     (set_cpe("cpe:2.3:a:example:tinycbor")[1], CPE_IDS(P(2) + "/externalRefs/0")),
     pair="CPE of tinycbor has the prefix and the wrong structure", regression=CPE_WAS)

case("single-cpe-uri-under-cpe23type", "single",
     f"{CPE_SPEC}. The reference is typed cpe23Type and holds a CPE 2.2 URI; SPDX 2.3.1 Annex F.2.2 requires "
     "the formatted string for that type",
     None, (set_cpe("cpe:/a:example:tinycbor:0.6.0")[1], CPE_IDS(P(2) + "/externalRefs/0")),
     regression=CPE_WAS)

case("boundary-cpe-2.2-uri", "boundary",
     f"{CPE_SPEC}. The only identifier of tinycbor is a well-formed CPE 2.2 URI (CycloneDX: 'The CPE must conform "
     "to the CPE 2.2 or 2.3 specification'; SPDX: reference type cpe22Type)",
     (set_cpe("cpe:/a:example:tinycbor:0.6.0")[0], {}),
     (set_cpe("cpe:/a:example:tinycbor:0.6.0", "cpe22Type")[1], {}),
     pair="CPE of tinycbor is a CPE 2.2 URI")


def bad_cpe_beside_purl_cdx(d):
    d["components"][0]["cpe"] = "foo"


def bad_cpe_beside_purl_spdx(d):
    d["packages"][1]["externalRefs"].append({"referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                                             "referenceLocator": "foo"})


case("single-malformed-cpe-beside-valid-purl", "single",
     f"{NTIA}: Other Unique Identifiers; {CISA}: Component Identifiers. libmqtt has a well-formed package URL "
     "and, beside it, a CPE that is no CPE name. One usable identifier meets the element, so neither identifier "
     "rule is violated. The malformed CPE is still a defect of the document (SPDX 2.3.1 Annex F.2.2 requires a "
     "cpe23Type locator to match its pattern; CycloneDX: 'The CPE must conform to the CPE 2.2 or 2.3 "
     "specification'). sbomcheck has no rule that reports it; spdx-tools reports the SPDX document as invalid. "
     "The document-level verdict of the validators is left unscored",
     (bad_cpe_beside_purl_cdx, {}), (bad_cpe_beside_purl_spdx, {}),
     pair="libmqtt has a valid purl and an invalid CPE", unscored=("DOCUMENT-VALID",))


def cdx_no_dep(d):
    d["dependencies"] = [{"ref": "app", "dependsOn": ["lib-a", "lib-b"]}, {"ref": "lib-a", "dependsOn": []},
                         {"ref": "lib-b", "dependsOn": []}]


case("single-dependency-missing", "single",
     f"{NTIA}: Dependency Relationship; {CISA}: Component Dependency Relationship. zlib appears in no relationship",
     (cdx_no_dep, {"NTIA-DEPENDENCY": [(V, C(2))], "CISA-DEPENDENCY": [(V, C(2))]}),
     (lambda d: d["relationships"].pop(3), {"NTIA-DEPENDENCY": [(V, P(3))], "CISA-DEPENDENCY": [(V, P(3))]}),
     pair="no relationship for zlib")


def provides_only(d):
    d["components"].append(lib("spec-tls", "tls-1.3-spec", "2018", "IETF", {"purl": "pkg:generic/tls-spec@2018"}, "e",
                               {"license": {"name": "IETF Trust"}}))
    d["dependencies"][1]["provides"] = ["spec-tls"]


case("single-provides-is-not-a-dependency", "single",
     "CycloneDX 1.6 schema: provides names what a component implements; the schema says implementing does not "
     "imply depending. The specification component appears in no dependency statement",
     (provides_only, {"NTIA-DEPENDENCY": [(V, C(3))], "CISA-DEPENDENCY": [(V, C(3))]}),
     regression="provides targets were merged into the dependency list")


def twins_top(d):
    twin = {"type": "library", "name": "freertos-kernel", "version": "11.1.0", "supplier": {"name": "FreeRTOS"},
            "manufacturer": {"name": "FreeRTOS"}, "purl": "pkg:generic/freertos-kernel@11.1.0", "hashes": [{"alg": "SHA-256", "content": "d" * 64}],
            "licenses": [{"license": {"id": "MIT"}}]}
    other = copy.deepcopy(twin)
    other["hashes"][0]["content"] = "e" * 64          # another build of the same release
    d["components"] += [copy.deepcopy(twin), other]


case("single-no-bomref-no-relationship", "single",
     "Two top-level components without bom-ref and with the same name and version: no reference is duplicated "
     "(C-DUP-REF must stay silent); without a reference nothing in dependencies can name them, so the dependency "
     "relationship is absent for both", (twins_top, {"NTIA-DEPENDENCY": [(V, C(3)), (V, C(4))],
                                                     "CISA-DEPENDENCY": [(V, C(3)), (V, C(4))]}),
     regression="C-DUP-REF was raised from name@version used as a stand-in reference")


def noassertion_target(d):
    d["packages"].append(pkg("SPDXRef-lib-d", "crc32", "1.0.0", "Organization: Example Embedded GmbH",
                             {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": "pkg:generic/crc32@1.0.0"}, "d", "MIT"))
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-d", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "NOASSERTION"})


case("single-relationship-noassertion", "single",
     "SPDX 2.3 clause 11.1: NOASSERTION as the related element makes no assertion about the relationship; it is "
     "neither a dangling reference nor a declared dependency", None,
     (noassertion_target, {"NTIA-DEPENDENCY": [("unspecified", P(4))], "CISA-DEPENDENCY": [("unspecified", P(4))]}),
     regression="C-DANGLING-DEP was raised for the target NOASSERTION")


def build_tool(d):
    d["packages"].append(pkg("SPDXRef-tool-x", "arm-none-eabi-gcc", "13.2.1", "Organization: Arm",
                             {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": "pkg:generic/arm-none-eabi-gcc@13.2.1"}, "d", "GPL-3.0-or-later"))
    d["relationships"].append({"spdxElementId": "SPDXRef-tool-x", "relationshipType": "BUILD_TOOL_OF",
                               "relatedSpdxElement": "SPDXRef-app"})


case("single-build-tool-is-not-a-dependency", "single",
     "SPDX 2.3 clause 11.1: A BUILD_TOOL_OF B says A is used to build B. NTIA 2021 defines the dependency "
     "relationship as a component being included in software; a compiler is not included. The compiler package "
     "has no dependency or containment relationship", None,
     (build_tool, {"NTIA-DEPENDENCY": [(V, P(4))], "CISA-DEPENDENCY": [(V, P(4))]}),
     regression="BUILD_TOOL_OF was counted as a dependency, and in the wrong direction")

case("single-author-missing", "single",
     f"{CISA}: SBOM Author is the entity that operates the tool, named apart from SBOM Tool Name. A tool is "
     f"named here and no person or organization. {NTIA}: Author of SBOM Data is 'the name of the entity that "
     "creates the SBOM data'; NTIA's own format mapping points at SPDX Creator, which may be a tool, so the "
     "NTIA rule is left unscored (sbomcheck reports it, ntia-conformance-checker and sbomqs do not)",
     (lambda d: d["metadata"].pop("authors"), {"NTIA-AUTHOR": [(V, "/metadata")], "CISA-AUTHOR": [(V, "/metadata")]}),
     (lambda d: d["creationInfo"].__setitem__("creators", ["Tool: examplegen-2.4.0"]),
      {"NTIA-AUTHOR": [(V, "/creationInfo")], "CISA-AUTHOR": [(V, "/creationInfo")]}),
     pair="no author named", unscored=("NTIA-AUTHOR",))


def supplier_not_author(d):
    del d["metadata"]["authors"]
    d["metadata"]["supplier"] = {"name": "Example Device Maker"}


case("single-metadata-supplier-is-not-author", "single",
     "CycloneDX schema, metadata.supplier: 'The organization that supplied the component that the BOM describes'. "
     "It says nothing about who created the SBOM data",
     (supplier_not_author, {"NTIA-AUTHOR": [(V, "/metadata")], "CISA-AUTHOR": [(V, "/metadata")]}),
     regression="metadata.supplier was used as the SBOM author")


def manufacture_not_author(d):
    del d["metadata"]["authors"]
    d["metadata"]["manufacture"] = {"name": "Example Device Maker"}


case("single-metadata-manufacture-is-not-author", "single",
     "CycloneDX 1.5 schema, metadata.manufacture: 'The organization that manufactured the component that the BOM "
     "describes'. (metadata.manufacturer, the organization that created the BOM, exists from 1.6 on.)",
     (manufacture_not_author, {"NTIA-AUTHOR": [(V, "/metadata")], "CISA-AUTHOR": [(V, "/metadata")]}),
     cdx_version="1.5", regression="metadata.manufacture was used as the SBOM author")

case("single-timestamp-missing", "single",
     f"{NTIA}: Timestamp; {CISA}: SBOM Timestamp. The SPDX 2.3 schema requires creationInfo.created",
     (lambda d: d["metadata"].pop("timestamp"),
      {"NTIA-TIMESTAMP": [(V, "/metadata")], "CISA-TIMESTAMP": [(V, "/metadata")]}),
     (lambda d: d["creationInfo"].pop("created"),
      {"NTIA-TIMESTAMP": [(V, "/creationInfo")], "CISA-TIMESTAMP": [(V, "/creationInfo")],
       "FMT-SCHEMA": [(V, "/creationInfo")]}),
     pair="no timestamp")

TS_C, TS_S = "/metadata/timestamp", "/creationInfo/created"
for cid, value, why in (("single-timestamp-impossible", "2026-99-99T25:61:61Z",
                         "month 99, day 99, hour 25, minute 61 and second 61 do not exist"),
                        ("single-timestamp-feb-30", "2026-02-30T10:00:00Z", "February has no day 30")):
    case(cid, "single",
         f"{why}. CycloneDX: metadata.timestamp has format date-time (RFC 3339 section 5.6, which refers to real "
         "dates and times). SPDX 2.3 clause 6.9: created is a date and time in UTC",
         (lambda d, v=value: d["metadata"].__setitem__("timestamp", v),
          {"NTIA-TIMESTAMP": [(V, TS_C)], "CISA-TIMESTAMP": [(V, TS_C)], "FMT-TIMESTAMP": [(V, TS_C)]}),
         (lambda d, v=value: d["creationInfo"].__setitem__("created", v),
          {"NTIA-TIMESTAMP": [(V, TS_S)], "CISA-TIMESTAMP": [(V, TS_S)], "FMT-TIMESTAMP": [(V, TS_S)]}),
         pair=f"timestamp {value}",
         regression="2026-99-99T25:61:61Z was accepted as a timestamp" if "99" in value else None)

case("single-timestamp-not-utc", "single",
     "SPDX 2.3 clause 6.9: created is YYYY-MM-DDThh:mm:ssZ, in UTC; a numeric offset is not that form", None,
     (lambda d: d["creationInfo"].__setitem__("created", "2026-10-01T10:30:00+02:00"),
      {"NTIA-TIMESTAMP": [(V, TS_S)], "CISA-TIMESTAMP": [(V, TS_S)], "FMT-TIMESTAMP": [(V, TS_S)]}))

case("single-timestamp-zone-suffix", "single",
     "CycloneDX: metadata.timestamp has format date-time (RFC 3339), which has no [zone] suffix. The suffix is "
     "RFC 9557 syntax, which CISA 2026 refers to; whether the two profile rules are violated is therefore left "
     "unscored, the format rules are scored",
     (lambda d: d["metadata"].__setitem__("timestamp", "2026-10-01T08:30:00Z[Europe/Paris]"),
      {"FMT-TIMESTAMP": [(V, TS_C)]}),
     unscored=("NTIA-TIMESTAMP", "CISA-TIMESTAMP"))

case("single-signature-missing", "single", f"{CISA}: SBOM Author Signature",
     (lambda d: d.pop("signature"), {"CISA-AUTHOR-SIGNATURE": [(V, "")]}))

case("single-signature-arbitrary-object", "single",
     "CycloneDX schema: signature is a JSON Signature Format object: a signer with algorithm and value, or "
     "signers, or chain. An object with other content is not a signature",
     (lambda d: d.__setitem__("signature", {"unexpected": "value"}),
      {"CISA-AUTHOR-SIGNATURE": [(V, "/signature")], "FMT-SCHEMA": [(V, "/signature")]}),
     regression='signature={"unexpected":"value"} was accepted as a signature')

case("single-signature-without-value", "single",
     "JSON Signature Format: a signer requires algorithm and value",
     (lambda d: d.__setitem__("signature", {"algorithm": "ES256"}),
      {"CISA-AUTHOR-SIGNATURE": [(V, "/signature")], "FMT-SCHEMA": [(V, "/signature")]}))

case("single-generation-context-missing", "single",
     f"{CISA}: SBOM Generation Context. SPDX 2.3.1 Annex L.2.2 places it in the creator comment (clause 6.10); "
     "there is none",
     (lambda d: d["metadata"].pop("lifecycles"), {"CISA-GENERATION-CONTEXT": [(V, "/metadata")]}),
     (lambda d: d["creationInfo"].pop("comment"), {"CISA-GENERATION-CONTEXT": [(V, "/creationInfo")]}),
     pair="no generation phase stated",
     regression="the generation context was reported as not expressible in SPDX 2.3")

case("boundary-generation-context-in-a-sentence", "boundary",
     "SPDX 2.3.1 Annex L.2.2: the creator comment 'contains one of' Design, Source, Build, Analyzed, Deployed, "
     "Runtime. The comment is a sentence that names Source; 'pre-build' is a compound and names no phase",
     None, (lambda d: d["creationInfo"].__setitem__("comment", "Lifecycle phase: pre-build. SBOM type: Source"), {}),
     regression="the generation context was reported as not expressible in SPDX 2.3")

case("single-generation-context-unrelated-comment", "single",
     "SPDX 2.3.1 Annex L.2.2: the creator comment 'contains one of' Design, Source, Build, Analyzed, Deployed, "
     "Runtime. The comment is there and names none of them",
     None, (lambda d: d["creationInfo"].__setitem__("comment", "Contact the release team for documentation."),
            {"CISA-GENERATION-CONTEXT": [(V, "/creationInfo/comment")]}),
     regression="the generation context was reported as not expressible in SPDX 2.3")

case("single-tool-missing", "single", f"{CISA}: SBOM Tool Name, SBOM Tool Version",
     (lambda d: d["metadata"].pop("tools"),
      {"CISA-TOOL-NAME": [(V, "/metadata")], "CISA-TOOL-VERSION": [(V, "/metadata")]}),
     (lambda d: d["creationInfo"].__setitem__("creators", ["Organization: Example Device Maker"]),
      {"CISA-TOOL-NAME": [(V, "/creationInfo")], "CISA-TOOL-VERSION": [(V, "/creationInfo")]}),
     pair="no tool named")

case("single-tool-version-missing", "single", f"{CISA}: SBOM Tool Version",
     (lambda d: d["metadata"]["tools"]["components"][0].pop("version"),
      {"CISA-TOOL-VERSION": [(V, "/metadata/tools/components/0")]}),
     (lambda d: d["creationInfo"]["creators"].__setitem__(1, "Tool: examplegen"),
      {"CISA-TOOL-VERSION": [(V, "/creationInfo/creators/1")]}),
     pair="tool without version")

case("single-sbom-version-missing", "single",
     f"{CISA}: SBOM Version. The CycloneDX schema does not require the version property, so only the standard's "
     "rule is violated", (lambda d: d.pop("version"), {"CISA-SBOM-VERSION": [(V, "")]}))

case("single-hash-missing", "single", f"{CISA}: Component Hash Value, Component Hash Algorithm",
     (lambda d: d["components"][1].pop("hashes"),
      {"CISA-HASH-VALUE": [(V, C(1))], "CISA-HASH-ALGORITHM": [(V, C(1))]}),
     (lambda d: d["packages"][2].pop("checksums"),
      {"CISA-HASH-VALUE": [(V, P(2))], "CISA-HASH-ALGORITHM": [(V, P(2))]}),
     pair="no hash on tinycbor")

case("single-hash-not-hex", "single",
     f"{CISA}: the hash value is ASCII hexadecimal. The CycloneDX schema restricts hash content to hexadecimal "
     "digests; the SPDX 2.3 schema leaves checksumValue a plain string",
     (lambda d: d["components"][1]["hashes"][0].__setitem__("content", "z" * 64),
      {"CISA-HASH-VALUE": [(V, C(1) + "/hashes/0")], "FMT-SCHEMA": [(V, C(1) + "/hashes/0/content")]}),
     (lambda d: d["packages"][2]["checksums"][0].__setitem__("checksumValue", "z" * 64),
      {"CISA-HASH-VALUE": [(V, P(2) + "/checksums/0")]}),
     pair="hash value not hexadecimal on tinycbor")

case("single-hash-wrong-length", "single",
     "A SHA-256 digest has 64 hexadecimal characters; a value of 4 characters is not the hash the entry says it "
     f"is ({CISA}: Component Hash Value). The CycloneDX schema pattern for hash content also rejects the length",
     (lambda d: d["components"][1]["hashes"][0].__setitem__("content", "ab12"),
      {"C-HASH-LENGTH": [(V, C(1) + "/hashes/0")], "CISA-HASH-VALUE": [(V, C(1) + "/hashes/0")],
       "FMT-SCHEMA": [(V, C(1) + "/hashes/0/content")]}),
     (lambda d: d["packages"][2]["checksums"][0].__setitem__("checksumValue", "ab12"),
      {"C-HASH-LENGTH": [(V, P(2) + "/checksums/0")], "CISA-HASH-VALUE": [(V, P(2) + "/checksums/0")]}),
     pair="SHA-256 value with 4 characters on tinycbor")

case("single-hash-algorithm-missing", "single",
     f"{CISA}: Component Hash Algorithm. Both schemas require the algorithm of a hash",
     (lambda d: d["components"][1]["hashes"][0].pop("alg"),
      {"CISA-HASH-ALGORITHM": [(V, C(1) + "/hashes/0")], "FMT-SCHEMA": [(V, C(1) + "/hashes/0")]}),
     (lambda d: d["packages"][2]["checksums"][0].pop("algorithm"),
      {"CISA-HASH-ALGORITHM": [(V, P(2) + "/checksums/0")], "FMT-SCHEMA": [(V, P(2) + "/checksums/0")]}),
     pair="hash without algorithm on tinycbor")


def spdx_no_license(d):
    del d["packages"][3]["licenseConcluded"], d["packages"][3]["licenseDeclared"]


case("single-license-missing", "single", f"{CISA}: Component License",
     (lambda d: d["components"][2].pop("licenses"), {"CISA-LICENSE": [(V, C(2))]}),
     (spdx_no_license, {"CISA-LICENSE": [(V, P(3))]}), pair="no license on zlib")


def spdx_license_noassertion(d):
    d["packages"][3]["licenseConcluded"] = d["packages"][3]["licenseDeclared"] = "NOASSERTION"


case("single-license-noassertion", "single",
     "SPDX 2.3 clauses 7.13 and 7.15: NOASSERTION covers 'could not determine', 'did not try' and 'chose not to "
     "say'. CISA 2026 asks authors to say which of unknown and withheld applies", None,
     (spdx_license_noassertion, {"CISA-LICENSE": [("unspecified", P(3))]}))


def cdx_dup(d):
    d["components"].append(lib("lib-a", "libmqtt-fork", "1.4.2-ex", "Example Networks Ltd",
                               {"purl": "pkg:generic/libmqtt-fork@1.4.2-ex"}, "d", {"license": {"id": "MIT"}}))


def spdx_dup(d):
    d["packages"].append(pkg("SPDXRef-lib-a", "libmqtt-fork", "1.4.2-ex", "Organization: Example Networks Ltd",
                             {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                              "referenceLocator": "pkg:generic/libmqtt-fork@1.4.2-ex"}, "d", "MIT"))


case("single-duplicate-reference", "single",
     "CycloneDX schema: 'Every bom-ref must be unique within the BOM'. SPDX 2.3 clause 7.2: SPDXID is unique "
     "within the document",
     (cdx_dup, {"C-DUP-REF": [(V, C(0)), (V, C(3))]}), (spdx_dup, {"C-DUP-REF": [(V, P(1)), (V, P(4))]}),
     pair="two components declare the reference of libmqtt")

case("single-dangling-reference", "single",
     "CycloneDX schema: dependsOn holds bom-ref identifiers of components or services. SPDX 2.3 clause 11.1: a "
     "relationship relates elements of the document",
     (lambda d: d["dependencies"][2].__setitem__("dependsOn", ["lib-zzz"]),
      {"C-DANGLING-DEP": [(V, "/dependencies/2/dependsOn/0")]}),
     (lambda d: d["relationships"].append({"spdxElementId": "SPDXRef-lib-b", "relationshipType": "DEPENDS_ON",
                                           "relatedSpdxElement": "SPDXRef-lib-zzz"}),
      {"C-DANGLING-DEP": [(V, "/relationships/4/relatedSpdxElement")]}),
     pair="tinycbor depends on an element that does not exist")

case("single-none-as-subject", "single",
     "SPDX 2.3 clause 11.1: NONE and NOASSERTION may stand for the related element only; spdxElementId must be "
     "an element", None,
     (lambda d: d["relationships"].append({"spdxElementId": "NONE", "relationshipType": "DEPENDS_ON",
                                           "relatedSpdxElement": "SPDXRef-lib-b"}),
      {"C-DANGLING-DEP": [(V, "/relationships/4/spdxElementId")]}))

case("single-undeclared-external-document", "single",
     "SPDX 2.3 clause 6.6: an external document must be declared in externalDocumentRefs before its elements "
     "are referenced", None,
     (lambda d: d["relationships"].append({"spdxElementId": "SPDXRef-lib-c", "relationshipType": "DEPENDS_ON",
                                           "relatedSpdxElement": "DocumentRef-base:SPDXRef-libc"}),
      {"C-DANGLING-DEP": [(V, "/relationships/4/relatedSpdxElement")]}))

case("single-type-authors-string", "single",
     "CycloneDX schema: metadata.authors is an array of contacts. A string there names no author in the form the "
     "format defines",
     (lambda d: d["metadata"].__setitem__("authors", "Example Device Maker"),
      {"FMT-SCHEMA": [(V, "/metadata/authors")], "NTIA-AUTHOR": [(V, "/metadata")], "CISA-AUTHOR": [(V, "/metadata")]}))

case("single-type-licenses-string", "single", "CycloneDX schema: components[].licenses is an array",
     (lambda d: d["components"][0].__setitem__("licenses", "MIT"),
      {"FMT-SCHEMA": [(V, C(0) + "/licenses")], "CISA-LICENSE": [(V, C(0))]}))

case("single-component-type-missing", "single", "CycloneDX schema: a component requires type and name",
     (lambda d: d["components"][1].pop("type"), {"FMT-SCHEMA": [(V, C(1))]}))

case("single-download-location-missing", "single", "SPDX 2.3 schema: a package requires SPDXID, name and "
     "downloadLocation (clause 7.7)", None,
     (lambda d: d["packages"][1].pop("downloadLocation"), {"FMT-SCHEMA": [(V, P(1))]}))

case("single-relationship-type-unknown", "single",
     "SPDX 2.3 schema: relationshipType is one of the types of clause 11.1; DEPENDS is not one. app's other "
     "relationship and libmqtt's own relationship to zlib remain, so no dependency rule is affected", None,
     (lambda d: d["relationships"][1].__setitem__("relationshipType", "DEPENDS"),
      {"FMT-SCHEMA": [(V, "/relationships/1/relationshipType")]}))

case("single-type-checksums-string", "single", "SPDX 2.3 schema: packages[].checksums is an array of checksum objects",
     None, (lambda d: d["packages"][1].__setitem__("checksums", "a" * 64),
            {"FMT-SCHEMA": [(V, P(1) + "/checksums")], "CISA-HASH-VALUE": [(V, P(1))],
             "CISA-HASH-ALGORITHM": [(V, P(1))]}))


# ------------------------------------------------------------------------------------------ found in review
# Cases added after an independent review of 0.4.0 found three misjudgements that the set did not cover.
REVIEW = "found by an independent review of 0.4.0: "


def nested_service(d):
    d["services"] = [{"bom-ref": "svc-gateway", "name": "gateway-api",
                      "services": [{"bom-ref": "svc-telemetry", "name": "telemetry-endpoint"}]}]
    d["dependencies"][2]["dependsOn"] = ["svc-telemetry"]                 # tinycbor's entry
    d["dependencies"].append({"ref": "svc-telemetry", "dependsOn": []})


case("boundary-nested-service-reference", "boundary",
     "CycloneDX schema: a service may hold services, each with its own bom-ref; dependencies[].ref and dependsOn "
     "reference 'a component or service by its bom-ref'. A reference to a nested service is declared in the document",
     (nested_service, {}),
     regression=REVIEW + "references declared by a service nested in a service were reported as dangling")


def nested_service_duplicate(d):
    nested_service(d)
    d["services"][0]["services"][0]["bom-ref"] = "lib-a"
    d["dependencies"][2]["dependsOn"] = []
    d["dependencies"].pop()


case("single-duplicate-nested-service-reference", "single",
     "CycloneDX schema: 'Every bom-ref must be unique within the BOM'. A nested service declares the reference "
     "that the component libmqtt declares",
     (nested_service_duplicate, {"C-DUP-REF": [(V, C(0)), (V, "/services/0/services/0")]}))

MANY = 501


def signature_behind_many_errors(d):
    for i in range(MANY):
        c = lib(f"x{i}", f"module-{i}", "1.0", "Example Embedded GmbH", {"purl": f"pkg:generic/module-{i}@1.0"}, "d",
                {"license": {"id": "MIT"}})
        c["type"] = "invalid-type"
        d["components"].append(c)
        d["dependencies"].append({"ref": f"x{i}", "dependsOn": []})
    d["signature"] = {"unexpected": "value"}


case("single-signature-behind-many-schema-errors", "single",
     f"{MANY} components have a type outside the schema's enumeration, each a schema violation at its own place. "
     "The signature object is not a JSON Signature Format object. How many other violations a document has "
     "does not change whether its signature is one",
     (signature_behind_many_errors,
      {"FMT-SCHEMA": [(V, C(3 + i) + "/type") for i in range(MANY)] + [(V, "/signature")],
       "CISA-AUTHOR-SIGNATURE": [(V, "/signature")]}),
     regression=REVIEW + "an invalid signature behind more than 500 schema errors was reported as well-formed")

ROOT = "/metadata/component"
case("single-described-component-purl-syntax", "single",
     "As single-purl-syntax, on the component the SBOM describes (CycloneDX metadata.component; in SPDX the "
     "described package is packages[0]). It is a component like the others",
     (lambda d: d["metadata"]["component"].__setitem__("purl", "sensor-gateway@3.1.0"),
      {"C-PURL-SYNTAX": [(V, ROOT + "/purl")], "NTIA-UNIQUE-ID": [(V, ROOT + "/purl")],
       "CISA-IDENTIFIERS": [(V, ROOT + "/purl")]}),
     (lambda d: d["packages"][0]["externalRefs"][0].__setitem__("referenceLocator", "sensor-gateway@3.1.0"),
      {"C-PURL-SYNTAX": [(V, P(0) + "/externalRefs/0")], "NTIA-UNIQUE-ID": [(V, P(0) + "/externalRefs/0")],
       "CISA-IDENTIFIERS": [(V, P(0) + "/externalRefs/0")]}),
     pair="malformed purl on the described component",
     regression=REVIEW + "the package URL and hash checks skipped the described component")

case("single-described-component-hash-length", "single",
     "As single-hash-wrong-length, on the component the SBOM describes",
     (lambda d: d["metadata"]["component"]["hashes"][0].__setitem__("content", "ab12"),
      {"C-HASH-LENGTH": [(V, ROOT + "/hashes/0")], "CISA-HASH-VALUE": [(V, ROOT + "/hashes/0")],
       "FMT-SCHEMA": [(V, ROOT + "/hashes/0/content")]}),
     (lambda d: d["packages"][0]["checksums"][0].__setitem__("checksumValue", "ab12"),
      {"C-HASH-LENGTH": [(V, P(0) + "/checksums/0")], "CISA-HASH-VALUE": [(V, P(0) + "/checksums/0")]}),
     pair="SHA-256 value with 4 characters on the described component",
     regression=REVIEW + "the package URL and hash checks skipped the described component")

# ------------------------------------------------------------------------------------------ multi
def multi_cdx_1(d):
    no_party(d)
    del d["components"][1]["hashes"]
    d["metadata"]["timestamp"] = "2026-99-99T25:61:61Z"
    d["dependencies"][2]["dependsOn"] = ["lib-zzz"]


case("multi-cdx-1", "multi", "supplier missing, hash missing, impossible timestamp, dangling reference",
     (multi_cdx_1, {"NTIA-SUPPLIER-NAME": [(V, C(0))], "CISA-PRODUCER": [(V, C(0))],
                    "CISA-HASH-VALUE": [(V, C(1))], "CISA-HASH-ALGORITHM": [(V, C(1))],
                    "NTIA-TIMESTAMP": [(V, TS_C)], "CISA-TIMESTAMP": [(V, TS_C)], "FMT-TIMESTAMP": [(V, TS_C)],
                    "C-DANGLING-DEP": [(V, "/dependencies/2/dependsOn/0")]}))


def multi_cdx_2(d):
    publisher_only(d)
    d["signature"] = {"unexpected": "value"}
    twins_top(d)
    d["components"].append(lib("spec-tls", "tls-1.3-spec", "2018", "IETF", {"purl": "pkg:generic/tls-spec@2018"}, "e",
                               {"license": {"name": "IETF Trust"}}))
    d["dependencies"][1]["provides"] = ["spec-tls"]


case("multi-cdx-2", "multi", "publisher instead of supplier, arbitrary signature object, two components without "
     "bom-ref, a component that is only provided",
     (multi_cdx_2, {"NTIA-SUPPLIER-NAME": [(V, C(0))], "CISA-PRODUCER": [(V, C(0))],
                    "CISA-AUTHOR-SIGNATURE": [(V, "/signature")], "FMT-SCHEMA": [(V, "/signature")],
                    "NTIA-DEPENDENCY": [(V, C(3)), (V, C(4)), (V, C(5))],
                    "CISA-DEPENDENCY": [(V, C(3)), (V, C(4)), (V, C(5))]}))


def multi_spdx_1(d):
    d["creationInfo"]["creators"] = ["Tool: examplegen-2.4.0"]
    d["packages"][2]["licenseConcluded"] = d["packages"][2]["licenseDeclared"] = "NOASSERTION"
    del d["packages"][3]["versionInfo"]
    spdx_dup(d)


case("multi-spdx-1", "multi", "no author (a tool only; NTIA-AUTHOR unscored as in single-author-missing), "
     "license NOASSERTION, version missing, duplicate SPDXID", None,
     (multi_spdx_1, {"NTIA-AUTHOR": [(V, "/creationInfo")], "CISA-AUTHOR": [(V, "/creationInfo")],
                     "CISA-LICENSE": [("unspecified", P(2))],
                     "NTIA-COMPONENT-VERSION": [(V, P(3))], "CISA-COMPONENT-VERSION": [(V, P(3))],
                     "C-DUP-REF": [(V, P(1)), (V, P(4))]}), unscored=("NTIA-AUTHOR",))


def multi_spdx_2(d):
    d["creationInfo"]["created"] = "2026-02-30T10:00:00Z"
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-c", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "NONE"})
    d["relationships"].append({"spdxElementId": "SPDXRef-lib-b", "relationshipType": "DEPENDS_ON",
                               "relatedSpdxElement": "SPDXRef-lib-zzz"})
    party_noassertion(d)
    d["packages"][2]["checksums"][0]["checksumValue"] = "ab12"


case("multi-spdx-2", "multi", "February 30, a legal NONE target next to a dangling one, supplier NOASSERTION, "
     "short SHA-256 value", None,
     (multi_spdx_2, {"NTIA-TIMESTAMP": [(V, TS_S)], "CISA-TIMESTAMP": [(V, TS_S)], "FMT-TIMESTAMP": [(V, TS_S)],
                     "C-DANGLING-DEP": [(V, "/relationships/5/relatedSpdxElement")],
                     "NTIA-SUPPLIER-NAME": [("unspecified", P(1))], "CISA-PRODUCER": [("unspecified", P(1))],
                     "C-HASH-LENGTH": [(V, P(2) + "/checksums/0")], "CISA-HASH-VALUE": [(V, P(2) + "/checksums/0")]}))

# ------------------------------------------------------------------------------------------ found in review (2)
# Cases added after the review of 0.4.1: what a dependency may reference, and which declarations are
# compared for uniqueness.
REVIEW2 = "found by an independent review of 0.4.1: "
TARGETS = ("CycloneDX schema, dependencies: ref, dependsOn and provides reference 'a component or service by the "
           "bom-ref attribute'. ")


def depends_on_license(d):
    d["components"][0]["licenses"][0]["license"]["bom-ref"] = "license-mit"
    d["dependencies"][2]["dependsOn"] = ["license-mit"]                   # tinycbor's entry


case("single-dependency-on-license", "single",
     TARGETS + "The reference is declared in the document, by the license of libmqtt: a license is neither",
     (depends_on_license, {"C-DANGLING-DEP": [(V, "/dependencies/2/dependsOn/0")]}),
     regression=REVIEW2 + "a dependency on the bom-ref of a license was accepted")


def depends_on_supplier(d):
    d["components"][0]["supplier"]["bom-ref"] = "org-example-networks"
    d["dependencies"][2]["dependsOn"] = ["org-example-networks"]


case("single-dependency-on-organization", "single",
     TARGETS + "The reference is declared in the document, by the supplier organization of libmqtt: an "
     "organization is neither",
     (depends_on_supplier, {"C-DANGLING-DEP": [(V, "/dependencies/2/dependsOn/0")]}),
     regression=REVIEW2 + "a dependency on the bom-ref of a supplier organization was accepted (the organization "
     "was registered as a component)")


def entry_for_vulnerability(d):
    d["vulnerabilities"] = [{"bom-ref": "vuln-1", "id": "CVE-2026-0001", "affects": [{"ref": "lib-c"}]}]
    d["dependencies"].append({"ref": "vuln-1", "dependsOn": []})
    d["dependencies"][2]["provides"] = ["vuln-1"]


case("single-dependency-entry-for-vulnerability", "single",
     TARGETS + "A vulnerability declares the reference used as the ref of an entry and as a provides target",
     (entry_for_vulnerability, {"C-DANGLING-DEP": [(V, "/dependencies/2/provides/0"), (V, "/dependencies/4/ref")]}))


def tool_component_same_reference(d):
    d["metadata"]["tools"]["components"][0]["bom-ref"] = "lib-a"


case("single-duplicate-tool-component-reference", "single",
     "CycloneDX schema: 'Every bom-ref must be unique within the BOM'. The generator listed under "
     "metadata.tools.components declares the reference that the component libmqtt declares: two different "
     "objects, one reference",
     (tool_component_same_reference, {"C-DUP-REF": [(V, C(0)), (V, "/metadata/tools/components/0")]}),
     regression=REVIEW2 + "components listed as tools were left out of the uniqueness comparison")


def license_same_reference(d):
    d["components"][2]["licenses"][0]["license"]["bom-ref"] = "lib-b"


case("single-duplicate-license-reference", "single",
     "CycloneDX schema: 'Every bom-ref must be unique within the BOM'. The license of zlib declares the "
     "reference that the component tinycbor declares",
     (license_same_reference, {"C-DUP-REF": [(V, C(1)), (V, C(2) + "/licenses/0/license")]}))


def tool_restated_as_annotator(d):
    tool = d["metadata"]["tools"]["components"][0]
    tool["bom-ref"] = "pkg:generic/examplegen@2.4.0"
    d["annotations"] = [{"bom-ref": "annotation-1", "subjects": ["app"], "annotator": {"component": copy.deepcopy(tool)},
                         "timestamp": "2026-10-01T08:30:00Z", "text": "generated from the source tree"}]


case("boundary-tool-restated-as-annotator", "boundary",
     "CycloneDX schema: 'Every bom-ref must be unique within the BOM'. The generator is written under "
     "metadata.tools.components and again, identical in every field, as the annotator of an annotation (what "
     "cdxgen 12 and 13 write). Read literally the sentence is violated; the reference still names one element. "
     "The reading is not scored; sbomcheck reports it under C-RESTATED-REF",
     (tool_restated_as_annotator, {}), unscored=("C-DUP-REF",))


def depends_on_tool_service(d):
    d["metadata"]["tools"]["services"] = [{"bom-ref": "svc-signing", "name": "signing-service", "version": "1.2.0"}]
    d["dependencies"].append({"ref": "svc-signing", "dependsOn": []})


case("boundary-dependency-entry-for-tool-service", "boundary",
     TARGETS + "A service listed under metadata.tools.services is a service",
     (depends_on_tool_service, {}))


# ------------------------------------------------------------------------------------------ version
REFUSED = {"*": [("refused", "")]}
case("version-cdx-1.3", "version", "CycloneDX 1.3 is outside the supported versions 1.4 to 1.7; its fields differ "
     "(no metadata.lifecycles, no signature) and it must not be checked with the 1.6 mapping",
     (lambda d: d.__setitem__("specVersion", "1.3"), REFUSED), replace_base=True)
case("version-cdx-2.0", "version", "an unknown future CycloneDX version must not be read as 1.x",
     (lambda d: d.__setitem__("specVersion", "2.0"), REFUSED), replace_base=True)
case("version-spdx-2.2", "version", "SPDX 2.2 is outside the supported version 2.3", None,
     (lambda d: d.__setitem__("spdxVersion", "SPDX-2.2"), REFUSED), replace_base=True)


def spdx3(d):
    return ("REPLACE", {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                        "@graph": [{"type": "SpdxDocument", "spdxId": "https://example.com/doc",
                                    "name": "sensor-gateway"}]})


case("version-spdx-3.0", "version", "SPDX 3.x is a different data model (JSON-LD graph); it must not be read as "
     "SPDX 2.x", None, (spdx3, REFUSED), replace_base=True)


def write(out_dir=HERE):
    samples = os.path.join(out_dir, "samples")
    os.makedirs(samples, exist_ok=True)
    wanted = set()
    rows = []
    for c in CASES:
        name = c["sample"] + ".json"
        wanted.add(name)
        with open(os.path.join(samples, name), "w", encoding="utf8") as fh:
            json.dump(c["doc"], fh, indent=2)
            fh.write("\n")
        common = {"sample": name, "format": c["format"], "group": c["group"], "pair": c["pair"] or "",
                  "regression": c["regression"] or "", "basis": c["basis"]}
        if not c["expect"]:
            rows.append({**common, "rule": "*", "expected": "pass", "pointer": ""})
        for rule_id, targets in c["expect"].items():
            if rule_id in c["unscored"]:
                continue
            for status, ptr in targets:
                rows.append({**common, "rule": rule_id, "expected": status, "pointer": ptr})
        for rule_id in c["unscored"]:
            rows.append({**common, "rule": rule_id, "expected": "unscored", "pointer": ""})
    for name in os.listdir(samples):
        if name.endswith(".json") and name not in wanted:
            os.unlink(os.path.join(samples, name))
    with open(os.path.join(out_dir, "labels.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=["sample", "format", "group", "rule", "expected", "pointer", "pair",
                                           "regression", "basis"], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return len(CASES), len(rows)


if __name__ == "__main__":
    n, m = write()
    print(f"{n} samples, {m} label rows written to {HERE}")
