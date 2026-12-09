"""Checks of an SBOM: the data fields two standards name, the format's own constraints, consistency.

Standards. Each one is checked against the data fields it names itself, and nothing else.
  ntia-2021  NTIA 2021: 7 minimum-element data fields, plus the 4 "Recommended Data Fields" of its
             section "Beyond Minimum Elements" (not minimum elements)
  cisa-2026  CISA 2026: 17 minimum-element data fields (Appendix A). It names no other data field.

Every check has a stable rule identifier; data/rules.yaml gives its basis. Every result that is not
"pass" comes with instances: the JSON Pointer of the place in the document, the value found there
(or the name of the field that is absent under that place), and the reason.

What a result means
  present       the field is there and, where the rule has a validity condition, valid
  missing       the field is absent or empty
  malformed     the field is there but its value is not valid
  unspecified   the document says it makes no assertion (SPDX NOASSERTION)
  not expressible  the declared format version has no element for the field
Presence and validity are kept apart: `present` and `valid` in each row and instance.

The checks read the document only. Nothing is inferred about dependencies the document does not
declare, and no field is compared with the software itself.
"""
from __future__ import annotations

import calendar
import functools
import os
import re
from urllib.parse import unquote

import yaml

from .sbom_load import INCLUSION, SPDX_PHASES, all_components, label, pointer, purl_type, short

HASH_HEX_LEN = {"MD5": 32, "SHA-1": 40, "SHA1": 40, "SHA-224": 56, "SHA224": 56, "SHA-256": 64, "SHA256": 64,
                "SHA-384": 96, "SHA384": 96, "SHA-512": 128, "SHA512": 128, "SHA3-256": 64, "SHA3_256": 64,
                "SHA3-384": 96, "SHA3_384": 96, "SHA3-512": 128, "SHA3_512": 128, "BLAKE2B-256": 64,
                "BLAKE2B_256": 64, "BLAKE2B-384": 96, "BLAKE2B_384": 96, "BLAKE2B-512": 128, "BLAKE2B_512": 128,
                "BLAKE3": 64}
PRE_BUILD = ("pre-build", "design", "source", "before build")
UNCHECKED_TYPES = ("cryptographic-asset", "machine-learning-model", "data")
VENDOR_DEFAULT_AUTHOR = {"cdxgen": "OWASP Foundation", "syft": "Anchore, Inc", "trivy": "aquasecurity"}

# Every field either standard names: scope, and where it is read from in the two formats.
FIELDS = {
    "author":            ("document", "metadata.authors[].name, metadata.manufacturer.name (1.6+)",
                          "creationInfo.creators (Person: / Organization:)"),
    "author_signature":  ("document", "signature", "-"),
    "format_name":       ("document", "bomFormat", "spdxVersion (prefix)"),
    "format_version":    ("document", "specVersion", "spdxVersion"),
    "generation_context": ("document", "metadata.lifecycles[].phase",
                           "creationInfo.comment (Design, Source, Build, Analyzed, Deployed or Runtime)"),
    "timestamp":         ("document", "metadata.timestamp", "creationInfo.created"),
    "tool_name":         ("document", "metadata.tools", "creationInfo.creators (Tool:)"),
    "tool_version":      ("document", "metadata.tools", "creationInfo.creators (Tool: name-version)"),
    "sbom_version":      ("document", "version", "-"),
    "name":              ("component", "components[].name", "packages[].name"),
    "version":           ("component", "components[].version", "packages[].versionInfo"),
    "supplier":          ("component", "components[].supplier.name", "packages[].supplier"),
    "producer":          ("component", "components[].manufacturer.name (1.6+)", "packages[].originator"),
    "identifiers":       ("component", "components[].purl / cpe / swid / swhid / omniborId",
                          "packages[].externalRefs (purl, cpe, swh, gitoid)"),
    "hash_value":        ("component", "components[].hashes[].content", "packages[].checksums[].checksumValue"),
    "hash_algorithm":    ("component", "components[].hashes[].alg", "packages[].checksums[].algorithm"),
    "license":           ("component", "components[].licenses", "packages[].licenseConcluded / licenseDeclared"),
    "dependency_relationship": ("component", "dependencies[] (dependsOn), nested components",
                                "relationships[] (dependency and containment types)"),
    "other_relationships": ("component", "components[].pedigree (ancestors, descendants, variants)",
                            "relationships[] (DESCENDANT_OF, ANCESTOR_OF, VARIANT_OF, COPY_OF, PATCH_FOR, PATCH_APPLIED)"),
}
# Which role field names the party a profile asks for. One role does not stand in for another: the
# supplier may be a distributor, and CISA 2026's producer is the party that created the component.
ROLE_FIELDS = {"supplier": {"CycloneDX": ("supplier",), "SPDX": ("supplier",)},
               "producer": {"CycloneDX": ("manufacturer",), "SPDX": ("originator",)}}

# Each profile lists the fields its standard names, under the standard's own names and in its order:
# (field, the standard's name for it, rule identifier).
PROFILES = {
    "ntia-2021": {
        "title": "NTIA 2021 Minimum Elements for an SBOM", "short_title": "NTIA 2021",
        "fields": [("supplier", "Supplier Name", "NTIA-SUPPLIER-NAME"),
                   ("name", "Component Name", "NTIA-COMPONENT-NAME"),
                   ("version", "Version of the Component", "NTIA-COMPONENT-VERSION"),
                   ("identifiers", "Other Unique Identifiers", "NTIA-UNIQUE-ID"),
                   ("dependency_relationship", "Dependency Relationship", "NTIA-DEPENDENCY"),
                   ("author", "Author of SBOM Data", "NTIA-AUTHOR"), ("timestamp", "Timestamp", "NTIA-TIMESTAMP")],
        # "Recommended Data Fields", section "Beyond Minimum Elements: Enabling Broader SBOM Use Cases"
        "other_fields": [("hash_value", "Hash of the Component", "NTIA-REC-HASH"),
                         ("generation_context", "Lifecycle Phase", "NTIA-REC-LIFECYCLE"),
                         ("other_relationships", "Other Component Relationships", "NTIA-REC-RELATIONSHIPS"),
                         ("license", "License Information", "NTIA-REC-LICENSE")],
    },
    "cisa-2026": {
        "title": "CISA 2026 Minimum Elements for an SBOM", "short_title": "CISA 2026",
        "fields": [("author", "SBOM Author", "CISA-AUTHOR"),
                   ("author_signature", "SBOM Author Signature", "CISA-AUTHOR-SIGNATURE"),
                   ("format_name", "SBOM Data Format Name", "CISA-FORMAT-NAME"),
                   ("format_version", "SBOM Data Format Version", "CISA-FORMAT-VERSION"),
                   ("generation_context", "SBOM Generation Context", "CISA-GENERATION-CONTEXT"),
                   ("timestamp", "SBOM Timestamp", "CISA-TIMESTAMP"),
                   ("tool_name", "SBOM Tool Name", "CISA-TOOL-NAME"),
                   ("tool_version", "SBOM Tool Version", "CISA-TOOL-VERSION"),
                   ("sbom_version", "SBOM Version", "CISA-SBOM-VERSION"),
                   ("name", "Component Name", "CISA-COMPONENT-NAME"),
                   ("version", "Component Version", "CISA-COMPONENT-VERSION"),
                   ("producer", "Component Producer", "CISA-PRODUCER"),
                   ("identifiers", "Component Identifiers", "CISA-IDENTIFIERS"),
                   ("hash_value", "Component Hash Value", "CISA-HASH-VALUE"),
                   ("hash_algorithm", "Component Hash Algorithm", "CISA-HASH-ALGORITHM"),
                   ("license", "Component License", "CISA-LICENSE"),
                   ("dependency_relationship", "Component Dependency Relationship", "CISA-DEPENDENCY")],
        "other_fields": [],
    },
}
DEFAULT_PROFILES = ("ntia-2021", "cisa-2026")

# Who can supply a document-level field: the tool by itself, or only the person running it.
DOC_FIELD_ORIGIN = {
    "author": "user-supplied", "author_signature": "user-supplied", "format_name": "tool-generated",
    "format_version": "tool-generated", "generation_context": "tool-generated", "timestamp": "tool-generated",
    "tool_name": "tool-generated", "tool_version": "tool-generated", "sbom_version": "tool-generated",
}


# ---------------------------------------------------------------- rule table
@functools.lru_cache(maxsize=1)
def rule_table() -> dict:
    """data/rules.yaml: {"standards": {...}, "rules": {rule id: entry}}."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "rules.yaml")
    with open(path, encoding="utf8") as fh:
        data = yaml.safe_load(fh)
    return {"standards": data["standards"], "rules": {r["id"]: r for r in data["rules"]}}


def rule(rule_id: str) -> dict:
    return rule_table()["rules"][rule_id]


def _inst(rule_id, status, ptr, reason, expected=None, observed=None, component=None, present=None,
          valid=None) -> dict:
    return {"rule": rule_id, "status": status, "pointer": ptr, "expected": expected,
            "observed": None if observed is None else short(observed), "reason": reason,
            "component": component, "present": present, "valid": valid}


def is_pre_build(sbom: dict) -> bool | None:
    """True/False from the declared generation context, None when undeclared."""
    lc = [str(x).lower() for x in sbom.get("lifecycles") or [] if x]
    if not lc:
        return None
    return any(x in PRE_BUILD for x in lc)


# ---------------------------------------------------------------- timestamps
_RFC3339 = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
_SPDX_CREATED = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$")


def timestamp_problem(value, fmt: str) -> str | None:
    """Why `value` is not a valid timestamp of the format, or None when it is one.

    CycloneDX: RFC 3339 date-time (the schema's `format: date-time`).
    SPDX 2.3 clause 6.9: YYYY-MM-DDThh:mm:ssZ, UTC, no fraction, no offset.
    """
    if not isinstance(value, str):
        return "not a string"
    m = (_SPDX_CREATED if fmt == "SPDX" else _RFC3339).match(value)
    if not m:
        return ("not of the form YYYY-MM-DDThh:mm:ssZ (UTC) that SPDX 2.3 clause 6.9 requires" if fmt == "SPDX"
                else "not an RFC 3339 date-time (YYYY-MM-DDThh:mm:ss, optional fraction, then Z or an offset)")
    year, month, day, hour, minute, second = (int(x) for x in m.groups()[:6])
    if not 1 <= month <= 12:
        return f"month {month:02d} does not exist"
    if not 1 <= day <= calendar.monthrange(year, month)[1] if year else not 1 <= day <= 31:
        return f"day {day:02d} does not exist in {year:04d}-{month:02d}"
    if hour > 23:
        return f"hour {hour:02d} is out of range"
    if minute > 59:
        return f"minute {minute:02d} is out of range"
    if second > 60 or (second == 60 and minute != 59):
        return f"second {second:02d} is out of range"
    zone = m.group(8) if fmt != "SPDX" else "Z"
    if zone not in "Zz" and (int(zone[1:3]) > 23 or int(zone[4:6]) > 59):
        return f"time zone offset {zone} is out of range"
    return None


# ---------------------------------------------------------------- schema results, computed once per document
def schema_errors(sbom: dict) -> list[dict]:
    if "schema_errors" not in sbom:
        from .schema_check import schema_errors as run
        sbom["schema_errors"] = run(sbom)
    return sbom["schema_errors"]


def signature_state(sbom: dict) -> dict:
    """Three separate things: is a signature there, is its structure valid, was it verified."""
    if not sbom["expressible"]["author_signature"]:
        return {"present": False, "structure_valid": None, "verified": "not applicable", "problems": []}
    if not sbom["signature_present"]:
        return {"present": False, "structure_valid": None, "verified": "not applicable", "problems": []}
    problems = [e for e in schema_errors(sbom) if e["pointer"] == "/signature" or e["pointer"].startswith("/signature/")]
    return {"present": True, "structure_valid": not problems, "verified": "not performed", "problems": problems}


# ---------------------------------------------------------------- document fields
def _doc_field(sbom: dict, f: str, rid: str) -> tuple[str, str, list]:
    """(status, observed value, instances). status: pass | missing | malformed | not_expressible."""
    cdx = sbom["format"] == "CycloneDX"
    if f in sbom["expressible"] and not sbom["expressible"][f]:
        return "not_expressible", "", [_inst(rid, "not_expressible", "", f"{sbom['format']} {sbom['spec_version']} "
                                             "has no element for this field", present=False)]
    if f == "author":
        named = [a for a in sbom["author_entries"] if a["name"]]
        if named:
            return "pass", ", ".join(a["name"] for a in named), []
        inst = [_inst(rid, "missing", a["pointer"], "the author entry has no name", expected="name",
                      observed=a["raw"], present=True, valid=False) for a in sbom["author_entries"]]
        if not inst:
            others = [f"{k} is present ({v['name'] or 'unnamed'}) but names the party behind the described "
                      "software, not the author of the SBOM" for k, v in sbom["other_roles"].items()]
            others += [f"creator {short(c['raw'])!r} is neither a Person nor an Organization"
                       for c in sbom.get("other_creators") or []]
            expected = ("authors" + (" or manufacturer" if sbom["spec_version"] in ("1.6", "1.7") else "")
                        if cdx else "creators (Person: or Organization:)")
            inst = [_inst(rid, "missing", sbom["paths"]["authors"], "; ".join(["no author is named"] + others),
                          expected=expected, present=False)]
        return "missing", "", inst
    if f == "author_signature":
        st = signature_state(sbom)
        if not st["present"]:
            return "missing", "", [_inst(rid, "missing", "", "the document carries no signature",
                                         expected="signature", present=False)]
        if not st["structure_valid"]:
            why = "; ".join(p["message"] for p in st["problems"][:3])
            return "malformed", short(sbom["signature_raw"]), [
                _inst(rid, "malformed", "/signature", "the signature object does not have the structure of a JSON "
                      f"Signature Format signature: {why}", observed=sbom["signature_raw"], present=True, valid=False)]
        return "pass", "present, structure valid; not verified cryptographically", []
    if f == "format_name":
        return "pass", sbom["format"], []
    if f == "format_version":
        return "pass", sbom["spec_version"], []
    if f == "generation_context":
        named = [x for x in sbom["lifecycle_entries"] if x["value"]]
        if named:
            return "pass", ", ".join(x["value"] for x in named), []
        if sbom["format"] == "SPDX":
            words = ", ".join(SPDX_PHASES)
            inst = [_inst(rid, "missing", x["pointer"], "the creator comment names no generation phase (SPDX "
                          f"2.3.1 Annex L.2.2: one of {words})", expected="one of " + words, observed=x["raw"],
                          present=True, valid=False) for x in sbom["lifecycle_entries"]]
            return "missing", "", inst or [_inst(rid, "missing", sbom["lifecycle_parent"], "there is no creator "
                                                 "comment, so no generation phase is stated", expected="comment",
                                                 present=False)]
        inst = [_inst(rid, "missing", x["pointer"], "the lifecycle entry names no phase", expected="phase",
                      present=True, valid=False) for x in sbom["lifecycle_entries"]]
        return "missing", "", inst or [_inst(rid, "missing", sbom["lifecycle_parent"], "no lifecycle phase is stated",
                                             expected="lifecycles", present=False)]
    if f == "timestamp":
        if not sbom["timestamp_present"]:
            return "missing", "", [_inst(rid, "missing", sbom["timestamp_parent"], "no timestamp is given",
                                         expected=sbom["timestamp_pointer"].rsplit("/", 1)[1], present=False)]
        problem = timestamp_problem(sbom["timestamp_raw"], sbom["format"])
        if problem:
            return "malformed", short(sbom["timestamp_raw"]), [
                _inst(rid, "malformed", sbom["timestamp_pointer"], problem, observed=sbom["timestamp_raw"],
                      present=True, valid=False)]
        return "pass", sbom["timestamp"], []
    if f == "tool_name":
        named = [t for t in sbom["tools"] if t["name"]]
        if named:
            return "pass", ", ".join(t["name"] for t in named), []
        inst = [_inst(rid, "missing", t["pointer"], "the tool entry has no name", expected="name", present=True,
                      valid=False) for t in sbom["tools"]]
        return "missing", "", inst or [_inst(rid, "missing", sbom["tools_parent"], "no tool is named",
                                             expected="tools" if cdx else "creators (Tool:)", present=False)]
    if f == "tool_version":
        if not sbom["tools"]:
            return "missing", "", [_inst(rid, "missing", sbom["tools_parent"], "no tool is named, so there is no "
                                         "tool version", expected="tools" if cdx else "creators (Tool:)",
                                         present=False)]
        lacking = [t for t in sbom["tools"] if not t["version"]]
        if lacking:
            return "missing", "no version for: " + ", ".join(t["name"] or "(unnamed)" for t in lacking), [
                _inst(rid, "missing", t["pointer"], f"tool {t['name'] or '(unnamed)'} has no version",
                      expected="version" if cdx else "the -version part of 'Tool: name-version'", present=False)
                for t in lacking]
        return "pass", ", ".join(t["version"] for t in sbom["tools"]), []
    if f == "sbom_version":
        v = sbom["sbom_version"]
        if not sbom["sbom_version_present"]:
            return "missing", "", [_inst(rid, "missing", "", "the document carries no version of itself",
                                         expected="version", present=False)]
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            return "malformed", short(v), [_inst(rid, "malformed", "/version", "the BOM version is not an integer "
                                                 "of 1 or more", observed=v, present=True, valid=False)]
        return "pass", str(v), []
    raise KeyError(f)


# ---------------------------------------------------------------- relationships
def relationship_index(sbom: dict) -> dict:
    """What the document declares about each component's inclusion relationships.

    Returns {component pointer: {"in": n, "none": bool, "noassertion": bool}}:
    `in` counts depends-on and contains statements the component takes part in; `none` says the
    document states it has no dependencies; `noassertion` says a statement leaves its target open.
    Only what is declared is looked at.
    """
    if "relationship_index" in sbom:
        return sbom["relationship_index"]
    comps = all_components(sbom)
    by_ref: dict[str, list] = {}
    for c in comps:
        if c["ref"] is not None:
            by_ref.setdefault(c["ref"], []).append(c["pointer"])
    idx = {c["pointer"]: {"in": 0, "none": False, "noassertion": False} for c in comps}

    def touch(ref, key, what):
        for p in ([key] if key else by_ref.get(ref, [])):
            if p in idx:
                if what == "in":
                    idx[p]["in"] += 1
                else:
                    idx[p][what] = True

    for e in sbom["edges"]:
        if e["category"] not in INCLUSION:
            continue
        if e["special"] == "NONE":                       # "A DEPENDS_ON NONE": A has none
            touch(e.get("subject"), None, "none")
        elif e["special"] == "NOASSERTION":
            touch(e.get("subject"), None, "noassertion")
        else:
            touch(e["from"], e["from_key"], "in")
            touch(e["to"], e["to_key"], "in")
    for g in sbom["graph_entries"]:                      # CycloneDX: an entry with no dependsOn states "none"
        if g["ref"] is not None and not g["depends_on"]:
            touch(g["ref"], None, "none")
    sbom["relationship_index"] = idx
    return idx


# ---------------------------------------------------------------- component fields
def _hex(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]+", value or ""))


def _comp_field(sbom: dict, c: dict, f: str, rid: str) -> tuple[str, dict | None]:
    """(status, instance). status: pass | missing | malformed | unspecified."""
    who, at = label(c), c["pointer"]
    cdx = sbom["format"] == "CycloneDX"

    def miss(reason, expected, ptr=at, observed=None, present=False):
        return "missing", _inst(rid, "missing", ptr, reason, expected=expected, observed=observed, component=who,
                                present=present, valid=False if present else None)

    if f == "name":
        if c["name"]:
            return "pass", None
        if c["name_present"]:
            return miss("the name is empty" if isinstance(c["name_raw"], str) else "the name is not a string",
                        "name", at + "/name", c["name_raw"], True)
        return miss("the component has no name", "name")
    if f == "version":
        key = "version" if cdx else "versionInfo"
        if c["version"]:
            return "pass", None
        if c["version_special"]:
            return "unspecified", _inst(rid, "unspecified", at + "/" + key, f"{c['version_special']} is not a "
                                        "defined value of versionInfo (SPDX 2.3 clause 7.3); it is read as: no "
                                        "version is asserted", observed=c["version_raw"], component=who,
                                        present=True, valid=None)
        if c["version_present"]:
            return miss("the version is empty" if isinstance(c["version_raw"], str) else
                        "the version is not a string", key, at + "/" + key, c["version_raw"], True)
        return miss("the component has no version", key)
    if f in ("supplier", "producer"):
        wanted = ROLE_FIELDS[f][sbom["format"]]
        roles = c["roles"]
        for key in wanted:
            if key in roles and roles[key]["name"]:
                return "pass", None
        for key in wanted:
            r = roles.get(key)
            if r and r.get("special"):
                return "unspecified", _inst(rid, "unspecified", r["pointer"], f"{key} is {r['special']}: the "
                                            "document makes no assertion about this party", observed=r["raw"],
                                            component=who, present=True, valid=None)
        for key in wanted:
            r = roles.get(key)
            if r is not None:
                if not cdx and not r.get("well_formed", True):
                    return "malformed", _inst(rid, "malformed", r["pointer"], f"{key} is not of the form "
                                              "'Person: name (email)' or 'Organization: name' (SPDX 2.3 clause "
                                              f"{'7.5' if key == 'supplier' else '7.6'})", observed=r["raw"],
                                              component=who, present=True, valid=False)
                return miss(f"{key} is present but names nobody", key + (".name" if cdx else ""), r["pointer"],
                            r["raw"], True)
        other = sorted(k for k, v in roles.items() if k not in wanted and v.get("name"))
        note = (f"; {', '.join(other)} is given, but that is a different role and is not read as "
                f"{'the supplier' if f == 'supplier' else 'the producer'}") if other else ""
        return miss(f"{' / '.join(wanted)} is not given{note}", " or ".join(wanted))
    if f == "identifiers":
        given = [i for i in c["ids"] if i["value"]]
        # A package URL that does not parse, or a CPE whose format is invalid, identifies nothing and cannot
        # be looked up. One usable identifier is enough. (SWID, SWHID and OmniBOR identifiers are checked for
        # presence only.)
        problems = [(i, _identifier_problem(i)) for i in given]
        if any(why is None for _, why in problems):
            return "pass", None
        if given:
            first, why = problems[0]
            rest = ("the component has no other identifier" if len(given) == 1
                    else f"none of the component's {len(given)} identifiers is usable")
            if first["kind"] == "cpe":
                reason = f"CPE format invalid: {why}; {rest}"
                expected = "a CPE 2.3 formatted string (cpe:2.3:...) or a CPE 2.2 URI (cpe:/...)"
            else:
                reason = ("the only identifier is a package URL that does not parse" if len(given) == 1
                          else f"the package URL does not parse; {rest}")
                expected = ""
            return "malformed", _inst(rid, "malformed", first["pointer"], reason, expected=expected,
                                      observed=first["value"], component=who, present=True, valid=False)
        if c["ids"]:
            return miss(f"the {c['ids'][0]['kind']} identifier is empty", c["ids"][0]["kind"],
                        c["ids"][0]["pointer"], "", True)
        return miss("no purl, CPE, SWID, SWHID or OmniBOR identifier", "purl / cpe / swid / swhid / omniborId"
                    if cdx else "externalRefs (purl, cpe, swh, gitoid)")
    if f == "hash_value":
        key = "content" if cdx else "checksumValue"
        if not c["hashes"]:
            return miss("the component has no hash", "hashes" if cdx else "checksums")
        for h in c["hashes"]:
            if not h["value"]:
                return miss("the hash has no value", key, h["pointer"], None, h["value_present"])
            if not _hex(h["value"]):
                return "malformed", _inst(rid, "malformed", h["pointer"] + "/" + key, "the hash value is not "
                                          "hexadecimal", observed=h["value"], component=who, present=True,
                                          valid=False)
            want = HASH_HEX_LEN.get((h["alg"] or "").upper())
            if want and len(h["value"]) != want:
                return "malformed", _inst(rid, "malformed", h["pointer"] + "/" + key, f"a {h['alg']} digest has "
                                          f"{want} hexadecimal characters, this value has {len(h['value'])}",
                                          observed=h["value"], component=who, present=True, valid=False)
        return "pass", None
    if f == "hash_algorithm":
        if not c["hashes"]:
            return miss("the component has no hash, so no algorithm is named", "hashes" if cdx else "checksums")
        for h in c["hashes"]:
            if not h["alg"]:
                return miss("the hash names no algorithm", "alg" if cdx else "algorithm", h["pointer"], None,
                            h["alg_present"])
        return "pass", None
    if f == "license":
        if any(lic["value"] for lic in c["licenses"]):
            return "pass", None
        if any(lic["special"] == "NONE" and lic["kind"] == "licenseConcluded" for lic in c["licenses"]):
            return "pass", None           # SPDX 7.13: the author concludes that there is no license. A statement.
        for lic in c["licenses"]:
            if lic["special"] == "NONE":
                # SPDX 7.15: the package itself carries no license information. That describes the package;
                # the author's own conclusion is NOASSERTION or absent, so no license is stated.
                return "unspecified", _inst(rid, "unspecified", lic["pointer"], "licenseDeclared is NONE (the "
                                            "package carries no license information) and the author concludes "
                                            "nothing in licenseConcluded: no license is stated",
                                            observed="NONE", component=who, present=True, valid=None)
        for lic in c["licenses"]:
            if lic["special"]:
                return "unspecified", _inst(rid, "unspecified", lic["pointer"], f"{lic['kind']} is "
                                            f"{lic['special']}: the document makes no assertion, which does not "
                                            "say whether the license is unknown or withheld",
                                            observed=lic["special"], component=who, present=True, valid=None)
        if c["licenses"]:
            return miss("the license entry is empty", "license", c["licenses"][0]["pointer"], "", True)
        return miss("no license is stated", "licenses" if cdx else "licenseConcluded / licenseDeclared")
    if f == "dependency_relationship":
        st = relationship_index(sbom)[c["pointer"]]
        if st["in"] or st["none"]:
            return "pass", None
        if st["noassertion"]:
            return "unspecified", _inst(rid, "unspecified", at, "the only relationship of this component has the "
                                        "target NOASSERTION", component=who, present=True, valid=None)
        if c["ref"] is None:
            return miss(f"the component declares no {c['ref_field']}, so no relationship can refer to it",
                        c["ref_field"])
        return miss("no depends-on or contains relationship is declared for this component, and it is not "
                    "declared to have none", "dependencies[] entry" if cdx else "relationships[] entry")
    if f == "other_relationships":
        if c.get("other_relationships"):
            return "pass", None
        return miss("no derivation relationship is recorded", "pedigree" if cdx else "relationships[] entry")
    raise KeyError(f)


def _field_row(sbom: dict, f: str, name: str, rid: str, minimum: int) -> dict:
    scope = FIELDS[f][0]
    # The component the SBOM describes is a component as well: both standards ask for the data fields of
    # every component, and the described one is the first of them.
    comps = all_components(sbom)
    row = {"field": f, "label": name, "rule": rid, "minimum": minimum, "scope": scope,
           "where": FIELDS[f][1 if sbom["format"] == "CycloneDX" else 2]}
    if scope == "document":
        status, value, instances = _doc_field(sbom, f, rid)
        row.update(status=status, value=str(value)[:200], origin=DOC_FIELD_ORIGIN.get(f, ""),
                   present=status in ("pass", "malformed"), valid=status == "pass" if status in ("pass", "malformed") else None,
                   result={"pass": "present", "not_expressible": "not expressible"}.get(status, status),
                   detail=str(value)[:200], instances=instances, instance_count=len(instances))
        return row
    counts = {"pass": 0, "missing": 0, "malformed": 0, "unspecified": 0}
    if not comps:
        # Neither a described component nor a listed one: there is nothing to judge. This is asked before
        # expressibility, because a field that no component could carry is still not judged on any.
        row.update(total=0, **counts, examples=[], result="no components", detail="0 of 0 components",
                   instances=[], instance_count=0)
        return row
    if not sbom["expressible"].get(f, True):
        # The declared format version has no element for this field on any component.
        why = f"{sbom['format']} {sbom['spec_version']} has no element for this field"
        row.update(total=len(comps), **counts, examples=[], result="not expressible", detail=why,
                   instances=[_inst(rid, "not_expressible", "", why, present=False)], instance_count=1)
        return row
    instances, examples = [], []
    for c in comps:
        status, inst = _comp_field(sbom, c, f, rid)
        counts[status] += 1
        if inst:
            instances.append(inst)              # all of them: report.json holds every instance
            if len(examples) < 3:
                examples.append(label(c))
    # The described component is judged like any other, also when it is the only one (Q-ROOT-ONLY says
    # that it is the only one). A single component is present, malformed, unspecified or missing, never
    # partial.
    n = len(comps)
    if counts["pass"] == n:
        result = "present"
    elif counts["pass"]:
        result = "partial"
    elif counts["malformed"] == n:
        result = "malformed"
    elif counts["unspecified"] == n:
        result = "unspecified"
    else:
        result = "missing"
    parts = [f"{counts['pass']} of {n} components"]
    if counts["malformed"]:
        parts.append(f"{counts['malformed']} malformed")
    if counts["unspecified"]:
        parts.append(f"{counts['unspecified']} NOASSERTION")
    row.update(total=n, **counts, examples=examples, result=result, detail="; ".join(parts), instances=instances,
               instance_count=n - counts["pass"])
    return row


def check_profile(sbom: dict, profile: str) -> dict:
    """Check an SBOM against the data fields one standard names.

    `rows` holds the standard's minimum elements (minimum = 1). `other_fields` holds the data fields
    the standard names without making them minimum elements (minimum = 0). Both use the standard's
    own order and wording. Only `rows` count towards the summary and the findings.

    result: present | partial | missing | malformed | unspecified | not expressible | no components
    """
    spec = PROFILES[profile]
    rows = [_field_row(sbom, f, name, rid, 1) for f, name, rid in spec["fields"]]
    others = [_field_row(sbom, f, name, rid, 0) for f, name, rid in spec["other_fields"]]
    by = lambda *res: [r["label"] for r in rows if r["result"] in res]
    summary = {"required": len(rows), "present": len(by("present")), "missing": by("missing"),
               "partial": by("partial"), "malformed": by("malformed"), "unspecified": by("unspecified"),
               "not_expressible": by("not expressible"), "no_components": by("no components")}
    return {"profile": profile, "title": spec["title"], "short_title": spec["short_title"], "rows": rows,
            "other_fields": others, "summary": summary,
            "document": [r for r in rows if r["scope"] == "document"],
            "component": [r for r in rows if r["scope"] == "component"]}


# ---------------------------------------------------------------- format constraints and consistency
DEPENDENCY_TARGETS = ("component", "service")       # what a CycloneDX dependency may reference
TYPE_WORDS = {"organizationalEntity": "organization", "organizationalContact": "contact",
              "licenseChoice": "license expression", "annotations": "annotation", "compositions": "composition",
              "vulnerability": "vulnerability", "license": "license", "service": "service", "component": "component"}


def _a(noun: str) -> str:
    return ("an " if noun[:1] in "aeiou" else "a ") + noun


def _at(doc, ptr: str):
    """The value a JSON Pointer names."""
    node = doc
    for part in ptr.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


def _same_object(doc, places: list) -> bool:
    """True when the places hold one element written more than once: objects of the same type, identical
    in every field, at most one of them an entry of the inventory. Two entries of the inventory with one
    reference are two entries, identical or not."""
    if len({p["type"] for p in places}) != 1 or sum(bool(p["listed"]) for p in places) > 1:
        return False
    first = _at(doc, places[0]["pointer"])
    return all(_at(doc, p["pointer"]) == first for p in places[1:])


ROOT_ONLY_MESSAGE = "Only the root component is listed in the component inventory."


def _issue(rule_id: str, message: str, instances: list, examples=None) -> dict:
    kind = {"error": "error", "warning": "suspicious", "note": "info"}[rule(rule_id)["level"]]
    shown = examples if examples is not None else [i.get("component") or i.get("observed") or i["pointer"]
                                                   for i in instances]
    return {"rule": rule_id, "kind": kind, "message": message, "count": len(instances),
            "examples": [str(x) for x in shown[:5]], "instances": instances}


# CPE names, checked for syntax only and without the CPE dictionary. The two patterns are those of
# NIST's CPE naming schema as SPDX 2.3.1 Annex F.2.1 (cpe22Type) and F.2.2 (cpe23Type) give them.
_CPE_VALUE = r"""(?:(?:\?*|\*?)(?:[a-zA-Z0-9\-._]|\\[\\*?!"#$%&'()+,/:;<=>@\[\]^`{|}~])+(?:\?*|\*?)|[*\-])"""
_CPE_LANGUAGE = r"(?:[a-zA-Z]{2,3}(?:-(?:[a-zA-Z]{2}|[0-9]{3}))?|[*\-])"
_CPE23 = re.compile(r"cpe:2\.3:[aho*\-](?::%s){5}:%s(?::%s){4}" % (_CPE_VALUE, _CPE_LANGUAGE, _CPE_VALUE))
_CPE22 = re.compile(r"[c][pP][eE]:/[AHOaho]?(?::[A-Za-z0-9._\-~%]*){0,6}")
_CPE23_NAMES = ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition",
                "target_sw", "target_hw", "other")
_CPE22_NAMES = ("part", "vendor", "product", "version", "update", "edition", "language")


def cpe_problem(value: str, ref_type: str = "") -> str | None:
    """None when `value` is a well-formed CPE name, else what is wrong with it.

    CycloneDX `cpe` takes either binding. An SPDX reference says which one it holds: `cpe23Type` is a
    CPE 2.3 formatted string, `cpe22Type` a CPE 2.2 URI."""
    wants = {"cpe23type": "2.3", "cpe22type": "2.2"}.get(ref_type.lower())
    if value.startswith("cpe:2.3:"):
        if wants == "2.2":
            return "the reference type is cpe22Type and the value is a CPE 2.3 formatted string"
        if _CPE23.fullmatch(value):
            return None
        parts = re.split(r"(?<!\\):", value[len("cpe:2.3:"):])
        if len(parts) != 11:
            return (f"a CPE 2.3 formatted string has 11 components after cpe:2.3: (part, vendor, product, version "
                    f"and 7 more), this one has {len(parts)}")
        if not re.fullmatch(r"[aho*\-]", parts[0]):
            return f"the part is {parts[0]!r}; it is a (application), o (operating system), h (hardware), * or -"
        for name, part in zip(_CPE23_NAMES[1:], parts[1:]):
            if not re.fullmatch(_CPE_LANGUAGE if name == "language" else _CPE_VALUE, part):
                return (f"the {name} component {part!r} is not valid" +
                        (": it is empty; an unspecified component is written *" if part == "" else
                         ": it is a language tag such as en or en-us, * or -" if name == "language" else
                         ": letters, digits, - . _ stand as they are, other characters are escaped with a "
                         "backslash, and * or ? only start or end a value"))
        return "it does not match the CPE 2.3 formatted string syntax"
    if re.match(r"[c][pP][eE]:/", value):
        if wants == "2.3":
            return "the reference type is cpe23Type and the value is a CPE 2.2 URI"
        if _CPE22.fullmatch(value):
            return None
        parts = value[5:].split(":")
        if len(parts) > 7:
            return f"a CPE 2.2 URI has at most 7 components after cpe:/ (part to language), this one has {len(parts)}"
        if not re.fullmatch(r"[AHOaho]?", parts[0]):
            return f"the part is {parts[0]!r}; it is a (application), o (operating system) or h (hardware)"
        for name, part in zip(_CPE22_NAMES[1:], parts[1:]):
            if not re.fullmatch(r"[A-Za-z0-9._\-~%]*", part):
                return (f"the {name} component {part!r} is not valid: letters, digits, - . _ ~ stand as they are, "
                        "other characters are percent-encoded")
        return "it does not match the CPE 2.2 URI syntax"
    return "it is neither a CPE 2.3 formatted string (cpe:2.3:...) nor a CPE 2.2 URI (cpe:/...)"


def _identifier_problem(i: dict) -> str | None:
    """None when the identifier can be used as a look-up key; else why it cannot."""
    if i["kind"] == "purl":
        return None if _parse_purl(i["value"]) else "the package URL does not parse"
    if i["kind"] == "cpe":
        return cpe_problem(i["value"], i.get("ref_type", ""))
    return None


def _parse_purl(purl: str):
    """{"type", "name", "version"} or None when the package URL does not parse."""
    try:
        from packageurl import PackageURL
        p = PackageURL.from_string(purl)
        return {"type": p.type, "name": p.name, "version": p.version or ""}
    except ImportError:                                   # the library is a dependency; this is a safety net
        m = re.match(r"^pkg:([A-Za-z0-9.+-]+)/([^@?#]+)(?:@([^?#]+))?", purl)
        if not m:
            return None
        path = [unquote(p) for p in m.group(2).split("/") if p]
        return {"type": m.group(1).lower(), "name": path[-1] if path else "",
                "version": unquote(m.group(3)) if m.group(3) else ""}
    except ValueError:
        return None


def check_format(sbom: dict) -> list[dict]:
    """Violations of the declared format itself: its schema, and its timestamp form."""
    out = []
    # The value of the timestamp is judged here, with RFC 3339's own rules. The schema keyword
    # `format: date-time` on the same value is left out below: the JSON Schema format checker rejects the
    # leap second that RFC 3339 allows.
    if sbom["timestamp_present"]:
        problem = timestamp_problem(sbom["timestamp_raw"], sbom["format"])
        if problem:
            out.append(_issue("FMT-TIMESTAMP", "the timestamp is not a valid date and time in the form the format "
                              "requires", [_inst("FMT-TIMESTAMP", "violation", sbom["timestamp_pointer"], problem,
                                                 observed=sbom["timestamp_raw"], present=True, valid=False)]))
    instances = []
    seen = set()
    for e in schema_errors(sbom):
        if e["pointer"] == sbom["timestamp_pointer"] and e["keyword"] == "format":
            continue
        seen.add(e["pointer"])
        value = _value_at(sbom["doc"], e["pointer"])
        instances.append(_inst("FMT-SCHEMA", "violation", e["pointer"], f"{e['message']} (schema keyword: "
                               f"{e['keyword']})", observed=value if e["keyword"] != "required" else None,
                               expected=_required_name(e) if e["keyword"] == "required" else None,
                               present=e["keyword"] != "required", valid=False))
    for p in sbom["type_problems"]:                       # values the loader could not use and did not drop
        if p["pointer"] not in seen:
            instances.append(_inst("FMT-SCHEMA", "violation", p["pointer"], f"expected {p['expected']}, found "
                                   f"{p['observed_type']}; the value was not used", observed=p["observed"],
                                   present=True, valid=False))
    if instances:
        instances.sort(key=lambda i: i["pointer"])
        out.append(_issue("FMT-SCHEMA", f"the document does not conform to {sbom['format']} "
                          f"{sbom['spec_version']}", instances, [f"{i['pointer'] or '/'}: {i['reason']}"[:160]
                                                                  for i in instances]))
    return out


def _required_name(err: dict) -> str | None:
    m = re.match(r"^'([^']+)' is a required property", err["message"])
    return m.group(1) if m else None


def _value_at(doc, ptr: str):
    cur = doc
    for part in [p.replace("~1", "/").replace("~0", "~") for p in ptr.split("/")[1:]]:
        try:
            cur = cur[int(part)] if isinstance(cur, list) else cur[part]
        except (KeyError, IndexError, ValueError, TypeError):
            return None
    return cur


def check_consistency(sbom: dict) -> list[dict]:
    """Issues that need nothing but the document itself.

    kind: error (the document contradicts itself or its format), suspicious (probably wrong),
    info (worth knowing, not wrong by itself). Each issue lists its instances.
    """
    out = []
    # Every check below runs over all components: the listed ones, the described one (metadata.component;
    # in SPDX it is one of the packages) and the components nested in it. The single exception is
    # Q-FILE-LEVEL, which is about entries of the inventory and leaves the described component out.
    everything = all_components(sbom)
    described = sbom.get("root")
    cdx = sbom["format"] == "CycloneDX"

    # --- the reference registry: every reference the document declares, with the place and the type of
    # the declaring object. Two different questions are asked of it, and they are kept apart:
    #   uniqueness  - does more than one object declare this reference? Asked of every declaration.
    #   resolution  - does a reference used in a relationship name an object that relationship may
    #                 reference? Asked per relationship, with that relationship's own target types.
    # A component without a reference is in neither: a place in the document is not a reference.
    registry: dict[str, list] = {}
    for c in everything:
        if c["ref"] is not None:
            registry.setdefault(c["ref"], []).append({"pointer": c["pointer"], "type": "component" if cdx else "package",
                                                      "what": label(c), "listed": True})
    for e in sbom["other_elements"]:
        # `listed`: an entry of the inventory the document gives - a component under components or
        # metadata.component (above), a service under services, at any depth.
        registry.setdefault(e["ref"], []).append({
            "pointer": e["pointer"], "type": e["kind"], "what": TYPE_WORDS.get(e["kind"], e["kind"]),
            "listed": e["kind"] == "service" and re.fullmatch(r"(/services/\d+)+", e["pointer"]) is not None})
    key = "bom-ref" if cdx else "SPDXID"
    dup, restated = [], []
    for ref, places in sorted(registry.items()):
        if len(places) < 2:
            continue
        where = ", ".join(x["pointer"] or "/" for x in places)
        if cdx and _same_object(sbom["doc"], places):
            for p in places:
                restated.append(_inst("C-RESTATED-REF", "violation", p["pointer"] + "/" + key,
                                      f"the same {p['what'] if p['type'] != 'component' else 'component'} is written "
                                      f"at {len(places)} places with this reference: {where}", observed=ref,
                                      component=p["what"], present=True, valid=False))
        else:
            for p in places:
                dup.append(_inst("C-DUP-REF", "violation", p["pointer"] + "/" + key,
                                 f"{len(places)} elements declare this reference: {where}", observed=ref,
                                 component=p["what"], present=True, valid=False))
    if dup:
        out.append(_issue("C-DUP-REF", "elements declare the same reference more than once", dup,
                          sorted({i["observed"] for i in dup})))
    if restated:
        out.append(_issue("C-RESTATED-REF", "one element is written at several places with the same reference",
                          restated, sorted({i["observed"] for i in restated})))

    # --- references used in relationships
    dangling = []

    def check_ref(ref, ptr, role, targets=None):
        """`targets`: the object types this relationship may reference; None: any element of the document."""
        if ref is None:
            return
        places = registry.get(ref, [])
        if any(targets is None or p["type"] in targets for p in places):
            return
        if places:
            wrong = places[0]
            dangling.append(_inst("C-DANGLING-DEP", "violation", ptr, f"the reference is declared by "
                                  f"{_a(wrong['what'])} at {wrong['pointer']}; a {role} must be "
                                  f"{' or '.join(_a(TYPE_WORDS.get(t, t)) for t in targets)}", observed=ref,
                                  present=True, valid=False))
            return
        if not cdx and ref in ("NONE", "NOASSERTION"):
            dangling.append(_inst("C-DANGLING-DEP", "violation", ptr, f"{ref} is allowed for the related element "
                                  f"only (SPDX 2.3 clause 11.1), not as the {role}", observed=ref, present=True,
                                  valid=False))
            return
        if not cdx and ref.startswith("DocumentRef-") and ":" in ref:
            if ref.split(":", 1)[0] in sbom["external_documents"]:
                return                                    # an element of a declared external document
            dangling.append(_inst("C-DANGLING-DEP", "violation", ptr, "the reference points into an external "
                                  "document that externalDocumentRefs does not declare", observed=ref,
                                  present=True, valid=False))
            return
        dangling.append(_inst("C-DANGLING-DEP", "violation", ptr, f"no element of the document declares this "
                              f"reference, used as the {role}", observed=ref, present=True, valid=False))

    if cdx:
        # CycloneDX: dependencies[].ref, dependsOn and provides reference "a component or service by the
        # bom-ref attribute". A license, an organization or a vulnerability with that bom-ref is not one.
        for g in sbom["graph_entries"]:
            check_ref(g["ref"], g["pointer"] + "/ref", "ref of a dependency entry", DEPENDENCY_TARGETS)
        for e in sbom["edges"]:
            if e["raw_type"] in ("dependsOn", "provides"):
                check_ref(e["to"], e["pointer"], f"{e['raw_type']} target", DEPENDENCY_TARGETS)
    else:
        for e in sbom["edges"]:
            check_ref(e["subject"], e["pointer"] + "/spdxElementId", "spdxElementId")
            if not e["special"]:                          # NONE / NOASSERTION: a statement, not a reference
                check_ref(e["object"], e["pointer"] + "/relatedSpdxElement", "relatedSpdxElement")
    if dangling:
        out.append(_issue("C-DANGLING-DEP", "relationships hold references that resolve to no element they may "
                          "reference", dangling, sorted({i["observed"] for i in dangling})))

    # --- hashes and package URLs
    bad_hash, bad_purl, mismatch = [], [], []
    for c in everything:
        for h in c["hashes"]:
            want = HASH_HEX_LEN.get(h["alg"].upper())
            if want and h["value"] and len(h["value"]) != want:
                bad_hash.append(_inst("C-HASH-LENGTH", "violation", h["pointer"], f"{h['alg']} digests have {want} "
                                      f"hexadecimal characters, this value has {len(h['value'])}",
                                      observed=h["value"], component=label(c), present=True, valid=False))
        for i in c["ids"]:
            if i["kind"] != "purl" or not i["value"]:
                continue
            p = _parse_purl(i["value"])
            if p is None:
                bad_purl.append(_inst("C-PURL-SYNTAX", "violation", i["pointer"], "the package URL does not parse",
                                      observed=i["value"], component=label(c), present=True, valid=False))
            elif p["version"] and c["version"] and p["version"] != c["version"]:
                mismatch.append(_inst("C-PURL-VERSION", "observation", i["pointer"], f"the component version is "
                                      f"{c['version']!r}, the package URL says {p['version']!r}",
                                      observed=i["value"], component=label(c), present=True))
    if bad_hash:
        out.append(_issue("C-HASH-LENGTH", "hash value length does not match its algorithm", bad_hash))
    if bad_purl:
        out.append(_issue("C-PURL-SYNTAX", "package URL cannot be parsed", bad_purl,
                          [i["observed"] for i in bad_purl]))
    if mismatch:
        out.append(_issue("C-PURL-VERSION", "component version differs from the version in its package URL",
                          mismatch, [f"{i['component']}: {i['reason']}" for i in mismatch]))

    # --- observations
    idx = relationship_index(sbom)
    if any(e["category"] in INCLUSION for e in sbom["edges"]) or sbom["graph_entries"]:
        orphans = [_inst("Q-NOT-IN-GRAPH", "observation", c["pointer"], "takes part in no declared depends-on or "
                         "contains relationship", component=label(c)) for c in everything
                   if not (idx[c["pointer"]]["in"] or idx[c["pointer"]]["none"] or idx[c["pointer"]]["noassertion"])]
        if orphans:
            out.append(_issue("Q-NOT-IN-GRAPH", "components that take no part in the dependency graph", orphans))
    if described is not None and len(everything) == 1:
        # The parsed document names a described component and lists nothing else, nested components
        # included. Whether the software has dependencies cannot be seen from the document.
        out.append(_issue("Q-ROOT-ONLY", ROOT_ONLY_MESSAGE,
                          [_inst("Q-ROOT-ONLY", "observation", described["pointer"], "no other component is listed",
                                 component=label(described))]))
    files = [_inst("Q-FILE-LEVEL", "observation", c["pointer"], "recorded with type file", component=label(c))
             for c in everything if c["type"] == "file" and c is not described]
    if files:
        out.append(_issue("Q-FILE-LEVEL", "file-level entries listed as components", files))
    # Cryptographic assets (CBOM) and models or datasets (AI-BOM) are read as ordinary components.
    special = [_inst("Q-UNCHECKED-TYPE", "observation", c["pointer"], f"type {c['type']}", component=label(c))
               for c in everything if c["type"] in UNCHECKED_TYPES]
    if special:
        out.append(_issue("Q-UNCHECKED-TYPE",
                          "cryptographic-asset, machine-learning-model or data components: only the fields above "
                          "were checked; their cryptographic or model properties were not (CBOM and AI-BOM checks "
                          "are not implemented)", special))
    os_types = {"deb", "rpm", "apk", "alpm"}
    host = [_inst("Q-HOST-PACKAGE", "observation", c["pointer"], "operating-system package type or a path under "
                  "a system directory", observed=c["purl"] or (c["locations"] or [""])[0], component=label(c))
            for c in everything if purl_type(c["purl"]) in os_types
            or any(str(loc).startswith(("/usr/", "/var/lib/", "/opt/", "/lib/")) for loc in c["locations"])]
    if host and is_pre_build(sbom) is not False:
        out.append(_issue("Q-HOST-PACKAGE",
                          "operating-system packages or host paths in an SBOM of a source tree; they may describe "
                          "the scanning machine rather than the project", host, [i["component"] for i in host]))
    # Some generators fill in their own vendor's name as the author by default. What can be seen in the
    # document is that the recorded author equals that name, and the finding says no more than that.
    tool_names = " ".join(t["name"].lower() for t in sbom["tools"])
    for tool, vendor in VENDOR_DEFAULT_AUTHOR.items():
        if tool in tool_names and [a.lower() for a in sbom["authors"]] == [vendor.lower()]:
            entry = next(a for a in sbom["author_entries"] if a["name"])
            out.append(_issue("Q-DEFAULT-AUTHOR", "The recorded SBOM author matches the generator's default "
                              f"organization name ({sbom['authors'][0]}).",
                              [_inst("Q-DEFAULT-AUTHOR", "observation", entry["pointer"], f"{tool} writes this "
                                     "name by itself", observed=entry["name"])], [entry["name"]]))
    return out
