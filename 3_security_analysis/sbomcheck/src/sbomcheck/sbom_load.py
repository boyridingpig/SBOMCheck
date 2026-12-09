"""Load CycloneDX JSON (1.4-1.7) and SPDX 2.3 JSON into one model that keeps what the document said.

The model does not merge or invent anything:

* every value keeps the role it had in the document (supplier is not manufacturer is not publisher)
  and the JSON Pointer (RFC 6901) of the place it was read from;
* `ref` is the reference the document declared (`bom-ref`, `SPDXID`) or None. A component without a
  declared reference is located by its pointer; that pointer is never offered as a reference;
* relationships keep their type and direction. "depends on", "provides", "contains", "is a build
  tool of" are different statements;
* SPDX `NONE` and `NOASSERTION` are kept as what they are, per field, and are never turned into an
  element identifier or into an empty value;
* a value of the wrong JSON type is neither used nor dropped silently: it is recorded in
  `type_problems` with its pointer.

Only the format versions in SUPPORTED are read. Another version is refused, because its fields would
otherwise be interpreted with a mapping that was not written for it.
"""
from __future__ import annotations

import json
import os
import re

SUPPORTED = {"CycloneDX": ("1.4", "1.5", "1.6", "1.7"), "SPDX": ("2.3",)}

LOCATION_PROP = re.compile(r"(^syft:location:\d+:path$|^SrcFile$|FilePath$|^cdx:.*:path$)", re.I)
SPDX_NOASSERTION, SPDX_NONE = "NOASSERTION", "NONE"
SPDX_SPECIAL = (SPDX_NOASSERTION, SPDX_NONE)

# SPDX 2.3 clause 11.1 relationship types: (category, direction, scope).
# direction "fwd": spdxElementId is the dependent / the container; "rev": relatedSpdxElement is.
SPDX_RELATIONSHIPS = {
    "DEPENDS_ON": ("dependency", "fwd", None), "DEPENDENCY_OF": ("dependency", "rev", None),
    "RUNTIME_DEPENDENCY_OF": ("dependency", "rev", "runtime"),
    "BUILD_DEPENDENCY_OF": ("dependency", "rev", "build"), "DEV_DEPENDENCY_OF": ("dependency", "rev", "dev"),
    "TEST_DEPENDENCY_OF": ("dependency", "rev", "test"),
    "OPTIONAL_DEPENDENCY_OF": ("dependency", "rev", "optional"),
    "PROVIDED_DEPENDENCY_OF": ("dependency", "rev", "provided"),
    "HAS_PREREQUISITE": ("dependency", "fwd", None), "PREREQUISITE_FOR": ("dependency", "rev", None),
    "STATIC_LINK": ("dependency", "fwd", "static-link"), "DYNAMIC_LINK": ("dependency", "fwd", "dynamic-link"),
    "CONTAINS": ("containment", "fwd", None), "CONTAINED_BY": ("containment", "rev", None),
    "PACKAGE_OF": ("containment", "rev", None), "OPTIONAL_COMPONENT_OF": ("containment", "rev", "optional"),
    "BUILD_TOOL_OF": ("tooling", "rev", "build"), "DEV_TOOL_OF": ("tooling", "rev", "dev"),
    "TEST_TOOL_OF": ("tooling", "rev", "test"),
    "DESCRIBES": ("description", "fwd", None), "DESCRIBED_BY": ("description", "rev", None),
    "DESCENDANT_OF": ("derivation", "fwd", None), "ANCESTOR_OF": ("derivation", "fwd", None),
    "VARIANT_OF": ("derivation", "fwd", None), "COPY_OF": ("derivation", "fwd", None),
    "PATCH_FOR": ("derivation", "fwd", None), "PATCH_APPLIED": ("derivation", "fwd", None),
    "GENERATED_FROM": ("derivation", "fwd", None), "GENERATES": ("derivation", "fwd", None),
    "EXPANDED_FROM_ARCHIVE": ("derivation", "fwd", None), "DISTRIBUTION_ARTIFACT": ("derivation", "fwd", None),
}
# Relationship categories that state that one component is included in, or needed by, another.
INCLUSION = ("dependency", "containment")
# NTIA 2021 "Other Component Relationships": derivation and descendancy
SPDX_DERIVATION = ("DESCENDANT_OF", "ANCESTOR_OF", "VARIANT_OF", "COPY_OF", "PATCH_FOR", "PATCH_APPLIED")


class SbomError(ValueError):
    pass


def pointer(*parts) -> str:
    """JSON Pointer for a path of keys and indices."""
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in parts)


def _jtype(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    return {str: "string", list: "array", dict: "object"}.get(type(v), type(v).__name__)


def short(v, limit: int = 120):
    """A value as it stands in the document, shortened for a report. Numbers, booleans and null keep their
    JSON type, so that a report shows `1790843400` and `"1790843400"` as the different values they are."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= limit else text[:limit - 1] + "…"


class _Reader:
    """Reads typed values out of the raw document and remembers the ones with a wrong type."""

    def __init__(self):
        self.problems: list[dict] = []

    def get(self, parent, key, kind: str, base: str):
        if not isinstance(parent, dict) or key not in parent:
            return None
        v = parent[key]
        if _jtype(v) == kind or (kind == "number" and _jtype(v) == "integer"):
            return v
        self.problems.append({"pointer": base + pointer(key), "expected": kind, "observed_type": _jtype(v),
                              "observed": short(v)})
        return None

    def items(self, parent, key, kind: str, base: str):
        """(index, element, pointer) for the elements of an array that have the expected type."""
        for i, v in enumerate(self.get(parent, key, "array", base) or []):
            p = base + pointer(key, i)
            if _jtype(v) == kind:
                yield i, v, p
            else:
                self.problems.append({"pointer": p, "expected": kind, "observed_type": _jtype(v), "observed": short(v)})


def _text(v) -> str:
    return v.strip() if isinstance(v, str) else ""


def load(path: str) -> dict:
    try:
        with open(path, encoding="utf8") as fh:
            text = fh.read()
        doc = json.loads(text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise SbomError(f"cannot read SBOM {path}: {e}") from e
    return parse(doc, text, os.path.basename(path))


def parse(doc, text: str | None = None, name: str = "SBOM") -> dict:
    if not isinstance(doc, dict):
        raise SbomError(f"unsupported SBOM: {name} is a JSON {_jtype(doc)}, expected an object")
    if doc.get("bomFormat") == "CycloneDX":
        version = doc.get("specVersion")
        if version not in SUPPORTED["CycloneDX"]:
            raise SbomError(f"unsupported SBOM: CycloneDX specVersion {short(version)!r}; this checker reads "
                            f"CycloneDX {', '.join(SUPPORTED['CycloneDX'])} and applies no mapping to other versions")
        sbom = _cyclonedx(doc, version)
    elif isinstance(doc.get("spdxVersion"), str) and doc["spdxVersion"].startswith("SPDX-"):
        version = doc["spdxVersion"][len("SPDX-"):]
        if version not in SUPPORTED["SPDX"]:
            raise SbomError(f"unsupported SBOM: {doc['spdxVersion']}; this checker reads SPDX "
                            f"{', '.join(SUPPORTED['SPDX'])} JSON and applies no mapping to other versions")
        sbom = _spdx(doc, version)
    elif "@context" in doc or "@graph" in doc:
        raise SbomError("unsupported SBOM: this looks like SPDX 3.x JSON-LD; this checker reads SPDX "
                        f"{', '.join(SUPPORTED['SPDX'])} JSON and does not read SPDX 3.x as if it were 2.x")
    else:
        raise SbomError("unsupported SBOM: expected CycloneDX JSON (bomFormat) or SPDX 2.3 JSON (spdxVersion)")
    sbom["doc"], sbom["text"] = doc, text if text is not None else json.dumps(doc)
    return sbom


# ---------------------------------------------------------------- CycloneDX
def _cdx_party(r: _Reader, parent, key, base: str):
    """An organizationalEntity (supplier, manufacturer): its name with the pointer of the object."""
    obj = r.get(parent, key, "object", base)
    if obj is None:
        return None
    return {"name": _text(r.get(obj, "name", "string", base + pointer(key))), "pointer": base + pointer(key),
            "raw": obj}


def _cdx_component(r: _Reader, c: dict, base: str, parent: str | None) -> dict:
    props = {}
    for _, p, pp in r.items(c, "properties", "object", base):
        n = r.get(p, "name", "string", pp)
        if n is not None:
            props[n] = _text(r.get(p, "value", "string", pp))
    locs = [v for k, v in props.items() if LOCATION_PROP.search(k)]
    ev = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
    for occ in ev.get("occurrences") if isinstance(ev.get("occurrences"), list) else []:
        if isinstance(occ, dict) and occ.get("location"):
            locs.append(str(occ["location"]))
    ident = ev.get("identity")
    for idn in (ident if isinstance(ident, list) else [ident] if isinstance(ident, dict) else []):
        for meth in (idn.get("methods") if isinstance(idn, dict) and isinstance(idn.get("methods"), list) else []):
            if isinstance(meth, dict) and meth.get("value"):
                locs.append(str(meth["value"]))

    licenses = []
    for i, lic, lp in r.items(c, "licenses", "object", base):
        if "expression" in lic:
            licenses.append({"value": _text(r.get(lic, "expression", "string", lp)), "kind": "expression",
                             "pointer": lp + "/expression", "special": None})
        else:
            inner = r.get(lic, "license", "object", lp) or {}
            for key in ("id", "name"):
                if key in inner:
                    licenses.append({"value": _text(r.get(inner, key, "string", lp + "/license")), "kind": key,
                                     "pointer": lp + "/license/" + key, "special": None})
                    break

    roles = {}
    for key in ("supplier", "manufacturer"):
        party = _cdx_party(r, c, key, base)
        if party is not None:
            roles[key] = party
    for key in ("publisher", "author"):
        if key in c:
            roles[key] = {"name": _text(r.get(c, key, "string", base)), "pointer": base + pointer(key), "raw": c[key]}
    names = [_text(r.get(a, "name", "string", ap)) for _, a, ap in r.items(c, "authors", "object", base)]
    if "authors" in c:
        roles["authors"] = {"name": ", ".join(n for n in names if n), "pointer": base + "/authors",
                            "raw": c["authors"]}

    ids = []
    for key in ("purl", "cpe"):
        if key in c:
            ids.append({"kind": key, "value": _text(r.get(c, key, "string", base)), "pointer": base + pointer(key)})
    swid = r.get(c, "swid", "object", base)
    if swid is not None:
        ids.append({"kind": "swid", "value": _text(r.get(swid, "tagId", "string", base + "/swid")),
                    "pointer": base + "/swid"})
    for key in ("swhid", "omniborId"):
        for i, v, vp in r.items(c, key, "string", base):
            ids.append({"kind": key, "value": v.strip(), "pointer": vp})

    hashes = [{"alg": _text(r.get(h, "alg", "string", hp)), "value": _text(r.get(h, "content", "string", hp)),
               "pointer": hp, "alg_present": "alg" in h, "value_present": "content" in h}
              for _, h, hp in r.items(c, "hashes", "object", base)]
    pedigree = r.get(c, "pedigree", "object", base) or {}
    name, version = r.get(c, "name", "string", base), r.get(c, "version", "string", base)
    ref = r.get(c, "bom-ref", "string", base)
    purl = next((i["value"] for i in ids if i["kind"] == "purl"), "")
    return {
        "pointer": base, "parent": parent, "ref": ref, "ref_field": "bom-ref",
        "name": _text(name), "name_present": "name" in c, "name_raw": c.get("name"),
        "version": _text(version), "version_present": "version" in c, "version_raw": c.get("version"),
        "version_special": None,
        "type": _text(r.get(c, "type", "string", base)), "purl": purl, "ids": ids, "roles": roles,
        "hashes": hashes, "licenses": licenses, "properties": props, "locations": locs,
        "other_relationships": any(pedigree.get(k) for k in ("ancestors", "descendants", "variants")),
        "other_relationships_pointer": base + "/pedigree",
    }


def _cdx_flatten(r: _Reader, holder, key: str, base: str, parent: str | None, out: list, edges: list):
    for _, c, cp in r.items(holder, key, "object", base):
        comp = _cdx_component(r, c, cp, parent)
        out.append(comp)
        if parent is not None:        # a nested component is part of the component that holds it
            edges.append({"category": "containment", "scope": None, "raw_type": "components (nested)",
                          "from_key": parent, "to_key": cp, "from": None, "to": None, "special": None,
                          "pointer": cp})
        _cdx_flatten(r, c, "components", cp, cp, out, edges)


def _cyclonedx(doc: dict, version: str) -> dict:
    r = _Reader()
    newer = version in ("1.6", "1.7")
    meta = r.get(doc, "metadata", "object", "") or {}

    authors = []
    for _, a, ap in r.items(meta, "authors", "object", "/metadata"):
        authors.append({"name": _text(r.get(a, "name", "string", ap)), "role": "metadata.authors", "pointer": ap,
                        "raw": a})
    other_roles = {}
    for key in ("manufacturer", "manufacture", "supplier"):
        party = _cdx_party(r, meta, key, "/metadata")
        if party is None:
            continue
        if key == "manufacturer" and newer:     # 1.6+: "The organization that created the BOM"
            authors.append({"name": party["name"], "role": "metadata.manufacturer", "pointer": party["pointer"],
                            "raw": party["raw"]})
        else:                                   # says who made or supplied the described software
            other_roles["metadata." + key] = party

    tools = []
    raw_tools = meta.get("tools")
    if isinstance(raw_tools, dict):
        for key in ("components", "services"):
            for _, t, tp in r.items(raw_tools, key, "object", "/metadata/tools"):
                tools.append({"name": _text(r.get(t, "name", "string", tp)),
                              "version": _text(r.get(t, "version", "string", tp)), "pointer": tp})
    elif "tools" in meta:
        for _, t, tp in r.items(meta, "tools", "object", "/metadata"):
            tools.append({"name": _text(r.get(t, "name", "string", tp)),
                          "version": _text(r.get(t, "version", "string", tp)), "pointer": tp})

    lifecycles = []
    for _, lc, lp in r.items(meta, "lifecycles", "object", "/metadata"):
        value = _text(r.get(lc, "phase", "string", lp)) or _text(r.get(lc, "name", "string", lp))
        lifecycles.append({"value": value, "pointer": lp})

    comps: list[dict] = []
    edges: list[dict] = []
    _cdx_flatten(r, doc, "components", "", None, comps, edges)
    root, root_parts = None, []
    root_raw = r.get(meta, "component", "object", "/metadata")
    if root_raw is not None:
        root = _cdx_component(r, root_raw, "/metadata/component", None)
        _cdx_flatten(r, root_raw, "components", "/metadata/component", "/metadata/component", root_parts, edges)

    declared = []          # entries of the dependency graph: {"ref", "pointer", "depends_on": n or None}
    for i, d, dp in r.items(doc, "dependencies", "object", ""):
        ref = r.get(d, "ref", "string", dp)
        targets = [(j, t, tp) for j, t, tp in r.items(d, "dependsOn", "string", dp)]
        declared.append({"ref": ref, "pointer": dp, "depends_on": len(targets) if "dependsOn" in d else None,
                         "provides": len(d["provides"]) if isinstance(d.get("provides"), list) else None})
        for _, t, tp in targets:
            edges.append({"category": "dependency", "scope": None, "raw_type": "dependsOn", "from": ref, "to": t,
                          "from_key": None, "to_key": None, "special": None, "pointer": tp})
        for _, t, tp in r.items(d, "provides", "string", dp):
            edges.append({"category": "provision", "scope": None, "raw_type": "provides", "from": ref, "to": t,
                          "from_key": None, "to_key": None, "special": None, "pointer": tp})

    # Declared references of everything that is not one of the components above. They come from the
    # reference registry (schema_check.cyclonedx_declarations), which walks the document with the schema
    # of its version and records for each bom-ref its own pointer and what the declaring object is:
    # a service (at any depth), a component listed as a tool or named as an annotator, a license, an
    # organization, a vulnerability, an annotation, ... The type is the object's own, never its parent's.
    # A bom-ref on an object for which the format version defines none (type "unknown") declares nothing.
    from .schema_check import cyclonedx_declarations
    known = {c["pointer"] for c in comps + ([root] if root else []) + root_parts}
    other_elements = [{"ref": d["ref"], "pointer": d["pointer"], "kind": d["type"]}
                      for d in cyclonedx_declarations(doc, version)
                      if d["pointer"] not in known and d["type"] != "unknown"]

    return {
        "format": "CycloneDX", "spec_version": version,
        "authors": [a["name"] for a in authors if a["name"]], "author_entries": authors,
        "other_roles": other_roles,
        "timestamp": meta.get("timestamp") if isinstance(meta.get("timestamp"), str) else "",
        "timestamp_present": "timestamp" in meta, "timestamp_raw": meta.get("timestamp"),
        "timestamp_pointer": "/metadata/timestamp", "timestamp_parent": "/metadata",
        "tools": tools, "tools_pointer": "/metadata/tools", "tools_parent": "/metadata",
        "lifecycles": [x["value"] for x in lifecycles], "lifecycle_entries": lifecycles,
        "lifecycle_parent": "/metadata",
        "sbom_version": doc.get("version"), "sbom_version_present": "version" in doc, "serial": doc.get("serialNumber"),
        "signature_present": doc.get("signature") is not None, "signature_raw": doc.get("signature"),
        "components": comps, "root": root, "root_parts": root_parts,
        "edges": edges, "graph_entries": declared, "other_elements": other_elements,
        "external_documents": [],
        "compositions": doc.get("compositions") if isinstance(doc.get("compositions"), list) else [],
        "type_problems": r.problems,
        "paths": {"components": "/components", "authors": "/metadata", "authors_field": "authors",
                  "document": ""},
        # metadata.lifecycles exists from 1.5 on; components[].manufacturer and dependencies[].provides from 1.6 on
        "expressible": {"generation_context": version != "1.4", "author_signature": True, "sbom_version": True,
                        "producer": version not in ("1.4", "1.5")},
    }


# ---------------------------------------------------------------- SPDX 2.3
def spdx_party(value) -> dict:
    """An SPDX "Person: name (email)" / "Organization: name" / "Tool: name" string, or a special value."""
    if not isinstance(value, str):
        return {"kind": None, "name": "", "special": None, "well_formed": False}
    v = value.strip()
    if v in SPDX_SPECIAL:
        return {"kind": None, "name": "", "special": v, "well_formed": True}
    m = re.match(r"^(Person|Organization|Tool):\s*(.*)$", v)
    if not m:
        return {"kind": None, "name": v, "special": None, "well_formed": False}
    name = re.sub(r"\s*\([^()]*\)\s*$", "", m.group(2)).strip() if m.group(1) != "Tool" else m.group(2).strip()
    return {"kind": m.group(1).lower(), "name": name, "special": None, "well_formed": bool(name)}


# SPDX 2.3.1 Annex L.2.2 maps CISA 2026's SBOM Generation Context to the creator comment (clause 6.10),
# which "contains one of" these six words.
SPDX_PHASES = ("Design", "Source", "Build", "Analyzed", "Deployed", "Runtime")
_SPDX_PHASE = re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(SPDX_PHASES), re.IGNORECASE)


def spdx_phases(comment) -> list[str]:
    """The generation phases a creator comment names.

    One rule: each of the six words counts when it stands as a word of its own, in any letter case.
    A word joined to another by a hyphen is part of a compound and does not count ("pre-build" names
    no phase, "open-source" does not name Source)."""
    if not isinstance(comment, str):
        return []
    found = {m.group(0).lower() for m in _SPDX_PHASE.finditer(comment)}
    return [p for p in SPDX_PHASES if p.lower() in found]


def _spdx(doc: dict, version: str) -> dict:
    r = _Reader()
    ci = r.get(doc, "creationInfo", "object", "") or {}
    comment = r.get(ci, "comment", "string", "/creationInfo")
    phases = spdx_phases(comment)
    # One entry per phase named; a comment that names none is one entry without a value.
    lifecycle_entries = [{"value": p, "pointer": "/creationInfo/comment", "raw": comment} for p in phases]
    if "comment" in ci and not phases:
        lifecycle_entries = [{"value": "", "pointer": "/creationInfo/comment", "raw": ci["comment"]}]
    authors, tools, other_creators = [], [], []
    for i, c, cp in r.items(ci, "creators", "string", "/creationInfo"):
        party = spdx_party(c)
        if party["kind"] in ("person", "organization"):
            authors.append({"name": party["name"], "role": "creationInfo.creators (" + party["kind"].title() + ")",
                            "pointer": cp, "raw": c})
        elif party["kind"] == "tool":
            m = re.match(r"^(.*?)-(\d[\w.+-]*)$", party["name"])
            tools.append({"name": m.group(1) if m else party["name"], "version": m.group(2) if m else "",
                          "pointer": cp})
        else:
            other_creators.append({"raw": c, "pointer": cp})

    comps = []
    for i, p, pp in r.items(doc, "packages", "object", ""):
        ids = []
        for j, ref, rp in r.items(p, "externalRefs", "object", pp):
            t = _text(r.get(ref, "referenceType", "string", rp)).lower()
            loc = _text(r.get(ref, "referenceLocator", "string", rp))
            kind = "purl" if t == "purl" else "cpe" if t.startswith("cpe") else t if t in ("swh", "gitoid") else None
            if kind:
                ids.append({"kind": kind, "value": loc, "pointer": rp, "ref_type": t})
        licenses = []
        for key in ("licenseConcluded", "licenseDeclared"):
            if key in p:
                v = _text(r.get(p, key, "string", pp))
                licenses.append({"value": "" if v in SPDX_SPECIAL else v, "kind": key, "pointer": pp + pointer(key),
                                 "special": v if v in SPDX_SPECIAL else None})
        roles = {}
        for key in ("supplier", "originator"):
            if key in p:
                party = spdx_party(r.get(p, key, "string", pp))
                roles[key] = {"name": party["name"] if party["well_formed"] and not party["special"] else "",
                              "pointer": pp + pointer(key), "raw": p[key], "special": party["special"],
                              "well_formed": party["well_formed"]}
        vraw = r.get(p, "versionInfo", "string", pp)
        vtext = _text(vraw)
        hashes = [{"alg": _text(r.get(h, "algorithm", "string", hp)),
                   "value": _text(r.get(h, "checksumValue", "string", hp)), "pointer": hp,
                   "alg_present": "algorithm" in h, "value_present": "checksumValue" in h}
                  for _, h, hp in r.items(p, "checksums", "object", pp)]
        comps.append({
            "pointer": pp, "parent": None, "ref": r.get(p, "SPDXID", "string", pp), "ref_field": "SPDXID",
            "name": _text(r.get(p, "name", "string", pp)), "name_present": "name" in p, "name_raw": p.get("name"),
            # NOASSERTION and NONE are not defined values of versionInfo (clause 7.3); they are kept apart
            "version": "" if vtext in SPDX_SPECIAL else vtext, "version_present": "versionInfo" in p,
            "version_raw": p.get("versionInfo"), "version_special": vtext if vtext in SPDX_SPECIAL else None,
            "type": _text(r.get(p, "primaryPackagePurpose", "string", pp)).lower(),
            "purl": next((x["value"] for x in ids if x["kind"] == "purl"), ""), "ids": ids, "roles": roles,
            "hashes": hashes, "licenses": licenses, "properties": {},
            "locations": [p["sourceInfo"]] if isinstance(p.get("sourceInfo"), str) and p["sourceInfo"] else [],
            "other_relationships": False, "other_relationships_pointer": "/relationships",
        })

    other_elements = [{"ref": doc.get("SPDXID") if isinstance(doc.get("SPDXID"), str) else "SPDXRef-DOCUMENT",
                       "pointer": "", "kind": "document"}]
    for key, kind in (("files", "file"), ("snippets", "snippet")):
        for _, f, fp in r.items(doc, key, "object", ""):
            ref = r.get(f, "SPDXID", "string", fp)
            if ref is not None:
                other_elements.append({"ref": ref, "pointer": fp, "kind": kind})
    external = [_text(r.get(e, "externalDocumentId", "string", ep))
                for _, e, ep in r.items(doc, "externalDocumentRefs", "object", "")]

    edges = []
    described = [d for _, d, _p in r.items(doc, "documentDescribes", "string", "")]
    by_ref: dict[str, list] = {}
    for c in comps:
        if c["ref"] is not None:
            by_ref.setdefault(c["ref"], []).append(c)
    for i, rel, rp in r.items(doc, "relationships", "object", ""):
        a = r.get(rel, "spdxElementId", "string", rp)
        b = r.get(rel, "relatedSpdxElement", "string", rp)
        t = _text(r.get(rel, "relationshipType", "string", rp)).upper()
        category, direction, scope = SPDX_RELATIONSHIPS.get(t, ("other", "fwd", None))
        special = b if b in SPDX_SPECIAL else None          # clause 11.1: allowed for relatedSpdxElement only
        src, dst = (a, b) if direction == "fwd" else (b, a)
        edges.append({"category": category, "scope": scope, "raw_type": t, "from": src, "to": dst,
                      "subject": a, "object": b, "from_key": None, "to_key": None, "special": special,
                      "pointer": rp})
        if t in SPDX_DERIVATION:
            for ref in (a, b):
                for c in by_ref.get(ref, []):
                    c["other_relationships"], c["other_relationships_pointer"] = True, rp
        if t == "DESCRIBES" and isinstance(b, str) and b not in SPDX_SPECIAL:
            described.append(b)
        elif t == "DESCRIBED_BY" and isinstance(a, str):
            described.append(a)
    root = next((c for c in comps if c["ref"] in described), None)

    return {
        "format": "SPDX", "spec_version": version,
        "authors": [a["name"] for a in authors if a["name"]], "author_entries": authors,
        "other_roles": {}, "other_creators": other_creators,
        "timestamp": ci.get("created") if isinstance(ci.get("created"), str) else "",
        "timestamp_present": "created" in ci, "timestamp_raw": ci.get("created"),
        "timestamp_pointer": "/creationInfo/created", "timestamp_parent": "/creationInfo",
        "tools": tools, "tools_pointer": "/creationInfo/creators", "tools_parent": "/creationInfo",
        "lifecycles": phases, "lifecycle_entries": lifecycle_entries,
        "lifecycle_parent": "/creationInfo" if isinstance(doc.get("creationInfo"), dict) else "",
        "sbom_version": None, "sbom_version_present": False, "serial": doc.get("documentNamespace"),
        "signature_present": False, "signature_raw": None,
        "components": [c for c in comps if c is not root], "root": root, "root_parts": [],
        "edges": edges, "graph_entries": [], "other_elements": other_elements,
        "external_documents": [e for e in external if e],
        "compositions": [], "type_problems": r.problems,
        "paths": {"components": "/packages", "authors": "/creationInfo", "authors_field": "creators",
                  "document": ""},
        # SPDX 2.3 has no element for these two CISA 2026 fields
        "expressible": {"generation_context": True, "author_signature": False, "sbom_version": False},
    }


# ---------------------------------------------------------------- shared helpers
def purl_type(purl: str) -> str:
    m = re.match(r"^pkg:([A-Za-z0-9.+-]+)/", purl or "")
    return m.group(1).lower() if m else ""


def all_components(sbom: dict) -> list[dict]:
    """Every component the document holds, the described one and its parts included."""
    return sbom["components"] + ([sbom["root"]] if sbom.get("root") else []) + list(sbom.get("root_parts") or [])


def label(c: dict) -> str:
    """How a component is named in a report: its name, else its declared reference, else its place."""
    return c["name"] or c["ref"] or c["pointer"]
