"""Validate an SBOM against the official JSON schema of the format version it declares.

CycloneDX 1.4-1.7: the schemas shipped with cyclonedx-python-lib (bom-1.x.schema.json with the
JSF signature schema and the SPDX license list), through that library's strict validator.
SPDX 2.3: schemas/spdx-schema.json of the spdx-spec repository at tag v2.3, bundled unmodified in
data/schemas/ (see the README there).

Each violation is returned with the JSON Pointer of the offending value.
"""
from __future__ import annotations

import functools
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SPDX_SCHEMA = os.path.join(HERE, "data", "schemas", "spdx-2.3.schema.json")


def _pointer(path) -> str:
    return "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in path)


def _describe(err) -> dict:
    """One schema error. For oneOf/anyOf the most specific sub-error says what is actually wrong."""
    from jsonschema.exceptions import best_match
    best = best_match(err.context) if err.context else err
    if best is None or len(best.absolute_path) < len(err.absolute_path):
        best = err
    message = best.message if len(best.message) <= 300 else best.message[:299] + "…"
    return {"pointer": _pointer(best.absolute_path), "keyword": str(best.validator), "message": message}


@functools.lru_cache(maxsize=1)
def _spdx_validator():
    from jsonschema import Draft7Validator
    with open(SPDX_SCHEMA, encoding="utf8") as fh:
        return Draft7Validator(json.load(fh))


def schema_errors(sbom: dict) -> list[dict]:
    """Every violation of the declared format version's schema.

    The list is complete. Judgements are made from it (is the signature well-formed, is the document
    valid), so it must not be cut short: a limit here once hid an invalid signature behind 500 other
    errors. How many are shown is the business of the report, not of this function.
    """
    if sbom["format"] == "CycloneDX":
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        version = SchemaVersion["V" + sbom["spec_version"].replace(".", "_")]
        found = JsonStrictValidator(version).validate_str(json.dumps(sbom["doc"]), all_errors=True) or []
        errors = [e.data for e in found]
    else:
        errors = list(_spdx_validator().iter_errors(sbom["doc"]))
    out, seen = [], set()
    for err in errors:
        d = _describe(err)
        key = (d["pointer"], d["keyword"], d["message"])
        if key not in seen:
            seen.add(key)
            out.append(d)
    out.sort(key=lambda d: d["pointer"])
    return out


# ---------------------------------------------------------------------------- declared references
@functools.lru_cache(maxsize=None)
def _cyclonedx_schema(version: str) -> dict:
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.schema._res import BOM_JSON_STRICT
    with open(BOM_JSON_STRICT[SchemaVersion["V" + version.replace(".", "_")]], encoding="utf8") as fh:
        return json.load(fh)


def cyclonedx_declarations(doc: dict, version: str) -> list[dict]:
    """Every `bom-ref` a CycloneDX document declares: [{"ref", "pointer", "type"}].

    `type` is what the declaring object is under the schema of the declared version: the name of the
    schema definition it stands for (`component`, `service`, `license`, `organizationalEntity`, ...).
    It is found by walking the document and the schema together, so it does not depend on where the
    object is nested or on what its parent is: the supplier of a component is an organizationalEntity,
    a component listed under metadata.tools or named as an annotator is a component. An object the
    schema has no place for gets the type "unknown".
    """
    schema = _cyclonedx_schema(version)
    definitions = schema.get("definitions", {})
    memo: dict[int, list] = {}

    def alternatives(node, name, seen=()):
        """The schema objects an instance at this place may be validated against, each with the name of
        the definition it came from."""
        if not isinstance(node, dict):
            return []
        key = id(node)
        if key in memo and not seen:
            return memo[key]
        out = []
        ref = node.get("$ref")
        if isinstance(ref, str):
            if ref.startswith("#/definitions/"):
                target = ref.rsplit("/", 1)[1]
                if target not in seen and target in definitions:
                    out += alternatives(definitions[target], target, seen + (target,))
            # a reference into another schema file (SPDX license ids, JSF signature): no bom-ref there
        else:
            out.append((node, name))
        for word in ("oneOf", "anyOf", "allOf"):
            for alt in node.get(word) or []:
                out += alternatives(alt, name, seen)
        if not seen:
            memo[key] = out
        return out

    def fits(candidate, value):
        kind = candidate.get("type")
        if kind is None:
            return True
        kinds = kind if isinstance(kind, list) else [kind]
        return ("object" in kinds and isinstance(value, dict)) or ("array" in kinds and isinstance(value, list))

    found = []

    def walk(value, candidates, parts):
        candidates = [(c, n) for c, n in candidates if fits(c, value)]
        if isinstance(value, dict):
            ref = value.get("bom-ref")
            if isinstance(ref, str) and parts:
                names = [n for c, n in candidates if n and "bom-ref" in (c.get("properties") or {})]
                found.append({"ref": ref, "pointer": _pointer(parts), "type": names[0] if names else "unknown"})
            for key, sub in value.items():
                if isinstance(sub, (dict, list)):
                    nxt = []
                    for c, n in candidates:
                        prop = (c.get("properties") or {}).get(key)
                        if prop is not None:
                            nxt += alternatives(prop, None)
                    walk(sub, nxt, parts + [key])
        elif isinstance(value, list):
            nxt = []
            for c, n in candidates:
                items = c.get("items")
                if isinstance(items, dict):
                    nxt += alternatives(items, n)
            for i, sub in enumerate(value):
                if isinstance(sub, (dict, list)):
                    walk(sub, nxt, parts + [i])

    walk(doc, [(schema, None)], [])
    return found
