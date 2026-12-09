"""Compare the components of two SBOMs: from two generators, two versions of one generator, or one
generator writing two formats.

Both documents are read into sbomcheck's format-neutral model first, so a CycloneDX document and
an SPDX document are compared field for field. The comparison measures agreement between the two
documents. Neither side is ground truth: a component only one side lists is not called missing or
wrong, and the result says nothing about which document is complete.

Which components take part
    Every component of the document except
    - the described one (metadata.component, the SPDX package the document describes): generators
      name it after the input, often a temporary path, so it says nothing about what was found;
    - CycloneDX components of type "file": SPDX 2.3 keeps files apart from packages, so in a common
      model they are not packages (syft lists the manifests it read this way in CycloneDX only);
    - components with neither a name nor a package URL, which cannot be matched.
    Each is counted apart.

One package, counted once
    A document may list one package several times: syft once per manifest that declares it, ORT's
    SPDX output once per scope. The comparison is between the packages each document names, so
    entries with the same package URL type, namespace and name and the same version, or without a
    package URL the same name and version, are one component. The version is the one the comparison
    uses: the component's own, else the one in its package URL; the repeats are counted apart and every place is kept.

Matching, one to one, in four passes; each component is used at most once:
    1. same package URL (type, namespace, name) and same version
    2. same name and same version                      (package URL absent or different on a side)
    3. same package URL (type, namespace, name), version different or absent on one side
    4. same name, version different or absent on one side
"Same version" includes both sides stating none: two documents that agree in every field are
identical, and S is then 1.
Passes 2 and 4 never pair two components that both give a valid package URL naming different
packages: another type, namespace or name (pkg:npm/debug and pkg:pypi/debug,
pkg:maven/org.apache/core and pkg:maven/org.other/core). Where a side has no valid package URL,
the name decides. Names are compared case-insensitively;
package URLs as normalized by packageurl-python, without qualifiers and subpath; a version "v1.2.3"
equals "1.2.3".

Similarity
    A pair from passes 1 and 2 agrees on the package and its version (weight 1); a pair from
    passes 3 and 4 agrees on the package only (weight 1/2).

        S = (full + partial / 2) / (|A| + |B| - matched)

    S is a Jaccard index over the union of both component lists in which a version disagreement
    counts half. S = 1 when both list the same packages at the same versions; S = 0 when they share
    no package. It factors into two quantities that are reported with it:

        S = O * (1 + V) / 2      O = matched / union    (package overlap, versions ignored)
                                 V = full / matched     (version agreement among shared packages)
"""
from __future__ import annotations

import re
from collections import defaultdict

from .sbom_load import all_components

PARTIAL_WEIGHT = 0.5
PASSES = (
    ("purl+version", "purl", True),
    ("name+version", "name", True),
    ("purl", "purl", False),
    ("name", "name", False),
)


def _purl(text: str):
    if not text:
        return None
    try:
        from packageurl import PackageURL
        p = PackageURL.from_string(text)
    except (ValueError, ImportError):
        return None
    return p


def _version(text: str) -> str:
    v = (text or "").strip()
    return v[1:] if re.fullmatch(r"[vV]\d.*", v) else v


def entries(sbom: dict) -> tuple[list[dict], dict]:
    """The components that take part, normalized, and counts of those left out."""
    root = sbom.get("root")
    kept, left_out = [], {"described component": 0, "CycloneDX file entries": 0, "no name and no package URL": 0,
                          "repeated entries of one package": 0}
    seen = {}
    for c in all_components(sbom):
        if root is not None and c is root:
            left_out["described component"] += 1
            continue
        if sbom["format"] == "CycloneDX" and (c.get("type") or "") == "file":
            left_out["CycloneDX file entries"] += 1
            continue
        p = _purl(c.get("purl") or "")
        name = (c.get("name") or (p.name if p else "")).strip()
        if not name and p is None:
            left_out["no name and no package URL"] += 1
            continue
        version = _version(c.get("version") or (p.version if p and p.version else ""))
        identity = ("purl", p.type, p.namespace or "", p.name, version) if p else ("name", name.casefold(), version)
        if identity in seen:
            seen[identity]["also_at"].append(c["pointer"])
            left_out["repeated entries of one package"] += 1
            continue
        seen[identity] = entry = {
            "pointer": c["pointer"], "also_at": [], "name": name, "version": version, "purl": c.get("purl") or "",
            "key_name": name.casefold(),
            "key_purl": (p.type, p.namespace or "", p.name) if p else None,
            "purl_canonical": _canonical(p),
        }
        kept.append(entry)
    kept.sort(key=lambda e: (e["key_name"], e["version"], e["purl"], e["pointer"]))
    return kept, left_out


def _canonical(p) -> str | None:
    if p is None:
        return None
    from packageurl import PackageURL
    return PackageURL(type=p.type, namespace=p.namespace, name=p.name, version=_version(p.version or "") or None).to_string()


def _compatible(a: dict, b: dict) -> bool:
    """Whether the name passes may pair a and b: not when both give a valid package URL and the
    two name different packages (type, namespace, name)."""
    return a["key_purl"] is None or b["key_purl"] is None or a["key_purl"] == b["key_purl"]


def match(a: list[dict], b: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """(pairs, only in A, only in B)"""
    rest_a, rest_b, pairs = list(a), list(b), []
    for how, key, same_version in PASSES:
        field = "key_purl" if key == "purl" else "key_name"
        buckets = defaultdict(list)
        for i, e in enumerate(rest_b):
            k = e[field]
            if k is None:
                continue
            buckets[(k, e["version"]) if same_version else k].append(i)
        used_b, keep_a = set(), []
        for x in rest_a:
            k = x[field]
            if k is None:
                keep_a.append(x)
                continue
            cands = buckets.get((k, x["version"]) if same_version else k, [])
            j = next((j for j in cands if j not in used_b and (key == "purl" or _compatible(x, rest_b[j]))), None)
            if j is None:
                keep_a.append(x)
                continue
            used_b.add(j)
            y = rest_b[j]
            pairs.append({"a": x, "b": y, "how": how, "full": same_version,
                          "versions": "same" if same_version else
                          ("differ" if x["version"] and y["version"] else "absent on one side")})
        rest_a, rest_b = keep_a, [e for i, e in enumerate(rest_b) if i not in used_b]
    return pairs, rest_a, rest_b


def metrics(n_a: int, n_b: int, pairs: list[dict]) -> dict:
    matched = len(pairs)
    full = sum(p["full"] for p in pairs)
    partial = matched - full
    union = n_a + n_b - matched
    both_purl = [p for p in pairs if p["a"]["purl_canonical"] and p["b"]["purl_canonical"]]
    same_purl = sum(p["a"]["purl_canonical"] == p["b"]["purl_canonical"] for p in both_purl)
    ratio = (lambda x, y: round(x / y, 4) if y else None)
    return {
        "components_a": n_a, "components_b": n_b, "matched": matched, "full": full, "partial": partial,
        "partial_version_differs": sum(p["versions"] == "differ" for p in pairs),
        "partial_version_absent": sum(p["versions"] == "absent on one side" for p in pairs),
        "full_without_version": sum(p["full"] and not p["a"]["version"] for p in pairs),
        "only_a": n_a - matched, "only_b": n_b - matched, "union": union,
        "similarity": ratio(full + PARTIAL_WEIGHT * partial, union),
        "package_overlap": ratio(matched, union),
        "version_agreement": ratio(full, matched),
        "shared_of_a": ratio(matched, n_a), "shared_of_b": ratio(matched, n_b),
        "purl_pairs": len(both_purl), "purl_agreement": ratio(same_purl, len(both_purl)),
        "matched_by": {how: sum(p["how"] == how for p in pairs) for how, _, _ in PASSES},
    }


def compare(sbom_a: dict, sbom_b: dict) -> dict:
    a, left_a = entries(sbom_a)
    b, left_b = entries(sbom_b)
    pairs, only_a, only_b = match(a, b)
    out = {"metrics": metrics(len(a), len(b), pairs), "left_out": {"a": left_a, "b": left_b},
           "comparable": bool(a) and bool(b)}
    if not out["comparable"]:
        out["reason"] = "no component to compare on " + (
            "either side" if not a and not b else "side A" if not a else "side B")
    view = (lambda e: {k: e[k] for k in ("pointer", "name", "version", "purl")} | (
        {"also_at": e["also_at"]} if e["also_at"] else {}))
    out["pairs"] = [{"how": p["how"], "versions": p["versions"], "a": view(p["a"]), "b": view(p["b"])}
                    for p in pairs]
    out["only_a"] = [view(e) for e in only_a]
    out["only_b"] = [view(e) for e in only_b]
    return out


def describe(path: str, sbom: dict) -> dict:
    """What a side of the comparison is: file, format, and the tools the document names as its producer."""
    return {"file": path, "format": f"{sbom['format']} {sbom['spec_version']}",
            "tools": [" ".join(x for x in (t.get("name"), t.get("version")) if x) for t in sbom.get("tools") or []]}


def _num(x) -> str:
    return "n/a" if x is None else f"{x:.3f}"


def markdown(result: dict, max_rows: int = 25) -> str:
    m, a, b = result["metrics"], result["inputs"]["a"], result["inputs"]["b"]
    side = (lambda s: f"`{s['file']}` ({s['format']}" + (f"; {', '.join(s['tools'])}" if s["tools"] else "") + ")")
    lines = ["# SBOM comparison", "",
             "Agreement between two SBOMs. Neither side is ground truth: a component listed on one side only "
             "is not called missing or wrong.", "",
             f"- A: {side(a)}", f"- B: {side(b)}", ""]
    if not result["comparable"]:
        lines += [f"**Not compared:** {result['reason']}.", ""]
    lines += ["## Result", "",
              "| Measure | Value |", "|---|---|",
              f"| Similarity S | **{_num(m['similarity'])}** |",
              f"| Package overlap O (versions ignored) | {_num(m['package_overlap'])} |",
              f"| Version agreement V (among shared packages) | {_num(m['version_agreement'])} |",
              f"| Package URL agreement (pairs where both sides give one: {m['purl_pairs']}) | "
              f"{_num(m['purl_agreement'])} |",
              f"| Components A / B | {m['components_a']} / {m['components_b']} |",
              f"| Shared: same version (of which none on either side) / version differs / version on one side only | "
              f"{m['full']} ({m['full_without_version']}) / {m['partial_version_differs']} / {m['partial_version_absent']} |",
              f"| Only in A / only in B | {m['only_a']} / {m['only_b']} |", "",
              "S = (same version + ½ · other shared) / (A + B − shared) = O · (1 + V) / 2. "
              "Matched by: " + ", ".join(f"{k} {v}" for k, v in m["matched_by"].items()) + ".", ""]
    left = {k: v for side_, d in result["left_out"].items() for k, v in d.items() if v}
    if left:
        lines += ["Not compared: " + "; ".join(
            f"{side_.upper()}: {k} ({v})" for side_, d in result["left_out"].items() for k, v in d.items() if v) + ".", ""]
    shown = (lambda e: f"{e['name']} {e['version']}".strip() + (f" `{e['purl']}`" if e["purl"] else ""))
    sections = [("Shared, versions differ or absent", [p for p in result["pairs"] if p["versions"] != "same"],
                 lambda p: f"| {shown(p['a'])} | {shown(p['b'])} |", "| A | B |\n|---|---|"),
                ("Only in A", result["only_a"], lambda e: f"| {shown(e)} | `{e['pointer']}` |", "| Component | Place |\n|---|---|"),
                ("Only in B", result["only_b"], lambda e: f"| {shown(e)} | `{e['pointer']}` |", "| Component | Place |\n|---|---|")]
    for title, rows, fmt, head in sections:
        if not rows:
            continue
        lines += [f"## {title} ({len(rows)})", "", head] + [fmt(r) for r in rows[:max_rows]]
        if len(rows) > max_rows:
            lines.append(f"| … {len(rows) - max_rows} more in compare.json | |")
        lines.append("")
    return "\n".join(lines)
