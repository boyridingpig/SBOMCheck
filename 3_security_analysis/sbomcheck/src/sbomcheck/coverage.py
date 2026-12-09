"""Compare what a project uses with what a generator's docs declare.

`sbomcheck check` runs this whenever it has the source tree (a software input, or an SBOM with
`--source DIR`); `--no-coverage` turns it off. It is not part of the NTIA / CISA minimum-element
results. Three outputs, all at the level of mechanisms and ecosystems, never of individual dependencies:
  coverage      per mechanism used by the project: what the tool's docs declare
  composition   per ecosystem: does the SBOM hold any component of that ecosystem
  field_notes   why a license cannot be filled before build, per mechanism
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .mechanisms import BY_ID, CATALOG, GAP_VALUES
from .sbom_load import purl_type

PURL_ECOSYSTEM = {"conan": "cpp", "vcpkg": "cpp", "pypi": "python", "cargo": "rust", "golang": "go", "npm": "npm"}
VCS_OR_GENERIC = {"generic", "github", "gitlab", "bitbucket", "swh"}
SECONDARY = ("test", "ci", "vendored")


def group_detections(detections) -> dict:
    """{mechanism: {path_class: [detection, ...]}}"""
    out: dict = defaultdict(lambda: defaultdict(list))
    for d in detections:
        out[d.mechanism][d.path_class].append(d)
    return out


def coverage(detections, table, tool: str | None, version: str | None, max_locations: int = 8) -> dict:
    """status `evaluated`: compared with the documentation of the generator; `not_compared`: the
    mechanisms are listed, the support table has no documentation data for the generator."""
    tool = tool or ""
    grouped = group_detections(detections)
    rows, secondary = [], []
    for m in CATALOG:
        by_class = grouped.get(m.id)
        if not by_class:
            continue
        main = by_class.get("main", [])
        if not main:
            secondary.append({"mechanism": m.id, "label": m.label,
                              "files": {k: len(v) for k, v in by_class.items()}})
            continue
        sup = table.lookup(tool, version, m.id)
        declared = sup["declared"]
        verdict = ("unknown" if declared == "unknown-tool" else "gap" if declared in GAP_VALUES
                   else "partial" if declared == "partial" else "declared")
        rows.append({
            "mechanism": m.id, "label": m.label, "ecosystem": m.ecosystem, "kind": m.kind,
            "code_in_tree": m.code_in_tree,
            "declared": declared, "verdict": verdict,
            "needs_review": m.kind == "script",
            "basis": sup["basis"], "note": sup["note"],
            "license_declared": sup.get("license"), "license_note": sup.get("license_note", ""),
            "docs_version": sup["docs_version"], "exact_version": sup["exact_version"],
            "alternatives": table.alternatives(m.id) if verdict == "gap" else [],
            "files": len({d.path for d in main}),
            "other_files": {k: len(v) for k, v in by_class.items() if k != "main"},
            "locations": [{"path": d.path, "line": d.line, "snippet": d.snippet, "source": d.source,
                           "detail": d.detail} for d in main[:max_locations]],
        })
    v, exact, rec = table.resolve(tool, version)
    docs = None
    if rec is not None:
        entry = table.data["tools"][table.key(tool)]
        docs = {"tool": tool, "version": v, "exact_version": exact, "tag": rec.get("tag"),
                "commit": rec.get("commit"), "released": rec.get("released"), "repository": entry.get("repo"),
                "kind": entry.get("doc_kind")}
        for extra in ("pipeline", "depends_on"):       # ScanCode.io: the pipeline read and the Toolkit version it pins
            if rec.get(extra):
                docs[extra] = rec[extra]
    return {"status": "evaluated" if docs else "not_compared",
            "reason": "" if docs else _no_docs_reason(tool, table),
            "tool": tool or None, "version": version, "docs": docs,
            "summary": {"mechanisms": len(rows), **{k: sum(1 for r in rows if r["verdict"] == k)
                                                    for k in ("declared", "partial", "gap", "unknown")}},
            "rows": rows, "secondary_only": secondary}


def _no_docs_reason(tool: str, table) -> str:
    covered = ", ".join(sorted(table.tools()))
    if not tool:
        return ("the SBOM names no generator, so there is no documentation to compare with (the support table "
                f"covers {covered})")
    return f"the support table holds no documentation data for {tool}; it covers {covered}"


def not_run(status: str, reason: str) -> dict:
    """The block written to the report when the check did not run: status `not_evaluated` or `off`."""
    return {"status": status, "reason": reason, "tool": None, "version": None, "docs": None,
            "summary": None, "rows": [], "secondary_only": [], "notes": []}


def _is_github_action(c: dict) -> bool:
    if any(".github/" in str(loc) for loc in c["locations"]):
        return True
    if any("github-action" in v.lower() or "githubaction" in v.lower() for v in c["properties"].values()):
        return True
    return c["purl"].startswith("pkg:github/actions/")


def composition(sbom: dict, cov: dict) -> dict:
    """Count SBOM components per ecosystem and compare with the ecosystems the project uses."""
    types = Counter(purl_type(c["purl"]) or "(no purl)" for c in sbom["components"])
    eco = Counter()
    for c in sbom["components"]:
        t = purl_type(c["purl"])
        if t in PURL_ECOSYSTEM:
            eco[PURL_ECOSYSTEM[t]] += 1
    maybe_cpp = sum(1 for c in sbom["components"]
                    if purl_type(c["purl"]) in VCS_OR_GENERIC and not _is_github_action(c)
                    and c["type"] != "file")
    used: dict = defaultdict(list)
    for r in cov["rows"]:
        if r["needs_review"]:      # scripts found by rules alone do not establish that an ecosystem is in use
            continue
        used["cpp" if r["ecosystem"] == "iot" else r["ecosystem"]].append(r)
    checks = []
    for e, rows in sorted(used.items()):
        strict = eco.get(e, 0)
        observed = strict + (maybe_cpp if e == "cpp" else 0)
        declared = [r["mechanism"] for r in rows if r["verdict"] in ("declared", "partial")]
        status = ("present" if strict else "possible" if observed else
                  "declared-but-empty" if declared else "empty")
        checks.append({"ecosystem": e, "mechanisms_used": [r["mechanism"] for r in rows],
                       "components_typed": strict,
                       "components_generic_or_vcs": maybe_cpp if e == "cpp" else 0,
                       "declared_mechanisms": declared, "status": status})
    return {"total_components": len(sbom["components"]), "by_purl_type": dict(types.most_common()),
            "checks": checks}


def field_notes(cov: dict) -> list[dict]:
    """Explanations for empty license fields that follow from the mechanism alone."""
    notes = []
    for r in cov["rows"]:
        if r["code_in_tree"] is False and r["kind"] != "script" and r["ecosystem"] in ("cpp", "iot"):
            notes.append({
                "field": "Component License", "scope": r["label"],
                "explanation": f"Code brought in through {r['label']} is fetched or installed later. Before build "
                               "the working tree holds no license text for it, so a missing license for these "
                               "components is a limit of the input unless the manifest itself states one."})
        if r["verdict"] in ("declared", "partial") and r["license_declared"] in ("no", "conditional", "mixed"):
            how = {"no": "does not extract a license from this source",
                   "conditional": "extracts a license only under a stated condition",
                   "mixed": "extracts a license from some of these files only"}[r["license_declared"]]
            extra = f" ({r['license_note']})" if r["license_note"] else ""
            notes.append({
                "field": "Component License", "scope": r["label"],
                "explanation": f"Per its docs, {cov['tool']} {how}: {r['label']}{extra}."})
    return notes
