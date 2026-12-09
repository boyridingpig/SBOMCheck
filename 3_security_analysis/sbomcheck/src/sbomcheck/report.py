"""Turn check results into findings and write JSON, SARIF 2.1.0 and Markdown.

report.json is the authoritative output: every finding carries the identifier of the rule it
comes from (`check`), its SBC category (`rule`) and all its instances, each with the JSON Pointer
of the place in the SBOM, the value found there and the reason. report.md is a fixed template with
a summary and a few representative instances per finding. report.sarif uses the rule identifiers
as SARIF rule ids and gives each result its places as logical locations (JSON Pointers) with the
line in the SBOM file.
"""
from __future__ import annotations

import json
import os

from . import __version__
from .conformance import rule_table
from .mechanisms import BY_ID

LEVELS = {"error": 3, "warning": 2, "note": 1}
RULES = {
    "SBC001": "Project uses a dependency mechanism the generator does not declare support for",
    "SBC002": "Generator declares only partial support for a dependency mechanism the project uses",
    "SBC003": "Scripts download or install software; whether these are project dependencies needs review",
    "SBC004": "Generator declares support for a mechanism but the SBOM holds no component of that ecosystem",
    "SBC005": "Project uses C/C++ dependency mechanisms but the SBOM holds no component that could be C/C++",
    "SBC010": "SBOM document field required by the standard is missing or malformed",
    "SBC011": "Component field required by the standard is missing on some or all components",
    "SBC012": "SBOM format cannot express a field the standard asks for",
    "SBC013": "SBOM does not conform to the format version it declares",
    "SBC020": "SBOM is internally inconsistent",
    "SBC021": "SBOM content looks wrong",
    "SBC022": "SBOM quality observation",
    "SBC030": "No documentation data for this exact generator version",
}
# How a result is written in the Result column of report.md. report.json keeps the values on the left.
RESULT_MARK = {"present": "PRESENT", "partial": "PARTIAL", "missing": "MISSING", "malformed": "MALFORMED",
               "unspecified": "UNSPECIFIED", "not expressible": "NOT EXPRESSIBLE", "no components": "NO COMPONENTS"}


def _f(rule, level, message, locations=(), **extra):
    return {"rule": rule, "level": level, "message": message, "locations": list(locations), **extra}


def _examples(instances: list, limit: int = 3) -> str:
    """A few instances in one line: where, and what was found or what is absent."""
    parts = []
    for i in instances[:limit]:
        where = i["pointer"] or "/"
        if i.get("expected") and not i.get("present"):
            what = f"no {i['expected']}"
        elif i.get("observed") is not None:
            what = repr(i["observed"])
            if i.get("rule") == "C-DANGLING-DEP":         # why it does not resolve: undeclared, or declared
                what += f" ({i['reason']})"               # by an object the relationship cannot reference
            elif i.get("reason", "").startswith("CPE format invalid"):
                what += f" ({i['reason']})"               # no other finding says what is wrong with the CPE
        else:
            what = i["reason"]
        parts.append(f"{where}{' (' + i['component'] + ')' if i.get('component') else ''}: {what}")
    return "; ".join(parts)


def build_findings(result: dict) -> list[dict]:
    out = []
    sbom_path = result["run"].get("sbom")
    lines = result.get("_lines") or {}

    def places(instances):
        """The SBOM file with the place of each of the first instances; the file alone when there is none."""
        locs = [{"path": sbom_path, "line": lines.get(i["pointer"], 0), "pointer": i["pointer"]}
                for i in instances[:10]]
        return locs or [{"path": sbom_path, "line": 0}]

    for prof in result.get("conformance") or []:
        tag = prof["profile"]
        for d in prof["document"]:
            common = dict(field=d["field"], check=d["rule"], profile=tag, instances=d["instances"],
                          instance_count=d["instance_count"])
            if d["status"] in ("missing", "malformed"):
                who = ("the person running the generator must supply it" if d["origin"] == "user-supplied"
                       else "the generator is expected to write it")
                why = d["instances"][0]["reason"] if d["instances"] else ""
                out.append(_f("SBC010", "warning",
                              f"[{tag}] {d['label']} is {d['status']}"
                              + (f" ({d['value']})" if d["value"] else "") + (f": {why}" if why else "")
                              + f"; {who}.", places(d["instances"]), **common))
            elif d["status"] == "not_expressible":
                out.append(_f("SBC012", "note",
                              f"[{tag}] {d['label']} cannot be expressed in this SBOM format version.",
                              places(d["instances"]), **common))
        for c in prof["component"]:
            bad = c["missing"] + c["malformed"]
            if c["result"] == "not expressible":
                out.append(_f("SBC012", "note",
                              f"[{tag}] {c['label']} cannot be expressed in this SBOM format version.",
                              places(c["instances"]), field=c["field"], check=c["rule"], profile=tag,
                              instances=c["instances"], instance_count=c["instance_count"]))
            elif bad or c["unspecified"]:
                parts = []
                if c["missing"]:
                    parts.append(f"missing on {c['missing']}")
                if c["malformed"]:
                    parts.append(f"malformed on {c['malformed']}")
                if c["unspecified"]:
                    parts.append(f"marked NOASSERTION on {c['unspecified']}")
                out.append(_f("SBC011", "warning" if bad else "note",
                              f"[{tag}] {c['label']}: {', '.join(parts)} of {c['total']} components. "
                              f"For example {_examples(c['instances'], 2)}.", places(c["instances"]),
                              field=c["field"], check=c["rule"], profile=tag, instances=c["instances"],
                              instance_count=c["instance_count"]))
    here = [{"path": sbom_path, "line": 0}]
    table = rule_table()["rules"]
    for i in (result.get("format") or []) + (result.get("consistency") or []):
        level = {"error": "error", "suspicious": "warning", "info": "note"}[i["kind"]]
        ex = f" For example {_examples(i['instances'])}." if i["instances"] else ""
        # Q-ROOT-ONLY is one statement about the whole document: a count and an example add nothing to it.
        text = i["message"] if i["rule"] == "Q-ROOT-ONLY" else f"{i['message'].rstrip('.')} ({i['count']}).{ex}"
        out.append(_f(table[i["rule"]]["class"], level, text,
                      places(i["instances"]), check=i["rule"], instances=i["instances"],
                      instance_count=i["count"]))
    cov = result.get("coverage")
    if cov and cov["rows"]:
        tv = f"{cov['tool']} {cov['version'] or ''}".strip()
        if cov["rows"] and not cov["rows"][0]["exact_version"] and cov["rows"][0]["docs_version"]:
            out.append(_f("SBC030", "note",
                          f"No documentation data for {tv}; the docs of {cov['tool']} "
                          f"{cov['rows'][0]['docs_version']} were used instead."))
        for r in cov["rows"]:
            locs = [{"path": x["path"], "line": x["line"]} for x in r["locations"][:3]]
            unit = "directory" if r["kind"] == "directory" else "file(s)"
            where = f"{r['files']} {unit}, e.g. {r['locations'][0]['path']}" + (
                f":{r['locations'][0]['line']}" if r["locations"][0]["line"] else "")
            if r["verdict"] == "gap" and r["needs_review"]:
                out.append(_f("SBC003", "note",
                              f"{r['label']} found in {where}. Rules cannot tell whether these commands fetch "
                              f"project dependencies; {tv} does not declare reading them.", locs,
                              mechanism=r["mechanism"]))
            elif r["verdict"] == "gap":
                why = {"not-declared": "its documentation does not mention it",
                       "no": "its documentation says it is not parsed",
                       "needs-build": "its documentation says a configured build tree is required",
                       "not-in-dir-scan": "its documentation declares it only for image scans"}[r["declared"]]
                alt = f" Declared by: {', '.join(r['alternatives'])}." if r["alternatives"] else ""
                out.append(_f("SBC001", "warning",
                              f"The project uses {r['label']} ({where}). {tv} does not declare support before "
                              f"build: {why}. This is a statement about the documentation; whether the SBOM holds what "
                              f"is brought in this way was not checked.{alt}",
                              locs, mechanism=r["mechanism"]))
            elif r["verdict"] == "partial":
                out.append(_f("SBC002", "note",
                              f"The project uses {r['label']} ({where}). {tv} declares partial support: "
                              f"{r['note'] or 'see the cited documentation'}.", locs, mechanism=r["mechanism"]))
    comp = result.get("composition")
    if comp:
        for c in comp["checks"]:
            if c["status"] == "declared-but-empty":
                names = ", ".join(BY_ID[m].label for m in c["declared_mechanisms"])
                out.append(_f("SBC004", "warning",
                              f"The generator's docs declare support for {names}, but the SBOM holds no "
                              f"{c['ecosystem']} component. Extraction may have failed or an option may be off.", here))
            elif c["status"] == "empty" and c["ecosystem"] == "cpp":
                out.append(_f("SBC005", "warning",
                              f"The project uses {len(c['mechanisms_used'])} C/C++ dependency mechanism(s), but none "
                              f"of the SBOM's {comp['total_components']} components has a C/C++ package type or a "
                              "generic/VCS identifier.", here))
    for n, f in enumerate(out, 1):
        f["id"] = f"F{n:03d}"
    return out


def exit_code(findings: list[dict], fail_on: str) -> int:
    if fail_on == "never":
        return 0
    return 1 if any(LEVELS[f["level"]] >= LEVELS[fail_on] for f in findings) else 0


def to_sarif(result: dict) -> dict:
    """SARIF 2.1.0. ruleId is the specific rule (for example CISA-TIMESTAMP); its SBC category, kind and
    basis are in the rule's properties. Each result names its places as JSON Pointers into the SBOM."""
    table = rule_table()["rules"]
    ids = sorted({f.get("check") or f["rule"] for f in result["findings"]})
    rules = []
    for rid in ids:
        entry = table.get(rid)
        if entry:
            rules.append({"id": rid, "shortDescription": {"text": entry["condition"]},
                          "properties": {"category": entry["class"], "kind": entry["kind"],
                                         "standard": entry.get("standard"), "clause": entry.get("clause")}})
        else:
            rules.append({"id": rid, "shortDescription": {"text": RULES.get(rid, rid)}})
    results = []
    for f in result["findings"]:
        locs = []
        for loc in f["locations"]:
            if not loc.get("path"):
                continue
            entry = {"physicalLocation": {"artifactLocation": {"uri": loc["path"]},
                                          **({"region": {"startLine": loc["line"]}} if loc.get("line") else {})}}
            if loc.get("pointer") is not None:
                entry["logicalLocations"] = [{"fullyQualifiedName": loc["pointer"] or "/", "kind": "member"}]
            locs.append(entry)
        results.append({"ruleId": f.get("check") or f["rule"], "level": f["level"],
                        "message": {"text": f["message"]}, **({"locations": locs} if locs else {}),
                        "properties": {"category": f["rule"], "profile": f.get("profile"),
                                       "instanceCount": f.get("instance_count")}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "sbomcheck", "version": __version__,
                                      "informationUri": "https://github.com/",
                                      "rules": rules}},
                  "invocations": [{"executionSuccessful": True, "endTimeUtc": result["run"]["date"]}],
                  "properties": {"input": result["run"]["input"],
                                 "inputIdentity": result["run"].get("input_identity"),
                                 "pipeline": result["run"].get("pipeline"),
                                 "generator": ({k: result["run"]["generator"][k] for k in ("tool", "version", "format")}
                                               if result["run"].get("generator") else None)},
                  "results": results}],
    }


def _cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ") if text not in (None, "") else "-"


def component_count(summ: dict) -> str:
    """The number of components with its two parts, the same text in the terminal summary and in report.md.
    The total counts the described (root) component; additional is every other component that is checked,
    the ones nested in the described component included. They are not called dependencies: a component
    record does not have to take part in a declared dependency relationship."""
    return f"{summ['components']} (root: {summ['root_components']}, additional: {summ['additional_components']})"


def to_markdown(result: dict) -> str:
    L: list[str] = []
    run, summ = result["run"], result["sbom_summary"]
    L.append("# SBOM check report\n")
    L.append("## 1. What was checked\n")
    L.append("| | |\n|---|---|")
    L.append(f"| Input | `{_cell(run['input'])}` |")
    src = run.get("source")
    if src:
        L.append(f"| Source | `git clone --depth 1` of `{_cell(src['clone_url'])}`"
                 + (f", branch `{_cell(src['branch'])}`" if src.get("branch") else "") + " |")
        L.append(f"| Commit | `{src['commit']}` |")
    ident = run.get("input_identity") or {}
    if ident.get("sha256"):
        L.append(f"| Input SHA-256 | `{ident['sha256']}` |")
    elif ident.get("tree_sha256"):
        L.append(f"| Input tree SHA-256 | `{ident['tree_sha256']}` ({ident['files']} files"
                 + (", `.git` left out" if src else "") + ") |")
    gen = run.get("generator")
    if gen:
        L.append(f"| Generator chosen | {gen['tool']} {gen['version']} (binary from {gen['binary_source']}) |")
        L.append(f"| Format chosen | {gen['format']} |")
        L.append(f"| Command | `{_cell(' '.join(gen['command']))}` |")
        if gen.get("source_context"):
            repo = gen["source_context"]["placeholder_repository"]
            L.append(f"| Source version control | none. {gen['tool']} was given a placeholder Git context: URL "
                     f"`{_cell(repo['url'])}`, revision `{repo['revision'] or '(none)'}` "
                     f"({repo['revision_source']}) |")
        if gen.get("issues"):
            L.append(f"| Generator issues | {len(gen['issues'])}, for example: {_cell(gen['issues'][0]['message'][:200])} "
                     "(all in generator.log) |")
    L.append(f"| SBOM file | `{_cell(run['sbom'])}` |")
    L.append(f"| SBOM format | {summ['format']} {summ['spec_version']} |")
    tools = ", ".join(f"{t['name']} {t['version']}".strip() for t in summ["tools"]) or "-"
    L.append(f"| Tool recorded in the SBOM | {_cell(tools)} |")
    L.append(f"| Components | {component_count(summ)} |")
    L.append(f"| Checked on | {run['date']} |")
    L.append(f"| Checked by | sbomcheck {result['sbomcheck_version']} |\n")

    n = 2
    for p in result["conformance"]:
        L.append(f"## {n}. {p['short_title']}\n")
        L.append("| # | Field | Rule | Minimum element | Read from | Result | Detail |")
        L.append("|---|---|---|---|---|---|---|")
        for i, r in enumerate(p["rows"] + p["other_fields"], 1):
            L.append(f"| {i} | {r['label']} | {r['rule']} | {r['minimum']} | `{_cell(r['where'])}` | {RESULT_MARK[r['result']]} | {_cell(r['detail'])} |")
        L.append("")
        n += 1

    L.append(f"## {n}. Format Issues\n")
    issues = (result.get("format") or []) + (result.get("consistency") or [])
    if not issues:
        L.append("No issue found.\n")
    else:
        L.append("| Rule | Kind | Count | Finding | Examples |\n|---|---|---|---|---|")
        for i in issues:
            L.append(f"| {i['rule']} | {i['kind']} | {i['count']} | {_cell(i['message'])} | {_cell(', '.join(map(str, i['examples'][:3])))} |")
        L.append("")
    n += 1

    cov = result.get("coverage")
    if cov:
        L.append(f"## {n}. Dependency mechanisms of the project and the generator's documentation\n")
        L.extend(_coverage_section(cov))
        n += 1

    L.append(f"## {n}. Findings\n")
    counts = {lv: sum(1 for f in result["findings"] if f["level"] == lv) for lv in LEVELS}
    L.append(f"{counts['error']} error, {counts['warning']} warning, {counts['note']} note.\n")
    for f in result["findings"]:
        rid = f"{f['check']} ({f['rule']})" if f.get("check") else f["rule"]
        L.append(f"- `{f['id']}` **{f['level']}** {rid}: {f['message']}")
    L.append("")
    L.append("Rule identifiers are explained in the rule mapping table (`sbomcheck rules`). report.json lists every "
             "instance of every finding with its JSON Pointer into the SBOM.")
    return "\n".join(L) + "\n"


DECLARED_MEANS = (
    ("yes", "the documentation declares that the generator reads it"),
    ("partial", "the documentation declares it with a stated limit"),
    ("not-declared", "the documentation of that version does not mention it"),
    ("no", "the documentation says it is not parsed"),
    ("needs-build", "the documentation says a configured build tree is required"),
    ("not-in-dir-scan", "the documentation declares it only for image scans"),
    ("unknown-tool", "the support table has no documentation data for the generator"),
)


def _docs_read(cov: dict) -> str:
    d = cov["docs"]
    ref = ", ".join(x for x in (d["repository"], f"tag {d['tag']}" if d["tag"] else "",
                                 f"commit {d['commit'][:12]}" if d["commit"] else "") if x)
    also = "".join(f", with {k} {v['tag']} (commit {v['commit'][:12]}), which that release pins"
                   for k, v in (d.get("depends_on") or {}).items())
    return f"{d['tool']} {d['version']}" + (f" ({ref})" if ref else "") + also


def coverage_line(cov: dict) -> str:
    """One line for the terminal summary."""
    if cov["status"] == "off":
        return "not run (--no-coverage)"
    if cov["status"] == "not_evaluated":
        return "not evaluated: no source tree was given (--source DIR)"
    s = cov["summary"]
    if cov["status"] == "not_compared":
        return f"{s['mechanisms']} found in the source; not compared with documentation: {cov['reason']}"
    return (f"{s['mechanisms']} found in the source; documentation of {cov['docs']['tool']} {cov['docs']['version']}: "
            f"{s['declared']} declared, {s['partial']} partial, {s['gap']} not declared")


def _coverage_section(cov: dict) -> list[str]:
    L = ["This comparison is not part of the NTIA / CISA minimum-element results above and does not count "
         "towards them.\n"]
    if cov["status"] == "off":
        return L + ["Not run: turned off with `--no-coverage`.\n"]
    if cov["status"] == "not_evaluated":
        return L + [f"Not evaluated: {cov['reason']}. The comparison needs the source tree of the software; "
                    "give it with `--source DIR`.\n"]
    tv = f"{cov['tool']} {cov['version'] or '(no version stated)'}" if cov["tool"] else "not named in the SBOM"
    L.append(f"- Generator: {tv}")
    if cov["status"] == "not_compared":
        L.append(f"- Documentation read: none. Not compared: {cov['reason']}. The mechanisms found in the source "
                 "are listed below without a statement about the generator.")
    else:
        d = cov["docs"]
        other = "" if d["exact_version"] else (f". The support table has no data for {tv}; the documentation of "
                                               f"{d['tool']} {d['version']} was read instead")
        L.append(f"- Documentation read: {_docs_read(cov)}; {d['kind']}{other}")
    L.append("- Mechanisms are recognised in the source tree by file name and pattern rules. Individual "
             "dependencies are not enumerated.\n")
    if not cov["rows"]:
        L.append("No dependency mechanism was recognised in the main part of the source tree.\n")
    else:
        L.append("| Mechanism | Evidence in the source | Files | Generator documentation | Basis in the documentation |")
        L.append("|---|---|---|---|---|")
        for r in cov["rows"]:
            shown = r["locations"][:3]
            where = ", ".join(f"`{x['path']}" + (f":{x['line']}`" if x["line"] else "`") for x in shown)
            if r["files"] > len(shown):
                where += f" (+{r['files'] - len(shown)} more)"
            decl = f"`{r['declared']}`" + (" (review)" if r["needs_review"] else "")
            L.append(f"| {r['label']} | {where} | {r['files']} | {decl} | {_cell(r['basis']) or '-'} |")
        L.append("")
        used = [d for d, _ in DECLARED_MEANS if any(r["declared"] == d for r in cov["rows"])]
        L.append("; ".join(f"`{d}`: {why}" for d, why in DECLARED_MEANS if d in used) + "."
                 + (" `(review)`: found in a script; the rules cannot tell whether its commands fetch dependencies "
                    "of the project." if any(r["needs_review"] for r in cov["rows"]) else "") + "\n")
    if cov["secondary_only"]:
        L.append("Found only under test, CI or vendored paths and not compared: "
                 + ", ".join(f"{x['label']} ({sum(x['files'].values())})" for x in cov["secondary_only"]) + ".\n")
    return L


def write_all(result: dict, out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    paths = {k: os.path.join(out_dir, f"report.{k}") for k in ("json", "sarif", "md")}
    with open(paths["json"], "w", encoding="utf8") as fh:
        json.dump({k: v for k, v in result.items() if not k.startswith("_")}, fh, indent=2, ensure_ascii=False)
    with open(paths["sarif"], "w", encoding="utf8") as fh:
        json.dump(to_sarif(result), fh, indent=2)
    with open(paths["md"], "w", encoding="utf8") as fh:
        fh.write(to_markdown(result))
    return paths
