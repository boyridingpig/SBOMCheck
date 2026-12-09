#!/usr/bin/env python3
"""Evaluate rule judgements on the labelled samples (1_analysis_object/sbomcheck/rule_cases).

The question answered here is "does a checker report that an SBOM violates a rule, at the place where
it does" - not which dependencies a project has. The expected outcomes are the hand-written labels in
labels.csv; nothing in this script derives an expectation from a checker's output.

  run_rule_cases.py <rule_cases dir> <out dir> [--previous SRC ...] [--baselines DIR]

  --previous SRC    src/ directory of an earlier sbomcheck (for the before/after comparison);
                    may be given more than once, one per earlier version
  --baselines DIR   directory prepared by fetch_baselines.py (sbomqs, ntia-checker, cyclonedx-cli,
                    sbom-utility); a tool that is not there is recorded as "not run"

Unit of the counts: one (sample, rule) pair. A pair is positive when the label says the rule is violated
or left unasserted in that sample (labels `violation`, `unspecified`), negative otherwise.
  TP  labelled positive, reported        FN  labelled positive, not reported
  FP  labelled negative, reported        TN  labelled negative, not reported
Pairs left out of the counts, each listed in the result files:
  - pairs the labels mark `unscored` (the correct outcome is a matter of interpretation);
  - pairs labelled `not_expressible`: whether a field the format cannot carry counts as a violation is a
    reading of the standard, so they are compared by status only (status_agreement.csv);
  - for an external checker, rules it does not implement and formats it does not read;
  - for any tool, samples it could not read (it gave no verdict on any rule); could_not_read.csv lists them.
Samples of the group `version` are not rule cases; version_gate.csv records what each tool did with them.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
POSITIVE = ("violation", "unspecified")
FORMAT_RULES = ("FMT-SCHEMA", "FMT-TIMESTAMP", "C-DUP-REF", "C-DANGLING-DEP", "C-HASH-LENGTH", "C-PURL-SYNTAX")

# ---------------------------------------------------------------------------------------- baselines
# What each external tool checks, and which of the scored rules that corresponds to. A rule that is not
# listed for a tool is not implemented by it and is never counted against it.
SBOMQS_2021 = {"Author": "NTIA-AUTHOR", "Timestamp": "NTIA-TIMESTAMP", "Dependencies": "NTIA-DEPENDENCY",
               "Package Name": "NTIA-COMPONENT-NAME", "Package Supplier": "NTIA-SUPPLIER-NAME",
               "Package Version": "NTIA-COMPONENT-VERSION", "Other Uniq IDs": "NTIA-UNIQUE-ID"}
SBOMQS_2026 = {"Author": "CISA-AUTHOR", "Signature": "CISA-AUTHOR-SIGNATURE", "Data Format": "CISA-FORMAT-NAME",
               "Spec Version": "CISA-FORMAT-VERSION", "Generation Context": "CISA-GENERATION-CONTEXT",
               "Timestamp": "CISA-TIMESTAMP", "Tool Name": "CISA-TOOL-NAME", "Tool Version": "CISA-TOOL-VERSION",
               "SBOM Version": "CISA-SBOM-VERSION", "Name": "CISA-COMPONENT-NAME", "Version": "CISA-COMPONENT-VERSION",
               "Producer": "CISA-PRODUCER", "Unique ID": "CISA-IDENTIFIERS", "Hash Value": "CISA-HASH-VALUE",
               "Hash Algorithm": "CISA-HASH-ALGORITHM", "License": "CISA-LICENSE", "Relationships": "CISA-DEPENDENCY"}
NTIA_CHECKER = {"authorNameProvided": "NTIA-AUTHOR", "timestampProvided": "NTIA-TIMESTAMP",
                "dependencyRelationshipsProvided": "NTIA-DEPENDENCY", "componentNames": "NTIA-COMPONENT-NAME",
                "componentVersions": "NTIA-COMPONENT-VERSION", "componentIdentifiers": "NTIA-UNIQUE-ID",
                "componentSuppliers": "NTIA-SUPPLIER-NAME"}

BASELINES = {
    "sbomqs": {
        "title": "sbomqs (Interlynk)", "formats": ("CycloneDX", "SPDX"),
        "rules": sorted(set(SBOMQS_2021.values()) | set(SBOMQS_2026.values())),
        "how": "`sbomqs compliance --ntia-2021 --json` for the NTIA rules and `sbomqs compliance --cisa-2026 --json` "
               "(its CISA 2026 report; `--ntia` is the same report) for the CISA rules. A rule is reported for a "
               "document when any element of the matching data field scores below 10.",
    },
    "ntia-checker": {
        "title": "ntia-conformance-checker (SPDX project)", "formats": ("SPDX",),
        "rules": sorted(set(NTIA_CHECKER.values())) + ["C-DANGLING-DEP"],
        "how": "`ntia-checker -r json`. A rule is reported when the matching field of its NTIA verdict is false or "
               "lists components; its dependency check is one verdict for the document. C-DANGLING-DEP is its "
               "graph validation's unknown pointers. Its floating-component count is not part of its NTIA "
               "verdict and is not used. A document its SPDX parser rejects gets no rule verdict.",
    },
    "cyclonedx-cli": {
        "title": "cyclonedx-cli validate (CycloneDX project)", "formats": ("CycloneDX",),
        "rules": ["DOCUMENT-VALID"], "covers": ("FMT-SCHEMA", "FMT-TIMESTAMP"),
        "how": "`cyclonedx validate --input-format json --input-version <declared> --fail-on-errors`: one verdict "
               "for the document, from the official JSON schema of the declared version.",
    },
    "sbom-utility": {
        "title": "sbom-utility validate (CycloneDX project)", "formats": ("CycloneDX", "SPDX"),
        "rules": ["DOCUMENT-VALID"], "covers": ("FMT-SCHEMA", "FMT-TIMESTAMP"),
        "covers_by_format": {"SPDX": ("FMT-SCHEMA",)},      # the SPDX 2.3 JSON schema does not constrain `created`
        "how": "`sbom-utility validate -i <file>`: one verdict for the document, from the JSON schema of the "
               "declared format and version.",
    },
    "ntia-checker-validation": {
        "title": "spdx-tools validation, as run by ntia-conformance-checker", "formats": ("SPDX",),
        "rules": ["DOCUMENT-VALID"], "covers": FORMAT_RULES,
        "how": "The parsing errors and validation messages `ntia-checker -r json` prints (SPDX's Python library): "
               "one verdict for the document.",
    },
}


def read_labels(cases_dir: str):
    samples, order = {}, []
    with open(os.path.join(cases_dir, "labels.csv"), encoding="utf8", newline="") as fh:
        for r in csv.DictReader(fh):
            s = samples.get(r["sample"])
            if s is None:
                s = samples[r["sample"]] = {"sample": r["sample"], "format": r["format"], "group": r["group"],
                                            "pair": r["pair"], "regression": r["regression"], "basis": r["basis"],
                                            "expect": {}, "unscored": set(), "refused": False}
                order.append(r["sample"])
            if r["expected"] == "pass":
                continue
            if r["expected"] == "unscored":
                s["unscored"].add(r["rule"])
            elif r["expected"] == "refused":
                s["refused"] = True
            else:
                s["expect"].setdefault(r["rule"], []).append((r["expected"], r["pointer"]))
    return [samples[n] for n in order]


def scored_rules(cases_dir: str) -> list[str]:
    """The scored rule list is part of the labelled set (build_cases.py), read without running it."""
    text = open(os.path.join(cases_dir, "build_cases.py"), encoding="utf8").read()
    block = text[text.index("SCORED = ["):]
    return json.loads(block[len("SCORED = "):block.index("]") + 1])


def related(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/") or a == "" or b == ""


def klass(status: str) -> str:
    return {"missing": "violation", "malformed": "violation", "violation": "violation",
            "unspecified": "unspecified", "not_expressible": "not_expressible"}.get(status, "violation")


def run(cmd, env=None, timeout=300):
    t0 = time.monotonic()
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return p, time.monotonic() - t0


# ---------------------------------------------------------------------------------------- adapters
def sbomcheck(src: str, sample_path: str, work: str, rule_of_label: dict) -> dict:
    """Run one sbomcheck (the current one or an earlier one) on a sample and read its report.json."""
    out = tempfile.mkdtemp(dir=work)
    env = {**os.environ, "PYTHONPATH": src}
    p, seconds = run([sys.executable, "-m", "sbomcheck.cli", "check", sample_path, "--out-dir", out, "--quiet"], env)
    report = os.path.join(out, "report.json")
    if not os.path.exists(report):
        status = json.load(open(os.path.join(out, "status.json"), encoding="utf8"))
        return {"seconds": seconds, "refused": status.get("failed_step") == "parse", "error": status.get("error"),
                "rules": {}}
    d = json.load(open(report, encoding="utf8"))
    rules: dict[str, list] = {}
    for prof in d["conformance"]:
        for row in prof["rows"]:
            rid = row.get("rule") or rule_of_label.get((prof["profile"], row["label"]))
            if rid is None or row["result"] in ("present", "no components"):
                continue
            if "instances" in row:
                for i in row["instances"]:
                    rules.setdefault(rid, []).append((klass(i["status"]), i["pointer"]))
            else:                       # an earlier version: one verdict per row, no place
                k = {"unspecified": "unspecified", "not expressible": "not_expressible"}.get(row["result"], "violation")
                rules.setdefault(rid, []).append((k, None))
    for issue in d.get("format", []) + d["consistency"]:
        for i in issue.get("instances") or [{"status": "violation", "pointer": None}]:
            rules.setdefault(issue["rule"], []).append((klass(i["status"]), i["pointer"]))
    return {"seconds": seconds, "refused": False, "error": None, "rules": rules}


def _json_after_log(text: str):
    """sbomqs prints log lines before its JSON document."""
    at = 0 if text.startswith("{") else text.find("\n{\n") + 1
    return json.loads(text[at:])


def sbomqs_reported(report: dict, mapping: dict) -> dict:
    """{rule: [("violation", None), ...]} from one sbomqs compliance report.

    The unit of comparison is one SBOM and one rule: sbomqs scores every element of a data field (the
    document, or each component), and the rule counts as reported when any of them scores below 10."""
    rules: dict = {}
    for e in report.get("sections") or []:
        rid = mapping.get(e["section_data_field"])
        if rid and e["score"] < 10:
            rules.setdefault(rid, []).append(("violation", None))
    return rules


def sbomqs(binary: str, sample_path: str, work: str) -> dict:
    rules, seconds = {}, 0.0
    for flag, mapping in (("--ntia-2021", SBOMQS_2021), ("--cisa-2026", SBOMQS_2026)):
        p, s = run([binary, "compliance", flag, "--json", sample_path])
        seconds += s
        try:
            d = _json_after_log(p.stdout)
        except ValueError:
            return {"seconds": seconds, "refused": True, "error": (p.stderr or p.stdout).strip()[-300:], "rules": {}}
        rules.update(sbomqs_reported(d, mapping))
    return {"seconds": seconds, "refused": False, "error": None, "rules": rules}


def ntia_checker(binary: str, sample_path: str, work: str) -> dict:
    p, seconds = run([binary, "-r", "json", "-q", sample_path])
    try:
        d = json.loads(p.stdout[p.stdout.index("{"):])
    except ValueError:
        return {"seconds": seconds, "refused": True, "error": (p.stderr or p.stdout).strip()[-300:], "rules": {},
                "invalid": None}
    invalid = bool(d.get("parsingError") or d.get("validationMessages"))
    if d.get("parsingError"):
        return {"seconds": seconds, "refused": False, "no_verdict": True, "error": "; ".join(d["parsingError"])[:300],
                "rules": {}, "invalid": True}
    rules = {}
    for key, rid in NTIA_CHECKER.items():
        v = d.get(key)
        bad = (v is False) if isinstance(v, bool) else bool(v and v.get("nonconformantComponents"))
        if bad:
            rules.setdefault(rid, []).append(("violation", None))
    graph = d.get("graphValidation") or {}
    if (graph.get("unknownPointers") or {}).get("hasUnknownPointers"):
        rules.setdefault("C-DANGLING-DEP", []).append(("violation", None))
    return {"seconds": seconds, "refused": False, "error": None, "rules": rules, "invalid": invalid,
            "messages": [str(m)[:200] for m in d.get("validationMessages") or []][:5]}


def cyclonedx_cli(binary: str, sample_path: str, work: str) -> dict:
    version = json.load(open(sample_path, encoding="utf8")).get("specVersion", "")
    p, seconds = run([binary, "validate", "--input-file", sample_path, "--input-format", "json",
                      "--input-version", "v" + version.replace(".", "_"), "--fail-on-errors"])
    text = p.stdout + p.stderr
    if "BOM validated successfully" in text:
        return {"seconds": seconds, "refused": False, "error": None, "invalid": False, "rules": {}}
    if "BOM is not valid" in text:
        return {"seconds": seconds, "refused": False, "error": None, "invalid": True, "rules": {},
                "messages": [text.strip()[-300:]]}
    return {"seconds": seconds, "refused": True, "error": text.strip()[-300:], "invalid": None, "rules": {}}


def sbom_utility(binary: str, sample_path: str, work: str) -> dict:
    p, seconds = run([binary, "validate", "-i", sample_path, "--quiet"])
    text = p.stdout + p.stderr
    if p.returncode == 0:
        return {"seconds": seconds, "refused": False, "error": None, "invalid": False, "rules": {}}
    if p.returncode == 2 or "invalid" in text.lower():
        return {"seconds": seconds, "refused": False, "error": None, "invalid": True, "rules": {},
                "messages": [text.strip()[:300]]}
    return {"seconds": seconds, "refused": True, "error": text.strip()[-300:], "invalid": None, "rules": {}}


def tool_version(cmd) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unknown ({exc})"
    lines = [ln.strip() for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]
    for ln in lines:
        if any(ch.isdigit() for ch in ln) and not set(ln) <= set(" _/\\|()-'`.,"):
            return ln[:120]
    return lines[-1][:120] if lines else "unknown"


# ---------------------------------------------------------------------------------------- scoring
def ratio(a, b):
    return "" if not b else f"{a / b:.3f}"


def counts_row(c):
    return {**c, "precision": ratio(c["TP"], c["TP"] + c["FP"]), "recall": ratio(c["TP"], c["TP"] + c["FN"])}


def outcome(expected_pos: bool, reported: bool) -> str:
    return ("TP" if reported else "FN") if expected_pos else ("FP" if reported else "TN")


def rule_outcome(sample: dict, result: dict, rid: str) -> str:
    """How one tool's result for one sample and one rule is counted. Every rule a tool implements goes
    through here; a pair is left out of the counts only for the four reasons below."""
    kinds = {k for k, _ in sample["expect"].get(rid, [])}
    if result.get("no_verdict") or result["refused"]:
        return "no verdict"                     # the tool could not read the sample
    if rid in sample["unscored"]:
        return "unscored"                       # the correct outcome is a reading of the standard
    if "not_expressible" in kinds:
        return "status only"                    # the format version has no element for the field
    reported = any(k in POSITIVE for k, _ in result["rules"].get(rid, []))
    return outcome(bool(kinds & set(POSITIVE)), reported)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("cases")
    ap.add_argument("out")
    ap.add_argument("--previous", action="append", default=[], help="src/ directory of an earlier sbomcheck; "
                    "repeatable")
    ap.add_argument("--baselines", help="directory prepared by fetch_baselines.py")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    samples = read_labels(a.cases)
    scored = scored_rules(a.cases)
    sys.path.insert(0, SRC)
    from sbomcheck import __version__, conformance
    rule_of_label = {(prof, label): rid for prof, spec in conformance.PROFILES.items()
                     for _f, label, rid in spec["fields"]}
    work = tempfile.mkdtemp(prefix="sbomcheck-rules-")

    tools = {"sbomcheck": {"title": f"sbomcheck {__version__}", "formats": ("CycloneDX", "SPDX"), "rules": scored,
                           "run": lambda p: sbomcheck(SRC, p, work, rule_of_label),
                           "version": __version__, "command": "sbomcheck check <sample> --out-dir <dir> --quiet"}}
    not_run = {}
    for src in a.previous:
        env = {**os.environ, "PYTHONPATH": src}
        probe = subprocess.run([sys.executable, "-c", "import sbomcheck, sbomcheck.conformance as c; "
                                "print(sbomcheck.__version__); print(hasattr(c, 'check_format'))"], env=env,
                               capture_output=True, text=True).stdout.split()
        v, has_format_rules = probe[0], probe[1] == "True"
        old_rules = scored if has_format_rules else [r for r in scored if r not in ("FMT-SCHEMA", "FMT-TIMESTAMP")]
        tools[f"sbomcheck-{v}"] = {"title": f"sbomcheck {v} (earlier version)",
                                   "formats": ("CycloneDX", "SPDX"), "rules": old_rules,
                                   "run": (lambda p, src=src: sbomcheck(src, p, work, rule_of_label)), "version": v,
                                   "command": "the same command, run from the earlier source tree",
                                   "note": "" if has_format_rules else
                                           "FMT-SCHEMA and FMT-TIMESTAMP did not exist in that version"}
    if not a.previous:
        not_run["sbomcheck (earlier version)"] = "no --previous source directory was given"
    found = {}
    if a.baselines:
        manifest = os.path.join(a.baselines, "baselines.json")
        if os.path.exists(manifest):
            found = json.load(open(manifest, encoding="utf8"))
    adapters = {"sbomqs": sbomqs, "ntia-checker": ntia_checker, "cyclonedx-cli": cyclonedx_cli,
                "sbom-utility": sbom_utility}
    for name, fn in adapters.items():
        entry = found.get(name)
        if not entry or not os.path.exists(entry["binary"]):
            not_run[name] = "not installed (see fetch_baselines.py)"
            continue
        tools[name] = {**BASELINES[name], "version": entry["version"], "command": BASELINES[name]["how"],
                       "run": (lambda p, fn=fn, b=entry["binary"]: fn(b, p, work))}
    if "ntia-checker" in tools:
        tools["ntia-checker-validation"] = {**BASELINES["ntia-checker-validation"], "derived_from": "ntia-checker",
                                            "version": tools["ntia-checker"]["version"],
                                            "command": BASELINES["ntia-checker-validation"]["how"]}

    # ------------------------------------------------------------------ run every tool on every sample
    raw: dict[str, dict] = {t: {} for t in tools}
    for s in samples:
        path = os.path.join(a.cases, "samples", s["sample"])
        for t, spec in tools.items():
            if s["format"] not in spec["formats"]:
                continue
            if spec.get("derived_from"):
                raw[t][s["sample"]] = raw[spec["derived_from"]][s["sample"]]
            else:
                raw[t][s["sample"]] = spec["run"](path)
    shutil.rmtree(work, ignore_errors=True)

    rule_cases = [s for s in samples if not s["refused"]]
    results, metrics, per_pair = [], [], {}
    for t, spec in tools.items():
        document_level = spec["rules"] == ["DOCUMENT-VALID"]
        tally = {}
        for s in rule_cases:
            r = raw[t].get(s["sample"])
            if r is None:
                continue
            if document_level:
                if r.get("invalid") is None:
                    results.append({"tool": t, "sample": s["sample"], "rule": "DOCUMENT-VALID", "expected": "",
                                    "reported": "", "outcome": "no verdict", "note": r.get("error") or ""})
                    continue
                covers = spec.get("covers_by_format", {}).get(s["format"], spec["covers"])
                covered = [x for x in covers if any(k in POSITIVE for k, _ in s["expect"].get(x, []))]
                other = [x for x, lst in s["expect"].items() if x not in covers and any(k in POSITIVE for k, _ in lst)]
                if (set(covers) | {"DOCUMENT-VALID"}) & s["unscored"]:
                    o = "unscored"           # also when the labels leave the document-level verdict itself open
                elif r["invalid"] and not covered and other:
                    o = "extra"            # it flagged a labelled problem outside the rules it is compared on
                else:
                    o = outcome(bool(covered), bool(r["invalid"]))
                results.append({"tool": t, "sample": s["sample"], "rule": "DOCUMENT-VALID",
                                "expected": "+".join(covered) or "valid", "reported": "invalid" if r["invalid"] else "valid",
                                "outcome": o, "note": "; ".join(r.get("messages") or [])[:300] if o in ("FP", "extra") else
                                ("also labelled: " + "+".join(other) if other and o == "TN" else "")})
                if o in ("TP", "FP", "FN", "TN"):
                    c = tally.setdefault("DOCUMENT-VALID", {"TP": 0, "FP": 0, "FN": 0, "TN": 0})
                    c[o] += 1
                    per_pair[(t, s["sample"], "DOCUMENT-VALID")] = o
                continue
            for rid in spec["rules"]:
                exp = s["expect"].get(rid, [])
                kinds = {k for k, _ in exp}
                got = r["rules"].get(rid, [])
                got_kinds = sorted({k for k, _ in got})
                o = rule_outcome(s, r, rid)
                results.append({"tool": t, "sample": s["sample"], "rule": rid,
                                "expected": "+".join(sorted(kinds)) or "pass", "reported": "+".join(got_kinds) or "pass",
                                "outcome": o, "note": (r.get("error") or "") if o == "no verdict" else ""})
                if o in ("TP", "FP", "FN", "TN"):
                    tally.setdefault(rid, {"TP": 0, "FP": 0, "FN": 0, "TN": 0})[o] += 1
                    per_pair[(t, s["sample"], rid)] = o
        total = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for rid in (["DOCUMENT-VALID"] if document_level else spec["rules"]):
            c = tally.get(rid)
            if not c:
                continue
            for k in total:
                total[k] += c[k]
            metrics.append({"tool": t, "rule": rid, "pairs": sum(c.values()), **counts_row(c)})
        metrics.append({"tool": t, "rule": "(all its rules)", "pairs": sum(total.values()), **counts_row(total)})

    # ------------------------------------------------------------------ the same pairs, tool against tool
    def doc_verdict(tool, s, covers):
        r = raw[tool].get(s["sample"])
        if r is None or r["refused"]:
            return None
        return any(k in POSITIVE for x in covers for k, _ in r["rules"].get(x, []))

    common = []
    for t, spec in tools.items():
        if t.startswith("sbomcheck"):
            continue
        document_level = spec["rules"] == ["DOCUMENT-VALID"]
        row = {"baseline": t, "pairs": 0}
        tallies = {n: {"TP": 0, "FP": 0, "FN": 0, "TN": 0} for n in [t] + [x for x in tools if x.startswith("sbomcheck")]}
        for (tool, sample, rid), o in per_pair.items():
            if tool != t:
                continue
            s = next(x for x in rule_cases if x["sample"] == sample)
            row["pairs"] += 1
            tallies[t][o] += 1
            for mine in tallies:
                if mine == t:
                    continue
                if document_level:
                    covers = [x for x in spec.get("covers_by_format", {}).get(s["format"], spec["covers"])
                              if x in tools[mine]["rules"]]
                    v = doc_verdict(mine, s, covers)
                    exp = o in ("TP", "FN")
                    tallies[mine][outcome(exp, bool(v))] += 1
                else:
                    mo = per_pair.get((mine, sample, rid))
                    if mo:
                        tallies[mine][mo] += 1
                    else:               # the earlier sbomcheck has no such rule: it reports nothing
                        tallies[mine][outcome(o in ("TP", "FN"), False)] += 1
        for name, c in tallies.items():
            note = ""
            if document_level and name != t:
                have = [x for x in spec["covers"] if x in tools[name]["rules"]]
                if not have:
                    common.append({"compared_on": f"pairs scored for {t}", "pairs": row["pairs"], "tool": name,
                                   "TP": "", "FP": "", "FN": "", "TN": "", "precision": "", "recall": "",
                                   "note": "not compared: implements none of " + ", ".join(spec["covers"])})
                    continue
                if len(have) < len(spec["covers"]):
                    note = "implements only " + ", ".join(have) + " of the rules this verdict covers"
            common.append({"compared_on": f"pairs scored for {t}", "pairs": row["pairs"], "tool": name,
                           **counts_row(c), "note": note})

    # ------------------------------------------------------------------ places (this sbomcheck only)
    places, status_rows = [], []
    for s in rule_cases:
        r = raw["sbomcheck"][s["sample"]]
        for rid in scored:
            exp = s["expect"].get(rid, [])
            got = r["rules"].get(rid, [])
            if rid in s["unscored"]:
                continue
            for k, ptr in exp:
                hit = [g for g in got if g[0] == k and related(g[1] or "", ptr)]
                same = [g for g in got if related(g[1] or "", ptr)]
                if k == "not_expressible":
                    status_rows.append({"sample": s["sample"], "rule": rid, "expected": k,
                                        "reported": "+".join(sorted({g[0] for g in got})) or "pass",
                                        "agrees": "yes" if hit else "no"})
                    continue
                places.append({"sample": s["sample"], "rule": rid, "kind": "labelled place", "status": k,
                               "pointer": ptr, "matched": "yes" if hit else ("wrong status" if same else "no"),
                               "reported_at": "; ".join(sorted({g[1] or "" for g in (hit or same)}))})
            for k, ptr in got:
                if k == "not_expressible" or any(related(ptr or "", e[1]) for e in exp if e[0] != "not_expressible"):
                    continue
                places.append({"sample": s["sample"], "rule": rid, "kind": "reported place", "status": k,
                               "pointer": ptr, "matched": "no label", "reported_at": ptr})
    for t in tools:
        if t == "sbomcheck" or tools[t]["rules"] == ["DOCUMENT-VALID"]:
            continue
        for s in rule_cases:
            r = raw[t].get(s["sample"])
            if r is None or r["refused"] or r.get("no_verdict"):
                continue
            for rid, exp in s["expect"].items():
                if rid in tools[t]["rules"] and any(k == "not_expressible" for k, _ in exp):
                    status_rows.append({"sample": s["sample"], "rule": rid, "expected": "not_expressible",
                                        "reported": f"{t}: " + ("+".join(sorted({g[0] for g in r['rules'].get(rid, [])}))
                                                                or "pass"), "agrees": "n/a"})

    # ------------------------------------------------------------------ the same fact in both formats
    pairs = {}
    for s in rule_cases:
        if s["pair"]:
            pairs.setdefault(s["pair"], {})[s["format"]] = s
    cross = []
    for name, both in sorted(pairs.items()):
        if len(both) != 2:
            continue
        skip = {"FMT-SCHEMA"} | {rid for s in both.values() for rid, e in s["expect"].items()
                                 if any(k == "not_expressible" for k, _ in e)}

        def facts(source):
            return sorted({(rid, k) for rid, lst in source.items() if rid in scored and rid not in skip
                           for k, _ in lst if k != "not_expressible"})
        lab = {f: facts(s["expect"]) for f, s in both.items()}
        got = {f: facts(raw["sbomcheck"][s["sample"]]["rules"]) for f, s in both.items()}
        show = lambda v: "; ".join(f"{r}={k}" for r, k in v) or "nothing"
        cross.append({"fact": name, "cyclonedx_sample": both["CycloneDX"]["sample"], "spdx_sample": both["SPDX"]["sample"],
                      "labels_equal": "yes" if lab["CycloneDX"] == lab["SPDX"] else "no",
                      "sbomcheck_cyclonedx": show(got["CycloneDX"]), "sbomcheck_spdx": show(got["SPDX"]),
                      "sbomcheck_equal": "yes" if got["CycloneDX"] == got["SPDX"] else "no",
                      "sbomcheck_matches_labels": "yes" if got == lab else "no"})

    # ------------------------------------------------------------------ unsupported versions
    gate = []
    for s in samples:
        if not s["refused"]:
            continue
        for t in tools:
            r = raw[t].get(s["sample"])
            if r is None:
                continue
            if r["refused"] or r.get("no_verdict"):
                did = "refused"
            elif "invalid" in r and tools[t]["rules"] == ["DOCUMENT-VALID"]:
                did = "judged it " + ("invalid" if r["invalid"] else "valid")
            else:
                did = "checked it and reported " + (", ".join(sorted(r["rules"])) or "nothing")
            gate.append({"sample": s["sample"], "tool": t, "expected": "refused", "did": did[:300],
                         "detail": (r.get("error") or "")[:300]})

    # ------------------------------------------------------------------ run time
    runtime = []
    for t, spec in tools.items():
        if spec.get("derived_from"):
            continue
        secs = [r["seconds"] for r in raw[t].values()]
        runtime.append({"tool": t, "version": spec["version"], "samples": len(secs),
                        "total_seconds": f"{sum(secs):.2f}", "median_seconds_per_sample": f"{statistics.median(secs):.3f}",
                        "max_seconds_per_sample": f"{max(secs):.3f}",
                        "what_is_timed": "one process per sample, wall clock, start-up included"
                                         + ("; two runs per sample (NTIA 2021 and 2026 reports)" if t == "sbomqs" else "")})

    def write(name, rows, fields=None):
        with open(os.path.join(a.out, name), "w", newline="", encoding="utf8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields or list(rows[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)

    cols = ["tool", "rule", "pairs", "TP", "FP", "FN", "TN", "precision", "recall"]
    write("rule_case_results.csv", results)
    write("rule_metrics.csv", metrics, cols)
    if common:
        write("rule_metrics_common.csv", common, ["compared_on", "pairs", "tool", "TP", "FP", "FN", "TN", "precision",
                                                  "recall", "note"])
    write("rule_places.csv", places)
    write("status_agreement.csv", status_rows)
    write("cross_format.csv", cross)
    write("version_gate.csv", gate)
    unread = [{"tool": t, "sample": s["sample"], "what": "no verdict on any rule",
               "detail": (raw[t][s["sample"]].get("error") or "")[:300]}
              for t, spec in tools.items() if not spec.get("derived_from") for s in rule_cases
              if s["sample"] in raw[t] and (raw[t][s["sample"]]["refused"] or raw[t][s["sample"]].get("no_verdict"))]
    write("could_not_read.csv", unread, ["tool", "sample", "what", "detail"])
    write("rule_runtime.csv", runtime)
    support = []
    for t, spec in tools.items():
        support.append({"tool": t, "title": spec["title"], "version": spec["version"], "formats": ", ".join(spec["formats"]),
                        "rules_compared": ", ".join(spec["rules"]),
                        "document_verdict_covers": ", ".join(spec.get("covers", ())),
                        "rules_not_implemented": ", ".join(r for r in scored if r not in spec["rules"])
                        if spec["rules"] != ["DOCUMENT-VALID"] else ", ".join(r for r in scored if r not in spec["covers"]),
                        "how": spec["command"],
                        "note": "; ".join(filter(None, [spec.get("note", "")] + [
                            f"on {f} the verdict covers {', '.join(c)} only" for f, c in
                            spec.get("covers_by_format", {}).items()]))})
    for t, why in not_run.items():
        support.append({"tool": t, "title": BASELINES.get(t, {}).get("title", t), "version": "", "formats": "",
                        "rules_compared": "", "document_verdict_covers": "", "rules_not_implemented": "",
                        "how": "", "note": "not run: " + why})
    write("baseline_rule_support.csv", support)
    groups = {}
    for s in samples:
        groups[s["group"]] = groups.get(s["group"], 0) + 1
    env = {"date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "host": platform.platform(),
           "python": platform.python_version(), "samples": len(samples), "samples_by_group": groups,
           "regression_samples": sum(1 for s in samples if s["regression"]), "scored_rules": scored,
           "tools": {t: {"version": spec["version"], "command": spec["command"]} for t, spec in tools.items()},
           "not_run": not_run,
           "command": "run_rule_cases.py " + " ".join(sys.argv[1:])}
    with open(os.path.join(a.out, "rule_environment.json"), "w", encoding="utf8") as fh:
        json.dump(env, fh, indent=2)
        fh.write("\n")

    print(f"{len(samples)} samples ({', '.join(f'{n} {g}' for g, n in groups.items())}); {len(scored)} scored rules")
    for m in metrics:
        if m["rule"] in ("(all its rules)",):
            print(f"  {m['tool']:<24} pairs {m['pairs']:>5}  TP {m['TP']:>4}  FP {m['FP']:>4}  FN {m['FN']:>4}  "
                  f"precision {m['precision'] or '-':>5}  recall {m['recall'] or '-':>5}")
    lab = [p for p in places if p["kind"] == "labelled place"]
    print(f"  places: {sum(p['matched'] == 'yes' for p in lab)} of {len(lab)} labelled places reported by sbomcheck; "
          f"{sum(p['kind'] == 'reported place' for p in places)} reported places without a label")
    print(f"  cross-format: {sum(c['sbomcheck_equal'] == 'yes' for c in cross)} of {len(cross)} facts judged the same "
          "in both formats")
    for t in tools:
        n = sum(1 for u in unread if u["tool"] == t)
        if n:
            print(f"  {t}: gave no verdict on {n} rule sample(s) (could_not_read.csv); those pairs are not counted")
    for t, why in not_run.items():
        print(f"  not run: {t} ({why})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
