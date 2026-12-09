#!/usr/bin/env python3
"""Judge SBOMs that generators produced for real projects, and list what changed against an earlier sbomcheck.

  run_real_cases.py <out dir> [--previous SRC] [--baselines DIR] <directory with SBOM files> [...]

Every file named sbom.*.json below the given directories is checked. There are no labels for these
documents, so nothing here is an accuracy figure. The output is material for review by hand:

  real_sboms.csv      one row per SBOM: format, components, rules reported, run time, the format and
                      consistency rules sbomcheck reports, and the verdict of each external validator
  real_verdicts.csv   one row per (SBOM, rule) that this sbomcheck or the earlier one reports
  real_instances.csv  for this sbomcheck: up to 5 places per (SBOM, rule) with pointer, raw value, reason

The reviewed cases are written up by hand in real_case_review.csv (see the results directory).
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")


def check(src: str, sbom: str, work: str):
    out = tempfile.mkdtemp(dir=work)
    t0 = time.monotonic()
    subprocess.run([sys.executable, "-m", "sbomcheck.cli", "check", sbom, "--out-dir", out, "--quiet",
                    "--fail-on", "never"], env={**os.environ, "PYTHONPATH": src}, capture_output=True, text=True)
    seconds = time.monotonic() - t0
    path = os.path.join(out, "report.json")
    if not os.path.exists(path):
        status = json.load(open(os.path.join(out, "status.json"), encoding="utf8"))
        return None, status.get("error"), seconds
    return json.load(open(path, encoding="utf8")), None, seconds


def verdicts(report: dict, rule_of_label: dict) -> dict:
    """{rule: {"result", "count", "instances"}} for everything that is not simply present."""
    out = {}
    for prof in report["conformance"]:
        for row in prof["rows"]:
            rid = row.get("rule") or rule_of_label.get((prof["profile"], row["label"]))
            if rid is None or row["result"] == "present":
                continue
            count = row["total"] - row["pass"] if row.get("total") is not None and "pass" in row else 1
            out[rid] = {"result": row["result"], "count": count if row["result"] != "no components" else 0,
                        "detail": row.get("detail", ""), "instances": row.get("instances", [])}
    for issue in report.get("format", []) + report["consistency"]:
        out[issue["rule"]] = {"result": issue["kind"], "count": issue["count"], "detail": issue["message"],
                              "instances": issue.get("instances", [])}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out")
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--previous")
    ap.add_argument("--baselines", help="directory prepared by fetch_baselines.py")
    a = ap.parse_args()
    sys.path.insert(0, HERE)
    import run_rule_cases as rc
    found = {}
    if a.baselines and os.path.exists(os.path.join(a.baselines, "baselines.json")):
        found = json.load(open(os.path.join(a.baselines, "baselines.json"), encoding="utf8"))

    def validator(name, fn, path, fmt, only):
        if name not in found or fmt not in only:
            return ""
        r = fn(found[name]["binary"], path, None)
        return "no verdict" if r.get("invalid") is None else ("invalid" if r["invalid"] else "valid")
    os.makedirs(a.out, exist_ok=True)
    sys.path.insert(0, SRC)
    from sbomcheck import __version__, conformance
    rule_of_label = {(prof, label): rid for prof, spec in conformance.PROFILES.items() for _f, label, rid in spec["fields"]}
    files = sorted(os.path.join(root, f) for d in a.dirs for root, _dirs, names in os.walk(d) for f in names
                   if f.startswith("sbom.") and f.endswith(".json"))
    work = tempfile.mkdtemp(prefix="sbomcheck-real-")
    sboms, rows, inst = [], [], []
    for path in files:
        parts = path.split(os.sep)
        name = "/".join(parts[-3:-1])                       # <project>/<generator setup>
        new, err, seconds = check(SRC, path, work)
        old = None
        if a.previous:
            old, _err, _s = check(a.previous, path, work)
        v_new = verdicts(new, rule_of_label) if new else {}
        v_old = verdicts(old, rule_of_label) if old else {}
        summary = (new or {}).get("sbom_summary", {})
        sboms.append({"sbom": name, "file": os.path.basename(path), "format": summary.get("format", ""),
                      "format_version": summary.get("spec_version", ""), "components": summary.get("components", ""),
                      "bytes": os.path.getsize(path), "rules_reported": len(v_new),
                      "checker_seconds": f"{seconds:.2f}", "error": err or "",
                      "sbomcheck_format_and_consistency_errors": " ".join(
                          f"{r}({v['count']})" for r, v in sorted(v_new.items()) if v["result"] == "error"),
                      "cyclonedx_cli": validator("cyclonedx-cli", rc.cyclonedx_cli, path, summary.get("format"), ("CycloneDX",)),
                      "sbom_utility": validator("sbom-utility", rc.sbom_utility, path, summary.get("format"), ("CycloneDX", "SPDX")),
                      "spdx_tools_via_ntia_checker": validator("ntia-checker", rc.ntia_checker, path,
                                                               summary.get("format"), ("SPDX",))})
        for rid in sorted(set(v_new) | set(v_old)):
            n, o = v_new.get(rid), v_old.get(rid)
            rows.append({"sbom": name, "rule": rid,
                         "this_version": f"{n['result']} ({n['count']})" if n else "not reported",
                         "earlier_version": (f"{o['result']} ({o['count']})" if o else "not reported") if a.previous else "",
                         "changed": ("" if not a.previous else
                                     "result" if (n or {}).get("result") != (o or {}).get("result") else
                                     "count" if (n or {}).get("count") != (o or {}).get("count") else "no"),
                         "detail": (n or o)["detail"][:200]})
            for i in (n or {}).get("instances", [])[:5]:
                inst.append({"sbom": name, "rule": rid, "status": i["status"], "pointer": i["pointer"],
                             "observed": json.dumps(i["observed"], ensure_ascii=False)[:200] if i["observed"] is not None else "",
                             "expected": i.get("expected") or "", "reason": i["reason"][:240]})

    def write(fname, data):
        if not data:
            return
        with open(os.path.join(a.out, fname), "w", newline="", encoding="utf8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(data[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(data)
    shutil.rmtree(work, ignore_errors=True)
    write("real_sboms.csv", sboms)
    write("real_verdicts.csv", rows)
    write("real_instances.csv", inst)
    print(f"sbomcheck {__version__}: {len(files)} SBOMs, {len(rows)} (SBOM, rule) verdicts"
          + (f"; against the earlier version {sum(r['changed'] == 'result' for r in rows)} differ in result, "
             f"{sum(r['changed'] == 'count' for r in rows)} in count only" if a.previous else ""))


if __name__ == "__main__":
    sys.exit(main())
