#!/usr/bin/env python3
"""Evaluation of the main flow on real software: archive -> chosen generator, version and format -> SBOM -> check.

For every project in the manifest this runs `sbomcheck check` on its source archive once per
(generator, version, format) below, and writes a summary of which minimum elements each standard
finds fully present. A run that fails (for example cdxgen 13 on a Node.js it does not support) is
kept in the summary with its exit code.

Usage: python3 eval/run_pipeline.py <manifest.tsv> <archives-dir> <out-dir>
       (or: ./pipeline_harness/sbomcheck/run.sh evaluate, which fetches the archives first)
Archives come from 1_analysis_object/sbomcheck/fetch_samples.sh. Generators are downloaded on first
use into the sbomcheck tools cache (SBOMCHECK_TOOLS_DIR).
"""
import csv
import json
import os
import sys

from sbomcheck import cli

RUNS = [("syft", "1.57.1", "cyclonedx"), ("syft", "1.57.1", "spdx"), ("trivy", "0.76.2", "cyclonedx"),
        ("trivy", "0.76.2", "spdx"), ("cdxgen", "12.8.6", "cyclonedx"), ("cdxgen", "13.8.0", "cyclonedx")]


def main(manifest, archives, out):
    names = [l.split("\t")[0] for l in open(manifest, encoding="utf8") if l.strip() and not l.startswith("#")]
    os.makedirs(out, exist_ok=True)
    rows = []
    for name in names:
        archive = os.path.join(archives, f"{name}.tar.gz")
        if not os.path.isfile(archive):
            sys.exit(f"run_pipeline.py: {archive} is missing; run 1_analysis_object/sbomcheck/fetch_samples.sh first")
        for tool, version, fmt in RUNS:
            d = os.path.join(out, name, f"{tool}-{version}-{fmt}")
            rc = cli.main(["check", archive, "--tool", tool, "--version", version, "--format", fmt,
                           "--out-dir", d, "--quiet", "--fail-on", "never"])
            row = {"repo": name, "generator": f"{tool} {version}", "format": fmt, "exit": rc}
            if rc == 2:             # the run failed and wrote no report; 0 and 1 are completed runs
                st = json.load(open(os.path.join(d, "status.json"), encoding="utf8"))
                row["consistency"] = f"run failed at step {st['failed_step']}: {st['error']}"[:300]
            else:
                r = json.load(open(os.path.join(d, "report.json"), encoding="utf8"))
                row["components"] = r["sbom_summary"]["components"]
                row["seconds"] = r["run"]["generator"]["seconds"]
                for p in r["conformance"]:
                    s = p["summary"]
                    key = p["profile"].split("-")[0]
                    row[f"{key}_present"] = f"{s['present']}/{s['required']}"
                    row[f"{key}_not_fully_present"] = "; ".join(
                        s["missing"] + [x + " (partial)" for x in s["partial"]] + [x + " (malformed)" for x in s["malformed"]]
                        + [x + " (unspecified)" for x in s["unspecified"]] + [x + " (not expressible)" for x in s["not_expressible"]]
                        + [x + " (no components)" for x in s["no_components"]])
                row["consistency"] = "; ".join(f"{i['rule']}x{i['count']}" for i in r["consistency"])
            rows.append(row)
    fields = ["repo", "generator", "format", "exit", "components", "seconds", "ntia_present", "cisa_present",
              "ntia_not_fully_present", "cisa_not_fully_present", "consistency"]
    with open(os.path.join(out, "pipeline_summary.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["repo"], "|", r["generator"], r["format"], "| exit", r["exit"], "| comps", r.get("components"),
              "| NTIA", r.get("ntia_present"), "| CISA", r.get("cisa_present"))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:4])
