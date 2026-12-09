#!/usr/bin/env python3
"""Generator-coverage check: run it on every (repository, generator) pair and write a summary table.

Usage: python3 eval/run_checks.py <repos-dir> <sboms-dir> <out-dir>
"""
import csv
import json
import os
import sys

from sbomcheck import cli

GENERATORS = [("syft", "syft.cdx.json"), ("syft-spdx", "syft.spdx.json"), ("trivy", "trivy.cdx.json"),
              ("cdxgen12", "cdxgen12.cdx.json"), ("cdxgen13", "cdxgen13.cdx.json")]


def main(repos, sboms, out):
    here = os.path.dirname(os.path.abspath(__file__))
    manifest = os.path.join(here, "..", "..", "..", "1_analysis_object", "sbomcheck", "manifest.tsv")
    names = [l.split("\t")[0] for l in open(manifest, encoding="utf8") if l.strip() and not l.startswith("#")]
    rows = []
    for name in names:
        for label, suffix in GENERATORS:
            sbom = os.path.join(sboms, f"{name}.{suffix}")
            if not os.path.isfile(sbom):
                continue
            d = os.path.join(out, name, label)
            cli.main(["check", sbom, "--source", os.path.join(repos, name),
                      "--profile", "cisa-2026", "--profile", "ntia-2021", "--out-dir", d, "--quiet",
                      "--fail-on", "never"])
            r = json.load(open(os.path.join(d, "report.json"), encoding="utf8"))
            cov = r.get("coverage", {"rows": [], "tool": "", "version": ""})
            cpp = next((c for c in r.get("composition", {}).get("checks", []) if c["ecosystem"] == "cpp"), None)
            cisa = r["conformance"][0]
            lv = lambda x: sum(1 for f in r["findings"] if f["level"] == x)
            rows.append({
                "repo": name, "generator": f"{cov['tool']} {cov['version']}", "sbom": label,
                "format": f"{r['sbom_summary']['format']} {r['sbom_summary']['spec_version']}",
                "components": r["sbom_summary"]["components"],
                "mechanisms_used": len(cov["rows"]),
                "gap": sum(1 for x in cov["rows"] if x["verdict"] == "gap" and not x["needs_review"]),
                "gap_review": sum(1 for x in cov["rows"] if x["verdict"] == "gap" and x["needs_review"]),
                "partial": sum(1 for x in cov["rows"] if x["verdict"] == "partial"),
                "declared": sum(1 for x in cov["rows"] if x["verdict"] == "declared"),
                "cpp_typed": cpp["components_typed"] if cpp else "",
                "cpp_generic_or_vcs": cpp["components_generic_or_vcs"] if cpp else "",
                "cpp_status": cpp["status"] if cpp else "",
                "cisa_doc_missing": sum(1 for x in cisa["document"] if x["status"] in ("missing", "malformed")),
                "cisa_doc_not_expressible": sum(1 for x in cisa["document"] if x["status"] == "not_expressible"),
                "errors": lv("error"), "warnings": lv("warning"), "notes": lv("note"),
            })
    with open(os.path.join(out, "summary.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    cols = ["repo", "generator", "sbom", "components", "mechanisms_used", "gap", "gap_review", "partial", "declared",
            "cpp_typed", "cpp_generic_or_vcs", "cpp_status", "cisa_doc_missing", "errors", "warnings", "notes"]
    print(" | ".join(cols))
    for r in rows:
        print(" | ".join(str(r[c]) for c in cols))


if __name__ == "__main__":
    main(*sys.argv[1:4])
