#!/usr/bin/env python3
"""Does a generator's documentation predict what it emits?

For each (repository, generator) pair this compares, for C/C++:
  predicted  the docs declare (fully or partly) at least one C/C++ mechanism the project uses
  observed   the SBOM holds at least one component with a C/C++ package type or a generic/VCS identifier
and, where the SBOM labels how a component was found (cdxgen's cdx:cmake:depKind and cdx:vendored
properties), the same comparison per mechanism.

Usage: python3 eval/validate_declarations.py <sboms-dir> <results-dir>
"""
import csv
import json
import os
import sys

KIND_TO_MECH = {"submodule": "git_submodule", "fetch": "cmake_fetchcontent",
                "external-project": "cmake_externalproject", "cpm": "cpm_cmake", "vendored": "vendored_dir"}
CPP = ("cpp", "iot")


def observed_kinds(sbom_path):
    out = {}
    doc = json.load(open(sbom_path, encoding="utf8"))
    for c in doc.get("components") or []:
        props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
        k = props.get("cdx:cmake:depKind") or ("vendored" if props.get("cdx:vendored") == "true" else None)
        if k in KIND_TO_MECH:
            out[KIND_TO_MECH[k]] = out.get(KIND_TO_MECH[k], 0) + 1
    return out


def main(sboms, results):
    eco_rows, mech_rows = [], []
    for repo in sorted(os.listdir(results)):
        d = os.path.join(results, repo)
        if not os.path.isdir(d):
            continue
        for label in sorted(os.listdir(d)):
            rp = os.path.join(d, label, "report.json")
            if not os.path.isfile(rp) or label == "syft-spdx":
                continue
            r = json.load(open(rp, encoding="utf8"))
            rows = [x for x in r["coverage"]["rows"] if x["ecosystem"] in CPP and not x["needs_review"]]
            if not rows:
                continue
            cpp = next(c for c in r["composition"]["checks"] if c["ecosystem"] == "cpp")
            predicted = any(x["verdict"] in ("declared", "partial") for x in rows)
            observed = (cpp["components_typed"] + cpp["components_generic_or_vcs"]) > 0
            gen = f"{r['coverage']['tool']} {r['coverage']['version']}"
            eco_rows.append({"repo": repo, "generator": gen, "predicted": predicted, "observed": observed,
                             "agree": predicted == observed})
            if r["coverage"]["tool"] == "cdxgen":
                kinds = observed_kinds(r["run"]["sbom"])
                for x in rows:
                    if x["mechanism"] in KIND_TO_MECH.values():
                        pred = x["verdict"] in ("declared", "partial")
                        obs = kinds.get(x["mechanism"], 0) > 0
                        mech_rows.append({"repo": repo, "generator": gen, "mechanism": x["mechanism"],
                                          "declared": x["declared"], "labelled_components_present": obs,
                                          "agree": pred == obs})
    for name, rows in (("validation_ecosystem.csv", eco_rows), ("validation_mechanism.csv", mech_rows)):
        with open(os.path.join(results, name), "w", newline="", encoding="utf8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
    print(f"ecosystem level: {sum(r['agree'] for r in eco_rows)}/{len(eco_rows)} agree")
    for r in eco_rows:
        if not r["agree"]:
            print("  DISAGREE", r)
    print(f"mechanism level (cdxgen only): {sum(r['agree'] for r in mech_rows)}/{len(mech_rows)} agree")
    for r in mech_rows:
        print("  ", r["repo"], r["generator"], r["mechanism"], r["declared"], "-> labelled components present:",
              r["labelled_components_present"], "" if r["agree"] else "DISAGREE")


if __name__ == "__main__":
    main(*sys.argv[1:3])
