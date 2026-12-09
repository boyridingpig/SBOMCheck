#!/usr/bin/env python3
"""Compare SBOMs of the same project made by different generators, generator versions, formats or
inputs, with `sbomcheck.compare`.

    run_comparisons.py OUT_DIR RUN_ROOT [RUN_ROOT ...]

A RUN_ROOT holds one directory per project, and in it one directory per generator run, as
`run.sh evaluate` and `run.sh evaluate generators` leave them. A run is found from its status.json,
which `sbomcheck check` writes whether the run succeeded or failed, or from its report.json; one
directory is one run, whichever of the two it holds. A run that failed before its generator ran
records no generator; it is placed by the generator, version and format its config asked for.
The SBOM is sbom.*.json.

Repeated runs: runs of one project with the same generator, version, format, kind of input and
source snapshot (the input's SHA-256 or tree digest recorded in input_identity) are one run. The
one used is the latest by the date in its record among those that completed with an SBOM; when
none did, the latest run, so that its failure is reported. Ties go to the run directory that sorts
last.

Source snapshots: two runs of the same kind of input are compared only when their recorded input
identity is the same (format, version and tool pairs). Runs of different kinds of input (checkout,
archive, directory) record identities that differ by their form, so the input pairs are not
checked this way.

Four kinds of pair, each within one project:
    format    one generator and version, the same input: CycloneDX against SPDX
    version   one generator, format and input: two versions
    tool      two generators, the same format, both from the source archive
    input     one generator, version and format: git checkout, source archive, plain directory

A project counts for a pair only when both runs succeeded: the generator wrote an SBOM, sbomcheck
could read it, and it lists at least one component that takes part in the comparison. Every other
case, a failed run included, is a row with the reason and no numbers. A project with more than one
counted row for a pair (two source snapshots) counts once, with the mean of its rows.

Output: pairs.csv (one row per project and pair), summary.csv (one row per pair, over the projects
that count), environment.json.
"""
from __future__ import annotations

import csv
import glob
import itertools
import json
import os
import platform
import statistics
import sys
from collections import defaultdict

from sbomcheck import __version__
from sbomcheck.compare import PARTIAL_WEIGHT, compare
from sbomcheck.sbom_load import SbomError, load

INPUT_ORDER = ("checkout", "archive", "directory")


def _json(path):
    try:
        with open(path, encoding="utf8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def discover(roots):
    runs = []
    for root in roots:
        dirs = {os.path.dirname(p) for name in ("status.json", "report.json")
                for p in glob.glob(os.path.join(root, "*", "*", name))}
        for run_dir in sorted(dirs):
            project = os.path.basename(os.path.dirname(run_dir))
            status = _json(os.path.join(run_dir, "status.json")) or {}
            run = ((_json(os.path.join(run_dir, "report.json")) or {}).get("run")) or status
            gen = run.get("generator") or status.get("generator")
            if not gen and status.get("pipeline") == "generate-and-check" and status.get("status") == "failed":
                # The run failed before a generator ran (unpacking, generator setup), so the record
                # names none; its config holds the generator, version and format that were asked for.
                cfg = status.get("config") or {}
                if cfg.get("tool"):
                    gen = {"tool": cfg["tool"], "version": cfg.get("tool_version"), "format": cfg.get("format")}
            if not gen:
                continue                                  # not a generator run
            kind = run.get("input_kind")
            kind = {"git": "checkout"}.get(kind, kind)
            if kind == "directory" and os.path.isdir(os.path.join(str(run.get("input") or ""), ".git")):
                kind = "checkout"
            name = os.path.basename(run_dir)                  # ort-spdx-checkout and the like say it plainly
            for k in INPUT_ORDER:
                if name.endswith("-" + k):
                    kind = k
            sboms = sorted(glob.glob(os.path.join(run_dir, "sbom.*.json")))
            ident = run.get("input_identity") or status.get("input_identity") or {}
            runs.append({"project": project, "tool": gen.get("tool"), "version": gen.get("version"),
                         "format": gen.get("format"), "input": kind, "dir": run_dir,
                         "sbom": sboms[0] if sboms else None,
                         "snapshot": ident.get("sha256") or ident.get("tree_sha256"),
                         "status": status.get("status") or run.get("status") or "completed",
                         "failed_step": status.get("failed_step"), "error": status.get("error"),
                         "date": status.get("date") or run.get("date") or ""})
    return runs


def select(runs):
    """One run per project, generator, version, format, kind of input and source snapshot."""
    groups = defaultdict(list)
    for r in runs:
        groups[(r["project"], r["tool"], r["version"], r["format"], r["input"], r["snapshot"])].append(r)
    chosen = []
    for rs in groups.values():
        done = [r for r in rs if r["status"] == "completed" and r["sbom"]]
        chosen.append(max(done or rs, key=lambda r: (r["date"], r["dir"])))
    return sorted(chosen, key=lambda r: r["dir"])


def label(r, *fields):
    return " ".join(str(r[f]) for f in fields)


def pairs_of(runs):
    by_project = defaultdict(list)
    for r in runs:
        by_project[r["project"]].append(r)
    out = []
    for project, rs in sorted(by_project.items()):
        for a, b in itertools.combinations(sorted(rs, key=lambda r: (r["tool"], r["version"], r["format"], r["input"])), 2):
            same = {k: a[k] == b[k] for k in ("tool", "version", "format", "input")}
            if same["tool"] and same["version"] and same["input"] and not same["format"]:
                kind, pair = "format", f"{a['tool']} {a['version']} ({a['input']}): {a['format']} vs {b['format']}"
            elif same["tool"] and same["format"] and same["input"] and not same["version"]:
                kind, pair = "version", f"{a['tool']} {a['format']} ({a['input']}): {a['version']} vs {b['version']}"
            elif not same["tool"] and same["format"] and a["input"] == b["input"] == "archive":
                kind, pair = "tool", f"{a['format']}: {a['tool']} {a['version']} vs {b['tool']} {b['version']}"
            elif same["tool"] and same["version"] and same["format"] and not same["input"]:
                x, y = sorted((a, b), key=lambda r: INPUT_ORDER.index(r["input"]) if r["input"] in INPUT_ORDER else 9)
                a, b = x, y
                kind, pair = "input", f"{a['tool']} {a['version']} {a['format']}: {a['input']} vs {b['input']}"
            else:
                continue
            if kind != "input" and a["snapshot"] and b["snapshot"] and a["snapshot"] != b["snapshot"]:
                out.append((project, kind, pair, a, b, "the two runs read different source snapshots"))
                continue
            out.append((project, kind, pair, a, b, None))
    return out


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    out_dir, roots = argv[1], argv[2:]
    os.makedirs(out_dir, exist_ok=True)
    found = discover(roots)
    runs = select(found)
    loaded = {}

    def get(r):
        if r["status"] != "completed":
            step = f" at step {r['failed_step']}" if r["failed_step"] else ""
            first = (r["error"] or "no error recorded").splitlines()[0]
            return None, f"the run failed{step}: {first}"
        if r["sbom"] is None:
            return None, "the generator wrote no SBOM"
        if r["sbom"] not in loaded:
            try:
                loaded[r["sbom"]] = (load(r["sbom"]), None)
            except SbomError as e:
                loaded[r["sbom"]] = (None, f"sbomcheck could not read the SBOM: {e}")
        return loaded[r["sbom"]]

    rows = []
    for project, kind, pair, a, b, why in pairs_of(runs):
        row = {"kind": kind, "pair": pair, "project": project,
               "a": os.path.basename(a["dir"]), "b": os.path.basename(b["dir"])}
        if why:
            row.update(status="not counted", reason=why)
            rows.append(row)
            continue
        sa, why_a = get(a)
        sb, why_b = get(b)
        if sa is None or sb is None:
            row.update(status="not counted", reason="; ".join(f"{s}: {w}" for s, w in (("A", why_a), ("B", why_b)) if w))
            rows.append(row)
            continue
        res = compare(sa, sb)
        m = res["metrics"]
        if not res["comparable"]:
            row.update(status="not counted", reason=res["reason"])
            rows.append(row)
            continue
        row.update({k: m[k] for k in ("components_a", "components_b", "matched", "full", "partial_version_differs",
                                      "partial_version_absent", "only_a", "only_b", "similarity", "package_overlap",
                                      "version_agreement", "purl_agreement", "purl_pairs")})
        row.update(status="counted", reason="")
        rows.append(row)

    fields = ["kind", "pair", "project", "status", "reason", "similarity", "package_overlap", "version_agreement",
              "purl_agreement", "components_a", "components_b", "matched", "full", "partial_version_differs",
              "partial_version_absent", "only_a", "only_b", "purl_pairs", "a", "b"]
    with open(os.path.join(out_dir, "pairs.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    summary = []
    groups = defaultdict(list)
    for r in rows:
        groups[(r["kind"], r["pair"])].append(r)
    for (kind, pair), rs in sorted(groups.items(), key=lambda kv: (["format", "version", "input", "tool"].index(kv[0][0]), kv[0][1])):
        ok = [r for r in rs if r["status"] == "counted"]
        per_project = defaultdict(list)
        for r in ok:
            per_project[r["project"]].append(r["similarity"])
        projects = sorted({r["project"] for r in rs})
        by_project = {p: statistics.mean(v) for p, v in per_project.items()}
        sims = list(by_project.values())
        full = sum(r["full"] for r in ok)
        partial = sum(r["partial_version_differs"] + r["partial_version_absent"] for r in ok)
        union = sum(r["components_a"] + r["components_b"] - r["matched"] for r in ok)
        summary.append({
            "kind": kind, "pair": pair, "projects_counted": len(by_project),
            "projects_not_counted": len(projects) - len(by_project),
            "mean_similarity": round(statistics.mean(sims), 4) if sims else "",
            "min_similarity": round(min(sims), 4) if sims else "", "max_similarity": round(max(sims), 4) if sims else "",
            "pooled_similarity": round((full + PARTIAL_WEIGHT * partial) / union, 4) if union else "",
            "projects": " ".join(f"{p}={v:.3f}" for p, v in sorted(by_project.items())),
            "not_counted": " ".join(p for p in projects if p not in by_project),
        })
    with open(os.path.join(out_dir, "summary.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0]) if summary else ["kind"], lineterminator="\n")
        w.writeheader()
        w.writerows(summary)
    with open(os.path.join(out_dir, "environment.json"), "w", encoding="utf8") as fh:
        json.dump({"sbomcheck": __version__, "python": platform.python_version(), "system": platform.platform(),
                   "runs": len(found), "runs_used": len(runs), "pairs": len(rows)}, fh, indent=1)

    print(f"{len(found)} runs ({len(runs)} after repeated runs are merged), {len(rows)} project pairs, "
          f"{sum(r['status'] == 'counted' for r in rows)} counted")
    for s in summary:
        print(f"  {s['kind']:8} {s['pair']:58} n={s['projects_counted']} mean S={s['mean_similarity']} "
              f"pooled S={s['pooled_similarity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
