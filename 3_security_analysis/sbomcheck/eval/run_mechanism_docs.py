#!/usr/bin/env python3
"""Dependency mechanisms of the evaluation projects against the documentation of every generator
that was run on them.

    run_mechanism_docs.py [OUT_DIR] [--manifest FILE] [--archives DIR] [--records DIR] [--support-file FILE]

For every project of the manifest the source archive of its pinned commit is unpacked and scanned
once (`sbomcheck.detect_rules`, the scan `sbomcheck check` runs). The mechanisms found are then
compared with the documentation support table (`sbomcheck.coverage`, the comparison `check` runs)
for each generator version of the generation records. No generator is run and no SBOM is read or
written: the comparison needs the source tree and the versioned table only.

Generator versions are not chosen here. They are read from the records of the runs that were made:
  <records>/pipeline_summary.csv                         Syft, Trivy, cdxgen
  <records>/source_generators/source_generators.csv      ORT, ScanCode.io
A project a generator was not run on is compared like every other, because the comparison does not
depend on a run; the column `generation_record` keeps what the records say about that pair
(`completed`, `not applicable`, or `no record`), and nothing here turns it into a statement about
an SBOM.

Output (OUT_DIR, default 4_analysis_output/sbomcheck/runs/mechanism-docs-<UTC time>):
  mechanism_docs.csv        one row per project, generator version and mechanism
  mechanism_locations.csv   where each mechanism was found in the source (does not depend on a generator)
  summary.csv               one row per project and generator version
  environment.json          sbomcheck version, table checksum, generator versions and where they came from

A declaration is what the documentation of that version says. `not-declared` means the
documentation does not mention the mechanism; it is not a statement that the generator cannot
handle it.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile

from sbomcheck import __version__, coverage, detect_rules, intake
from sbomcheck.support import SupportTable

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
ORDER = ("syft", "trivy", "cdxgen", "ort", "scancodeio")


def read_manifest(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf8") as fh:
        for line in fh:
            if line.strip() and not line.startswith("#"):
                name, slug, commit, *note = line.rstrip("\n").split("\t")
                rows.append({"name": name, "repository": slug, "commit": commit, "note": note[0] if note else ""})
    return rows


def read_records(records: str):
    """({(tool, version): source file}, {(project, tool): [status, ...]}) from the generation records."""
    setups, status = {}, {}
    main = os.path.join(records, "pipeline_summary.csv")
    with open(main, encoding="utf8", newline="") as fh:
        for r in csv.DictReader(fh):
            tool, version = r["generator"].split()
            setups.setdefault((tool, version), os.path.relpath(main, REPO))
            status.setdefault((r["repo"], tool, version), []).append("completed" if r["exit"] in ("0", "1") else "failed")
    more = os.path.join(records, "source_generators", "source_generators.csv")
    with open(more, encoding="utf8", newline="") as fh:
        for r in csv.DictReader(fh):
            if r["generator_version"]:
                setups.setdefault((r["generator"], r["generator_version"]), os.path.relpath(more, REPO))
            # a run that was not made records no version: it is kept under the generator alone
            status.setdefault((r["project"], r["generator"], r["generator_version"] or None), []).append(r["status"])
    return setups, status


def generation_record(status: dict, project: str, tool: str, version: str) -> str:
    runs = status.get((project, tool, version), [])
    skipped = status.get((project, tool, None), [])
    if runs:
        kinds = sorted(set(runs))
        return "; ".join(f"{k} ({runs.count(k)} run{'s' if runs.count(k) != 1 else ''})" for k in kinds)
    if skipped:
        return "; ".join(sorted(set(skipped))) + " (generator not run on this project)"
    return "no record (generator not run on this project)"


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def write(path: str, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out", nargs="?")
    ap.add_argument("--manifest", default=os.path.join(REPO, "1_analysis_object", "sbomcheck", "manifest.tsv"))
    ap.add_argument("--archives", default=os.path.join(REPO, "1_analysis_object", "sbomcheck", "downloads", "archives"))
    ap.add_argument("--records", default=os.path.join(REPO, "4_analysis_output", "sbomcheck", "evaluation"))
    ap.add_argument("--support-file", default=None, help="alternative tool_support.yaml")
    a = ap.parse_args(argv)
    now = datetime.datetime.now(datetime.timezone.utc)
    out = a.out or os.path.join(REPO, "4_analysis_output", "sbomcheck", "runs",
                                f"mechanism-docs-{now:%Y%m%dT%H%M%SZ}-{os.getpid()}")
    os.makedirs(out, exist_ok=True)
    table = SupportTable(a.support_file)
    setups, status = read_records(a.records)
    order = sorted(setups, key=lambda s: (ORDER.index(s[0]) if s[0] in ORDER else len(ORDER),
                                          tuple(int(x) for x in s[1].split(".") if x.isdigit())))
    projects = read_manifest(a.manifest)
    rows, places, summary = [], [], []
    work = tempfile.mkdtemp(prefix="sbomcheck-mechdocs-")
    try:
        for p in projects:
            archive = os.path.join(a.archives, f"{p['name']}.tar.gz")
            if not os.path.isfile(archive):
                sys.exit(f"run_mechanism_docs.py: {archive} is missing; run "
                         "1_analysis_object/sbomcheck/fetch_samples.sh first")
            info = intake.extract(archive, os.path.join(work, p["name"]))
            if info["commit"] != p["commit"]:
                sys.exit(f"run_mechanism_docs.py: {archive} records commit {info['commit']}, the manifest pins "
                         f"{p['commit']}")
            detections = detect_rules.detect(info["root"])
            source = {"project": p["name"], "repository": p["repository"], "commit": p["commit"],
                      "archive_sha256": sha256(archive)}
            listed = False
            for tool, version in order:
                cov = coverage.coverage(detections, table, tool, version, max_locations=10 ** 6)
                docs = cov["docs"] or {}
                toolkit = (docs.get("depends_on") or {}).get("scancode-toolkit") or {}
                target = {"generator": tool, "generator_version": version,
                          "generation_record": generation_record(status, p["name"], tool, version),
                          "comparison": cov["status"],
                          "docs_version": docs.get("version") or "", "docs_exact_version": docs.get("exact_version", ""),
                          "docs_repository": docs.get("repository") or "", "docs_tag": docs.get("tag") or "",
                          "docs_commit": docs.get("commit") or "",
                          "docs_also_read": (f"{toolkit['repository']} {toolkit['tag']} {toolkit['commit']} "
                                             f"(pinned in {toolkit['pinned_in']})" if toolkit else "")}
                for r in cov["rows"]:
                    first = r["locations"][0]
                    rows.append({**source, **target, "mechanism": r["mechanism"], "label": r["label"],
                                 "ecosystem": r["ecosystem"], "kind": r["kind"], "files": r["files"],
                                 "first_location": f"{first['path']}:{first['line']}" if first["line"] else first["path"],
                                 "declared": r["declared"], "verdict": r["verdict"], "basis": r["basis"],
                                 "note": r["note"]})
                    if not listed:
                        for loc in r["locations"]:
                            places.append({"project": p["name"], "commit": p["commit"], "mechanism": r["mechanism"],
                                           "path": loc["path"], "line": loc["line"] or "",
                                           "snippet": (loc["snippet"] or "")[:200], "found_by": loc["source"]})
                listed = True
                s = cov["summary"]
                summary.append({**source, **target, "mechanisms": s["mechanisms"], "declared": s["declared"],
                                "partial": s["partial"], "not_declared": s["gap"], "no_documentation": s["unknown"],
                                "mechanisms_only_in_tests_ci_or_vendored_code": len(cov["secondary_only"])})
                print(f"{p['name']:<20} {tool:<11} {version:<8} docs {target['docs_version'] or '-':<8} "
                      f"{s['mechanisms']} mechanisms: {s['declared']} declared, {s['partial']} partial, "
                      f"{s['gap']} not declared   [{target['generation_record']}]", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    write(os.path.join(out, "mechanism_docs.csv"), rows)
    write(os.path.join(out, "mechanism_locations.csv"), places)
    write(os.path.join(out, "summary.csv"), summary)
    env = {"date": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "sbomcheck": __version__,
           "python": platform.python_version(), "platform": platform.platform(),
           "support_table": {"path": os.path.relpath(table.path, REPO), "sha256": sha256(table.path)},
           "generators": [{"generator": t, "version": v, "version_taken_from": setups[(t, v)],
                           "documentation_read": (lambda r: {"version": r[0], "exact_version": r[1],
                                                             "tag": (r[2] or {}).get("tag"),
                                                             "commit": (r[2] or {}).get("commit")})(table.resolve(t, v))}
                          for t, v in order],
           "projects": len(projects), "rows": len(rows),
           "note": "no generator was run and no SBOM was read; see the module docstring"}
    with open(os.path.join(out, "environment.json"), "w", encoding="utf8") as fh:
        json.dump(env, fh, indent=2)
        fh.write("\n")
    print(f"{len(projects)} projects x {len(order)} generator versions: {len(rows)} rows -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
