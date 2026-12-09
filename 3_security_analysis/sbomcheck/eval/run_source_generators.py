"""Real runs of the two general source generators (ORT, ScanCode.io) through `sbomcheck check`.

For every project of the manifest and every (generator, format) below, this decides first whether
the generator applies to the project at all, and only then runs it:

  not applicable   the project holds no package manifest of an ecosystem these generators analyse
                   (the C projects without a manifest). Not run. This is not a failure.
  completed        `sbomcheck check` exited 0 or 1: an SBOM was generated, read and checked
  failed           `sbomcheck check` exited 2; the step and the error are recorded

One row per run: generator and its version, source commit, the commands that were run, the format
version the generator wrote, the result, and two times: generator_seconds (the generator's steps) and
check_seconds (the rest of the run: input handling, reading the SBOM, checking, writing the reports).
Component counts and package types are recorded as facts about the generated SBOM (package types show
which ecosystems the generator resolved). They do not rate the checker.

Usage: python3 eval/run_source_generators.py <manifest.tsv> <archives-dir> <repos-dir> <out-dir> [project ...]
       (or: ./pipeline_harness/sbomcheck/run.sh evaluate generators)
"""
import csv
import json
import os
import subprocess
import shutil
import sys
import tarfile
import tempfile
import time

# The generator versions the committed results were produced with. They are named here, so that this
# evaluation does not move when the default version of a generator does.
VERSIONS = {"ort": "99.0.0", "scancodeio": "38.2.0"}

# (generator, format, input). Inputs:
#   checkout   the git checkout of the project (a directory under version control)
#   archive    the source archive made from the same commit with `git archive`
#   directory  that archive unpacked into a plain directory: no version control, and no record of a commit
# ORT is run on the checkout and on the archive of every project; ScanCode.io on the archive. EXTRA adds the
# plain directory for the project on which ORT 99.0.0 fails without version-control context (fledge: its
# Python project names a repository in its own metadata).
RUNS = [("ort", "cyclonedx", "checkout"), ("ort", "spdx", "checkout"),
        ("ort", "cyclonedx", "archive"), ("ort", "spdx", "archive"),
        ("scancodeio", "cyclonedx", "archive"), ("scancodeio", "spdx", "archive")]
EXTRA = [("fledge", "ort", "cyclonedx", "directory"), ("fledge", "ort", "spdx", "directory")]
INPUTS = {"checkout": "source directory (git checkout)", "archive": "source archive",
          "directory": "source directory (unpacked archive, no version control)"}
# File names that mark an ecosystem both generators analyse.
MANIFESTS = {
    "Go": ("go.mod",), "Python": ("requirements.txt", "setup.py", "pyproject.toml", "Pipfile", "poetry.lock"),
    "JavaScript": ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
    "Rust": ("Cargo.toml", "Cargo.lock"), "Java": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "C/C++ (Conan)": ("conanfile.txt", "conanfile.py"), "PHP": ("composer.json",), "Ruby": ("Gemfile",),
}


def ecosystems(archive: str) -> dict:
    """{ecosystem: number of manifest files} from the member names of the source archive."""
    found = {}
    with tarfile.open(archive) as tf:
        for name in tf.getnames():
            base = os.path.basename(name)
            for eco, names in MANIFESTS.items():
                if base in names or (eco == "Python" and base.startswith("requirements") and base.endswith(".txt")):
                    found[eco] = found.get(eco, 0) + 1
    return found


def package_types(sbom_path: str) -> str:
    """Package URL types in the generated SBOM, with counts: which ecosystems the generator resolved."""
    with open(sbom_path, encoding="utf8") as fh:
        doc = json.load(fh)
    counts = {}
    if "packages" in doc:
        purls = [r.get("referenceLocator", "") for p in doc["packages"] for r in p.get("externalRefs") or []
                 if r.get("referenceType") == "purl"]
    else:
        purls = [c.get("purl") or "" for c in doc.get("components") or []]
    for purl in purls:
        if purl.startswith("pkg:"):
            kind = purl[4:].split("/")[0]
            counts[kind] = counts.get(kind, 0) + 1
    return ", ".join(f"{k} {n}" for k, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))) or "none"


def main(manifest, archives, repos, out, only=()):
    projects = [l.rstrip("\n").split("\t") for l in open(manifest, encoding="utf8")
                if l.strip() and not l.startswith("#")]
    os.makedirs(out, exist_ok=True)
    rows = []
    for name, slug, commit, *_ in projects:
        if only and name not in only:
            continue
        archive = os.path.join(archives, f"{name}.tar.gz")
        if not os.path.isfile(archive):
            sys.exit(f"run_source_generators.py: {archive} is missing; run 1_analysis_object/sbomcheck/fetch_samples.sh first")
        eco = ecosystems(archive)
        for tool, fmt, kind in RUNS + [(t, f, k) for n, t, f, k in EXTRA if n == name]:
            row = {"project": name, "source": f"{slug}@{commit[:12]}", "ecosystems": ", ".join(sorted(eco)) or "none",
                   "generator": tool, "format": fmt, "input": INPUTS[kind]}
            if not eco:
                row.update(status="not applicable", detail="no package manifest of an ecosystem the generator "
                           "analyses; a C project without a package manager")
                rows.append(row)
                print(f"{name:<20} {tool:<11} {fmt:<10} not applicable", flush=True)
                continue
            d = os.path.join(out, name, f"{tool}-{fmt}-{kind}")
            scratch = None
            if kind == "archive":
                source = archive
            elif kind == "checkout":
                source = os.path.join(repos, name)
            else:           # a plain directory in the system's temporary directory, outside any repository
                scratch = tempfile.mkdtemp(prefix="sbomcheck-plain-")
                with tarfile.open(archive) as tf:
                    tf.extractall(scratch, filter="data") if hasattr(tarfile, "data_filter") else tf.extractall(scratch)
                source = os.path.join(scratch, os.listdir(scratch)[0])
            started = time.time()
            rc = subprocess.run([sys.executable, "-m", "sbomcheck.cli", "check", source, "--tool", tool,
                                 "--version", VERSIONS[tool], "--format", fmt, "--out-dir", d, "--quiet",
                                 "--fail-on", "never"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True).returncode
            total = round(time.time() - started, 1)
            if scratch:
                shutil.rmtree(scratch, ignore_errors=True)
            st = json.load(open(os.path.join(d, "status.json"), encoding="utf8"))
            gen = st.get("generator") or {}
            row.update(exit=rc, total_seconds=total)
            if rc == 2:
                row.update(status="failed", detail=f"step {st['failed_step']}: {st['error']}"[:400])
            else:
                rep = json.load(open(os.path.join(d, "report.json"), encoding="utf8"))
                summ = rep["sbom_summary"]
                row.update(status="completed", generator_version=gen["version"],
                           command=" ".join(gen["command"]), written=f"{summ['format']} {summ['spec_version']}",
                           declared_in_table=gen["emits"], generator_seconds=gen["seconds"],
                           check_seconds=round(total - gen["seconds"], 1), components=summ["components"],
                           generator_issues=len(gen.get("issues") or []),
                           written_matches_table="yes" if gen["emits"].startswith(f"{summ['format']} {summ['spec_version']}") else "no",
                           package_types=package_types(os.path.join(d, next(f for f in os.listdir(d) if f.startswith("sbom.")))),
                           issue_sources=", ".join(sorted({i["where"].split("::")[0] for i in gen.get("issues") or []})),
                           version_control=("none; placeholder context, revision "
                                            + (gen["source_context"]["placeholder_repository"]["revision"][:12] or "none")
                                            if gen.get("source_context") else
                                            "git checkout" if kind == "checkout" else "not used by this generator"),
                           findings="/".join(str(st["findings"][k]) for k in ("error", "warning", "note")),
                           **{f"{p['profile']}_present": f"{p['summary']['present']}/{p['summary']['required']}"
                              for p in rep["conformance"]},
                           detail="; ".join(i["message"][:160] for i in (gen.get("issues") or [])[:2]))
            rows.append(row)
            print(f"{name:<20} {tool:<11} {fmt:<10} {kind:<10} {row['status']:<10} {row.get('written', ''):<14} "
                  f"gen {row.get('generator_seconds', '-')} s  check {row.get('check_seconds', '-')} s  "
                  f"{row.get('detail', '')[:110]}", flush=True)
    fields = ["project", "source", "ecosystems", "generator", "generator_version", "format", "input", "status", "exit",
              "version_control", "written", "declared_in_table", "written_matches_table", "generator_seconds", "check_seconds",
              "total_seconds", "components", "package_types", "generator_issues", "issue_sources", "findings", "ntia-2021_present", "cisa-2026_present", "command", "detail"]
    with open(os.path.join(out, "source_generators.csv"), "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("written:", os.path.join(out, "source_generators.csv"))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], tuple(sys.argv[5:])))
