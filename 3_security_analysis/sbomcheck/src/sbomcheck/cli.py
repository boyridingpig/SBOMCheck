"""Command line interface.

  sbomcheck check app.tar.gz --tool syft --format spdx
        software archive (or directory): generate an SBOM with the chosen generator, at its default
        version or the one given with --version, in the chosen format, then check it
  sbomcheck check https://github.com/<owner>/<repo> --tool syft --format cyclonedx
        public GitHub repository: clone its default branch into a temporary directory, then
        go on as for a directory
  sbomcheck check sbom.json
        SBOM file: check it directly
  sbomcheck tools
        list the generators, formats and locally available versions
  sbomcheck compare a.json b.json
        compare the components of two SBOMs (two generators, two versions, two formats)

The pipeline is chosen from the input: *.json is an SBOM; *.zip, *.tar, *.tar.gz, *.tgz, *.tar.bz2,
*.tar.xz and directories are software; https://github.com/<owner>/<repo> is software that is fetched first.

Exit codes
  0    the run completed; no finding at or above --fail-on
  1    the run completed; at least one finding at or above --fail-on (the reports are kept)
  2    the run failed: bad usage or input, generator missing or failed, unreadable SBOM, internal error
  129, 130, 143   interrupted by SIGHUP, SIGINT, SIGTERM

Every run writes status.json to --out-dir, also when it fails, unless the output location would
overwrite the input: such requests are rejected without touching the directory. Output files that
an earlier run left in --out-dir are removed at the start, so a directory never holds a mix of two runs.
"""
from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import platform
import shutil
import signal
import sys
import tempfile
import traceback

from . import __version__, compare as comparison, conformance, coverage, detect_rules, generators, intake, jsonpos, report
from .sbom_load import SUPPORTED, SbomError, all_components, label, load
from .support import SupportTable

KNOWN_TOOLS = generators.TOOLS


PIPELINES = {"check-only": "existing SBOM -> check -> report",
             "generate-and-check": "software -> SBOM generator -> check -> report"}
# Files a run may write into --out-dir. Leftovers with these names are removed when a run starts.
OUTPUT_FILES = ("report.json", "report.md", "report.sarif", "status.json", "generator.log")
OUTPUT_PATTERNS = OUTPUT_FILES + ("sbom.*.cdx.json", "sbom.*.spdx.json", ".partial-sbom.*.json")


# The lowest finding level that makes `check` end with exit code 1 when --fail-on is not given.
DEFAULT_FAIL_ON = "warning"


class _Gone(argparse.Action):
    """An option that existed in an earlier release. Using it is an error that says what to use now."""

    def __init__(self, option_strings, dest, gone, nargs=0, **kwargs):
        self.gone = gone
        super().__init__(option_strings, dest, nargs=nargs, default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    def __call__(self, parser, namespace, values, option_string=None):
        parser.error(self.gone)


class UsageError(Exception):
    pass


class Interrupted(BaseException):
    def __init__(self, signum: int):
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


def _raise_interrupted(signum, _frame):
    raise Interrupted(signum)


def _tool_from_sbom(sbom: dict):
    for t in sbom.get("tools", []):
        name = t["name"].lower()
        for k in KNOWN_TOOLS:
            if k == "ort":
                # Three letters that also occur in "exporter" or "report": only the name itself counts, now
                # that the support table holds documentation for ORT and a match is compared with it. (Its
                # CycloneDX name, "OSS Review Toolkit", is one of the names the support table knows.)
                hit = name == "ort"
            else:
                hit = k in name or (k == "cdxgen" and "cyclonedx generator" in name)
            if hit:
                return k, (t["version"].lstrip("v") or None)
    return None, None


def _ask(prompt: str, choices: tuple) -> str:
    while True:
        answer = input(f"{prompt} [{'/'.join(choices)}]: ").strip().lower()
        if answer in choices:
            return answer


def _choose_generator(a) -> tuple[str, str | None, str]:
    """Tool, version and format come from the user: flags first, questions on a terminal otherwise."""
    tool, version, fmt = a.tool, a.tool_version, a.format
    interactive = (sys.stdin.isatty() and sys.stdout.isatty() and not a.quiet and not a.non_interactive
                   and not os.environ.get("CI") and not os.environ.get("SBOMCHECK_NONINTERACTIVE"))
    if not tool:
        if not interactive:
            raise UsageError(f"software input needs --tool ({', '.join(generators.TOOLS)})")
        tool = _ask("Generator", generators.TOOLS)
        version = version or (input(f"Version (empty = the default, {generators.default_version(tool)}): ").strip()
                              or None)
    if not fmt:
        if not interactive:
            raise UsageError("software input needs --format (cyclonedx or spdx)")
        fmt = _ask("SBOM format", generators.FORMATS)
    return tool, version, fmt


def _protect_input_from_outputs(out_dir: str, input_path: str, names=OUTPUT_FILES) -> None:
    """Reject aliases of an input file before cleanup, reports, or status can modify it."""
    if os.path.isdir(input_path):
        return
    input_real = os.path.normcase(os.path.realpath(input_path))
    for name in names:
        output = os.path.join(out_dir, name)
        aliases_input = os.path.normcase(os.path.realpath(output)) == input_real
        if not aliases_input and os.path.exists(input_path) and os.path.exists(output):
            aliases_input = os.path.samefile(input_path, output)
        if aliases_input:
            raise UsageError(f"output {output!r} would overwrite input {input_path!r}; "
                             "choose a separate --out-dir (no files were changed)")


def _clear_previous_outputs(out_dir: str, keep: str) -> None:
    """Remove what an earlier run wrote into `out_dir`. `keep` is this run's input, which may sit there."""
    for pattern in OUTPUT_PATTERNS:
        for path in glob.glob(os.path.join(glob.escape(out_dir), pattern)):
            if os.path.exists(keep) and os.path.exists(path) and os.path.samefile(path, keep):
                continue
            if os.path.isfile(path) or os.path.islink(path):
                os.unlink(path)


def _write_status(out_dir: str, status: dict) -> str | None:
    try:
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, "status.json")
        with open(path, "w", encoding="utf8") as fh:
            json.dump(status, fh, indent=2, ensure_ascii=False)
        return path
    except OSError:
        return None


def _check(a, run: dict, state: dict) -> dict:
    """Do the work of one run. Raises on failure; `state` says how far it got."""
    state["step"] = "input"
    repo = state.get("repository")
    if repo:                # the checkout does not exist yet; from the clone on it is a source directory
        kind = "directory"
        run["source"] = {"type": "git", "host": repo["host"], "url": repo["url"], "clone_url": repo["clone_url"],
                         "commit": None, "branch": None}
    else:
        kind = intake.classify(a.input)
        if kind != "directory" and not os.path.isfile(a.input):
            raise intake.IntakeError(f"no such file: {a.input}")
        run["input_identity"] = intake.identify(a.input, kind)
    run["input_kind"] = kind
    run["pipeline"] = "check-only" if kind == "sbom" else "generate-and-check"
    source_root = a.source
    if kind == "sbom" and a.source and not a.no_coverage and not os.path.isdir(a.source):
        raise UsageError(f"--source: no such directory: {a.source}")

    if kind == "sbom":
        sbom_path = a.input
        if a.tool or a.format:
            print("sbomcheck: the input is an SBOM; --tool, --version and --format are ignored",
                  file=sys.stderr)
    else:
        tool, version, fmt = _choose_generator(a)
        run["config"].update(tool=tool, tool_version=version, format=fmt)
        generators.check_choice(tool, fmt)
        if kind == "archive":
            state["step"] = "unpack"
            state["workdir"] = tempfile.mkdtemp(prefix="sbomcheck-")
            info = intake.extract(a.input, state["workdir"])
            source_root = info["root"]
            run["extraction"] = {"files": info["files"], "bytes": info["bytes"], "skipped_members": info["skipped"],
                                 "recorded_commit": info["commit"]}
        elif repo:
            state["step"] = "source-download"
            state["workdir"] = tempfile.mkdtemp(prefix="sbomcheck-")
            got = intake.clone(repo, state["workdir"])
            source_root = got["root"]
            run["source"].update(commit=got["commit"], branch=got["branch"])
            run["input_identity"] = dict(intake.identify(source_root, "directory", skip_top=(".git",)),
                                         commit=got["commit"])
        else:
            source_root = os.path.abspath(a.input)
        state["step"] = "generator-setup"
        resolved = generators.resolve(tool, version, allow_download=not a.no_download)
        runtime = generators.check_runtime(tool, resolved, a.allow_unsupported_runtime)
        state["step"] = "generate"
        ext = "cdx" if fmt == "cyclonedx" else "spdx"
        sbom_path = os.path.join(a.out_dir, f"sbom.{tool}-{resolved['version']}.{ext}.json")
        run["generator"] = generators.generate(tool, resolved["version"], fmt, source_root, sbom_path,
                                               log_file=os.path.join(a.out_dir, "generator.log"),
                                               allow_download=not a.no_download, resolved=resolved,
                                               runtime=runtime,
                                               source_commit=(run.get("extraction") or {}).get("recorded_commit"))
        if state.get("workdir"):    # report paths relative to the software, not to the temporary directory
            run["generator"]["command"] = [c.replace(source_root, "<source>") for c in run["generator"]["command"]]

    state["step"] = "parse"
    sbom = load(sbom_path)
    run["sbom"] = sbom_path
    run["sbom_sha256"] = intake.file_sha256(sbom_path)
    pre = True if run["pipeline"] == "generate-and-check" else conformance.is_pre_build(sbom)
    run["stage"] = "pre-build" if pre else "undeclared" if pre is None else "not pre-build"

    state["step"] = "check"
    result: dict = {"schema_version": 4, "sbomcheck_version": __version__, "run": run}
    result["sbom_summary"] = {"format": sbom["format"], "spec_version": sbom["spec_version"],
                              # components counts the described component as well; the two that follow
                              # split that number: components == root_components + additional_components
                              "components": len(all_components(sbom)),
                              "root_components": 1 if sbom.get("root") else 0,
                              "additional_components": len(all_components(sbom)) - (1 if sbom.get("root") else 0),
                              "described_component": label(sbom["root"]) if sbom.get("root") else None,
                              "tools": sbom["tools"],
                              "lifecycles": sbom["lifecycles"]}
    result["sbom_summary"]["signature"] = conformance.signature_state(sbom)
    result["conformance"] = [conformance.check_profile(sbom, p) for p in a.profile]
    result["format"] = conformance.check_format(sbom)
    result["consistency"] = conformance.check_consistency(sbom)
    result["_lines"] = jsonpos.lines(sbom["text"])       # pointer -> line, for locations; not written out

    # The project's dependency mechanisms against the generator's documentation. It runs whenever the
    # source tree is at hand and is no part of the minimum-element results above.
    if a.no_coverage:
        result["coverage"] = coverage.not_run("off", "turned off with --no-coverage")
    elif not source_root:
        result["coverage"] = coverage.not_run(
            "not_evaluated", "no source tree was given: the input is an SBOM and --source DIR was not used")
    else:
        gen = run["generator"]
        tool, version = (gen["tool"], gen["version"]) if gen else _tool_from_sbom(sbom)
        if not tool:        # a generator the checker does not know: listed by the name the SBOM gives it
            named = next((t for t in sbom.get("tools", []) if t["name"]), None)
            tool, version = (named["name"], named["version"] or None) if named else (None, None)
        dets = detect_rules.detect(source_root)
        result["coverage"] = coverage.coverage(dets, SupportTable(a.support_file), tool, version)
        result["composition"] = coverage.composition(sbom, result["coverage"])
        result["coverage"]["notes"] = coverage.field_notes(result["coverage"])

    result["findings"] = report.build_findings(result)
    return result


def cmd_check(a) -> int:
    out_dir = a.out_dir
    repo, bad_address = None, None
    try:
        repo = intake.repository(a.input)       # an address, or None when the input is a path
    except intake.IntakeError as e:
        bad_address = e                         # reported below, as a failed run with its status.json
    is_path = repo is None and bad_address is None
    try:
        if is_path:
            _protect_input_from_outputs(out_dir, a.input)
    except (UsageError, OSError) as e:
        # In particular, status.json itself may be the input: do not write a failure status here.
        print(f"sbomcheck: {e}", file=sys.stderr)
        return 2
    run = {"date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "input": os.path.abspath(a.input) if is_path else a.input, "input_kind": None, "input_identity": None,
           "pipeline": None,
           "generator": None, "profiles": list(a.profile),
           "config": {"profiles": list(a.profile), "fail_on": a.fail_on, "tool": a.tool,
                      "tool_version": a.tool_version, "format": a.format, "no_download": a.no_download,
                      "allow_unsupported_runtime": a.allow_unsupported_runtime, "coverage": not a.no_coverage},
           "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
                    "python": platform.python_version()}}
    state: dict = {"step": "output-directory", "repository": repo}
    result, paths, error, status, code = None, {}, None, "failed", 2
    try:
        os.makedirs(out_dir, exist_ok=True)
        _clear_previous_outputs(out_dir, a.input if is_path else "")
        if bad_address:
            state["step"] = "input"
            raise bad_address
        result = _check(a, run, state)
        state["step"] = "report"
        counts = {lv: sum(1 for f in result["findings"] if f["level"] == lv) for lv in report.LEVELS}
        code = report.exit_code(result["findings"], a.fail_on)
        run.update(status="completed", exit_code=code,
                   outcome="findings at or above --fail-on" if code else "no finding at or above --fail-on")
        paths = report.write_all(result, out_dir)
        status = "completed"
    except (UsageError, intake.IntakeError, generators.GeneratorError, SbomError, OSError) as e:
        error = str(e)
    except Interrupted as e:
        error, status, code = f"interrupted by signal {e.signum}", "interrupted", 128 + e.signum
    except KeyboardInterrupt:
        error, status, code = "interrupted by signal 2", "interrupted", 130
    except Exception as e:                      # an internal error must not look like "findings" (exit 1)
        error = f"internal error: {type(e).__name__}: {e}"
        if os.environ.get("SBOMCHECK_DEBUG"):
            traceback.print_exc()
    finally:
        if state.get("workdir") and not a.keep_workdir:
            shutil.rmtree(state["workdir"], ignore_errors=True)

    if status != "completed":                   # nothing half-written may pass for a report
        for name in ("report.json", "report.md", "report.sarif"):
            try:
                os.unlink(os.path.join(out_dir, name))
            except OSError:
                pass
    summary = {"schema_version": 1, "sbomcheck_version": __version__, "status": status, "exit_code": code,
               "outcome": run.get("outcome") if status == "completed" else "tool failure",
               "failed_step": None if status == "completed" else state["step"], "error": error,
               "fail_on": a.fail_on, "date": run["date"], "input": run["input"], "input_kind": run["input_kind"],
               "input_identity": run["input_identity"], "source": run.get("source"),
               "pipeline": run["pipeline"], "generator": run["generator"],
               "config": run["config"], "host": run["host"],
               "findings": None if result is None else counts,
               "files": sorted(os.listdir(out_dir)) if os.path.isdir(out_dir) else []}
    status_path = _write_status(out_dir, summary)
    if status_path and "status.json" not in summary["files"]:
        summary["files"] = sorted(summary["files"] + ["status.json"])
        _write_status(out_dir, summary)

    if status != "completed":
        print(f"sbomcheck: {error}", file=sys.stderr)
        log = os.path.join(out_dir, "generator.log")
        kept = ", ".join(x for x in (status_path, log if os.path.isfile(log) else None) if x)
        print(f"sbomcheck {__version__}: run {status} at step '{state['step']}' (exit {code}); no report was written"
              + (f". See {kept}" if kept else ""), file=sys.stderr)
        return code

    if not a.quiet:
        ident = run["input_identity"]
        digest = ident.get("sha256") or ident.get("tree_sha256")
        gen = run["generator"]
        summ = result["sbom_summary"]
        src = run.get("source")
        what = (f"{src['host']} repository, commit {src['commit']}, tree sha256 {digest}" if src
                else f"{run['input_kind']}, sha256 {digest}")
        chosen = (" (default version)" if gen and not a.tool_version
                  and gen["version"] == generators.default_version(gen["tool"]) else "")
        lines = [("input", f"{run['input']} ({what})"),
                 ("pipeline", PIPELINES[run["pipeline"]]),
                 ("generator", f"{gen['tool']} {gen['version']}{chosen}, {gen['format']} (binary from "
                               f"{gen['binary_source']}, {gen['seconds']} s)" if gen else "none (an SBOM was given)"),
                 ("SBOM", f"{run['sbom']} ({summ['format']} {summ['spec_version']}, components: "
                          f"{report.component_count(summ)})")]
        for p in result["conformance"]:
            s = p["summary"]
            gaps = (s["missing"] + s["partial"] + s["malformed"] + s["unspecified"] + s["not_expressible"]
                    + s["no_components"])
            lines.append((p["short_title"], f"{s['present']} of {s['required']} minimum elements fully present"
                          + (f"; not fully present: {', '.join(gaps)}" if gaps else "")))
        if gen and gen.get("issues"):
            lines.append(("generator", f"{len(gen['issues'])} issue(s) recorded while generating, for example: "
                          f"{gen['issues'][0]['message'][:160]} (all in generator.log)"))
        lines.append(("mechanisms", report.coverage_line(result["coverage"])))
        lines.append(("findings", f"{counts['error']} error, {counts['warning']} warning, {counts['note']} note"))
        lines.append(("result", f"{run['outcome']} {a.fail_on} (exit {code})"))
        lines.append(("output", f"{out_dir}: {', '.join(summary['files'])}"))
        print(f"sbomcheck {__version__}")
        for key, value in lines:
            print(f"  {key:<10}: {value}")
    else:
        print(f"sbomcheck {__version__}: {counts['error']} error, {counts['warning']} warning, {counts['note']} note"
              f" -> {paths['md']}")
    return code


def tools_markdown() -> str:
    """The generator capability table as a document (docs/generators.md is this text)."""
    out = ["# Generators", "",
           "`sbomcheck check <source> --tool <generator> --format <cyclonedx|spdx>` runs one of these on a source "
           "directory or a source archive and checks the SBOM it writes. No generator is given an image, firmware, "
           "a binary or a running system. This table is `generators.GENERATORS`; `sbomcheck tools` prints it.", "",
           "| Generator | `--tool` | Default version | Input | How it analyses | Runs on |", "|---|---|---|---|---|---|"]
    for tool, g in generators.GENERATORS.items():
        out.append(f"| {g['title']} | `{tool}` | {g['default']} | source {' or source '.join(g['inputs'])} | "
                   f"{g['analysis']} | {g['runtime']} |")
    out += ["", "| Generator | `--format` | Writes | Read by the checker | Arguments |", "|---|---|---|---|---|"]
    for tool, g in generators.GENERATORS.items():
        for fmt, e in g["formats"].items():
            out.append(f"| `{tool}` | `{fmt}` | {e['emits']} | {'yes' if e['checker'] else 'no: ' + e['why']} | "
                       + (f"`{e['args']}` |" if e.get('args') else "not run |"))
    out += ["", "| Generator | Installed from |", "|---|---|"]
    for tool, g in generators.GENERATORS.items():
        out.append(f"| `{tool}` | {g['source']} |")
    out += ["", "## Versions", "",
            "The versions of each generator that sbomcheck was run with, newest first; `sbomcheck tools` lists "
            "them. Each one was given to `check --version` on a source directory, for every format in the "
            "table, and the run completed. The default version is the newest of them: `check` and `setup` use "
            "it when --version is not given, and fetch it when it is not on the machine. Another published "
            "version can be given as well: it is fetched the same way, and it was not run with sbomcheck. The "
            "format a generator writes depends on its version; the columns say what each version wrote.", "",
            "| Generator | Version | CycloneDX written | SPDX written |", "|---|---|---|---|"]
    for tool, g in generators.GENERATORS.items():
        for v in g["versions"]:
            out.append(f"| `{tool}` | {v['version']}{' (default)' if v['version'] == g['default'] else ''} | "
                       f"{v.get('cyclonedx') or '-'} | {v.get('spdx') or '-'} |")
    out += ["", f"The checker reads CycloneDX {', '.join(SUPPORTED['CycloneDX'])} and SPDX "
            f"{', '.join(SUPPORTED['SPDX'])} JSON. A document in another version is refused; it is never read with "
            "another version's field mapping."]
    return "\n".join(out) + "\n"


def rules_markdown() -> str:
    """The rule mapping table as a document (docs/rules.md is this text)."""
    table = conformance.rule_table()
    kinds = {"standard-requirement": "standard requirement", "standard-recommendation": "standard recommendation",
             "format-constraint": "format constraint", "heuristic": "heuristic"}
    out = ["# Rule mapping table", "",
           "Every check has a stable identifier. This table says what each one rests on, where it reads, and when "
           "it reports. It is `data/rules.yaml`; `sbomcheck rules [RULE]` prints it and `sbomcheck rules --json` "
           "gives it to programs. Reports use the same identifiers (`check` in report.json, `ruleId` in SARIF).", "",
           "Kind says how far a rule's authority goes: a **standard requirement** is a minimum element of the "
           "standard; a **standard recommendation** is a field the standard names without requiring it (reported "
           "in the tables, never as a finding); a **format constraint** comes from the format specification or "
           "its schema; a **heuristic** is sbomcheck's own observation, which no standard states.", "",
           f"Format versions: CycloneDX {', '.join(SUPPORTED['CycloneDX'])} and SPDX {', '.join(SUPPORTED['SPDX'])}. "
           "Where a field exists only from some version on, the column says so.", "",
           "## Sources", "", "| Key | Document | Publisher | Version | Status | Source |", "|---|---|---|---|---|---|"]
    for key, std in table["standards"].items():
        out.append(f"| `{key}` | {std['title']} | {std['publisher']} | {std['version']} | {std['status']} | "
                   f"{std['source']} |")
    groups = {}
    for rid, r in table["rules"].items():
        groups.setdefault(r.get("standard") or "none (heuristics)", []).append((rid, r))
    cell = lambda text: str(text).replace("|", "\\|").replace("\n", " ")
    for key, rules in groups.items():
        out += ["", f"## Rules resting on `{key}`" if key in table["standards"] or "," in key else f"## Rules with no standard: {key}",
                "", "| Rule | Class | Kind | Clause | Read from, CycloneDX | Read from, SPDX | Reported when |",
                "|---|---|---|---|---|---|---|"]
        for rid, r in rules:
            note = f" *sbomcheck's reading:* {r['mapping_note']}" if r.get("mapping_note") else ""
            out.append(f"| `{rid}` | {r['class']} | {kinds[r['kind']]} | {cell(r['clause'])} | "
                       f"{cell(r['read_from']['cyclonedx'])} | {cell(r['read_from']['spdx'])} | "
                       f"{cell(r['condition'])}{cell(note)} |")
    return "\n".join(out) + "\n"


def cmd_tools(a) -> int:
    """The generator capability table, and what is available on this machine."""
    cache = generators.cache_dir()
    if a.markdown:
        print(tools_markdown(), end="")
        return 0
    if a.json:
        table = {tool: dict(g, downloaded=generators.downloaded_versions(tool))
                 for tool, g in generators.GENERATORS.items()}
        print(json.dumps({"generators": table, "cache_directory": cache}, indent=2))
        return 0
    print("generator   default   downloaded versions")
    for tool in generators.GENERATORS:
        print(f"{tool:<11} {generators.default_version(tool):<9} "
              f"{', '.join(generators.downloaded_versions(tool)) or '-'}")
    print("\ngenerator   supported versions")
    for tool in generators.GENERATORS:
        print(f"{tool:<11} {', '.join(generators.known_versions(tool)[1:])}")
    print("\ngenerator   format      writes                 read by this checker")
    for tool, g in generators.GENERATORS.items():
        for fmt, e in g["formats"].items():
            print(f"{tool:<11} {fmt:<11} {e['emits']:<22} {'yes' if e['checker'] else 'no: ' + e['why']}")
    print("\nAll generators take a source directory or a source archive. More with `sbomcheck tools --json`.")
    print("default: the version that runs when --version is not given. Any supported version can be given to "
          "--version;\na version that is not downloaded yet is fetched when it is first used.")
    print(f"cache directory: {cache}")
    return 0


def cmd_rules(a) -> int:
    """The rule mapping table: every check, what it rests on, where it reads, when it fails."""
    table = conformance.rule_table()
    if a.markdown:
        print(rules_markdown(), end="")
        return 0
    if a.json:
        print(json.dumps(table, indent=2, ensure_ascii=False))
        return 0
    if a.rule and a.rule not in table["rules"]:
        print(f"sbomcheck: no rule {a.rule}; `sbomcheck rules` lists them", file=sys.stderr)
        return 2
    for rid, r in table["rules"].items():
        if a.rule and rid != a.rule:
            continue
        print(f"{rid}  [{r['class']}, {r['kind']}, level {r['level']}]")
        for key in [k.strip() for k in (r.get("standard") or "").split(",") if k.strip()]:
            std = table["standards"].get(key)
            if std:
                print(f"  standard : {std['title']} ({std['version']}; {std['status']})")
                print(f"  source   : {std['source']}")
            else:
                print(f"  standard : {key}")
        print(f"  clause   : {r['clause']}")
        print(f"  reads    : CycloneDX {r['read_from']['cyclonedx']}; SPDX {r['read_from']['spdx']}")
        if r.get("mapping_note"):
            print(f"  mapping  : sbomcheck's reading. {r['mapping_note']}")
        print(f"  condition: {r['condition']}\n")
    return 0


def cmd_setup(a) -> int:
    """Download generators and what they run on, at the default or the given version."""
    tools = a.tool or list(generators.TOOLS)
    if a.tool_version and (not a.tool or len(tools) != 1):
        print("sbomcheck: --version needs exactly one --tool, for example: setup --tool syft --version "
              f"{a.tool_version}", file=sys.stderr)
        return 2
    for tool in tools:
        version = a.tool_version or generators.default_version(tool)
        try:
            got = generators.resolve(tool, version)
            generators.check_runtime(tool, got)
        except generators.GeneratorError as e:
            print(f"sbomcheck: {tool} {version}: {e}", file=sys.stderr)
            return 2
        print(f"ready: {tool} {got['version']} ({got['source']}) at {got['binary']}")
    return 0


def cmd_compare(a) -> int:
    try:
        sides = {k: load(path) for k, path in (("a", a.a), ("b", a.b))}
    except SbomError as e:
        print(f"sbomcheck: {e}", file=sys.stderr)
        return 2
    out = os.path.abspath(a.out_dir)
    try:
        for given in (a.a, a.b):
            _protect_input_from_outputs(out, given, ("compare.json", "compare.md"))
    except UsageError as e:
        print(f"sbomcheck: {e}", file=sys.stderr)
        return 2
    res = comparison.compare(sides["a"], sides["b"])
    res["inputs"] = {k: comparison.describe(path, sides[k]) for k, path in (("a", a.a), ("b", a.b))}
    res["sbomcheck"] = __version__
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "compare.json"), "w", encoding="utf8") as fh:
        json.dump(res, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(out, "compare.md"), "w", encoding="utf8") as fh:
        fh.write(comparison.markdown(res))
    m = res["metrics"]
    if not res["comparable"]:
        print(f"sbomcheck {__version__}: not compared, {res['reason']} -> {out}")
        return 0
    print(f"sbomcheck {__version__}: similarity {m['similarity']:.3f} (overlap {m['package_overlap']:.3f}, "
          f"version agreement {m['version_agreement'] if m['version_agreement'] is not None else 'n/a'}); "
          f"A {m['components_a']}, B {m['components_b']}, shared {m['matched']} -> {out}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sbomcheck", description=__doc__, allow_abbrev=False,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check an SBOM, or generate one from software and check it",
                       allow_abbrev=False)
    c.add_argument("input", help="SBOM (.json), software archive (.zip, .tar.gz, ...), source directory, or the "
                                 "address of a public GitHub repository (https://github.com/<owner>/<repo>)")
    g = c.add_argument_group("generation (software input only)")
    g.add_argument("--tool", choices=generators.TOOLS, help="SBOM generator to run")
    g.add_argument("--version", dest="tool_version", metavar="VERSION",
                   help="version of the generator, e.g. 1.56.0 (default: the generator's default version, which "
                        "`sbomcheck tools` shows; it is downloaded when it is not on this machine)")
    g.add_argument("--tool-version", action=_Gone, nargs="?",
                   gone="--tool-version was renamed: give the generator version with --version")
    g.add_argument("--format", choices=generators.FORMATS, help="SBOM format to generate")
    g.add_argument("--no-download", action="store_true", help="never download a generator")
    g.add_argument("--allow-unsupported-runtime", action="store_true",
                   help="run cdxgen even when node on PATH is outside the Node.js range the package declares")
    g.add_argument("--keep-workdir", action="store_true", help="keep the unpacked archive or the cloned repository")
    c.add_argument("--profile", action="append", choices=sorted(conformance.PROFILES),
                   help="standard to check against; repeatable (default: ntia-2021 and cisa-2026)")
    c.add_argument("--out-dir", default="sbomcheck-report",
                   help="where the reports go (default: ./sbomcheck-report); earlier output files in it are removed")
    c.add_argument("--fail-on", choices=("error", "warning", "note", "never"), default=DEFAULT_FAIL_ON,
                   help="lowest finding level that makes the exit code 1 (default: warning, so the exit code is 1 "
                        "when the check found a warning or an error; the reports are written either way)")
    c.add_argument("--quiet", action="store_true", help="print one result line instead of the summary")
    c.add_argument("--non-interactive", action="store_true",
                   help="never ask questions; missing --tool or --format is an error (also when CI is set, "
                        "or when not on a terminal)")
    o = c.add_argument_group(
        "dependency mechanisms and generator documentation",
        "With the source tree at hand (a software input, or an SBOM with --source), the check also lists the "
        "dependency mechanisms the project uses and what the documentation of the generator declares about "
        "each. This is no part of the minimum-element results.")
    o.add_argument("--no-coverage", action="store_true", help="do not run the comparison")
    o.add_argument("--coverage", action=_Gone, nargs=0,
                   gone="--coverage was removed: the comparison runs whenever the source tree is at hand "
                        "(--no-coverage turns it off)")
    o.add_argument("--source", help="source tree of the software, when the input is an SBOM; without it the "
                                    "comparison is reported as not evaluated")
    o.add_argument("--support-file", default=None, help="alternative tool_support.yaml")
    c.set_defaults(fn=cmd_check)

    t = sub.add_parser("tools", help="generator capability table and the versions of each generator to choose from")
    t.add_argument("--json", action="store_true", help="the full capability table as JSON")
    t.add_argument("--markdown", action="store_true", help="the capability table as a document (docs/generators.md)")
    t.set_defaults(fn=cmd_tools)

    r = sub.add_parser("rules", help="rule mapping table: basis, fields and condition of every check")
    r.add_argument("rule", nargs="?", help="show one rule")
    r.add_argument("--json", action="store_true")
    r.add_argument("--markdown", action="store_true", help="the table as a document (docs/rules.md)")
    r.set_defaults(fn=cmd_rules)

    k = sub.add_parser("compare", help="compare the components of two SBOMs by name, version and package URL",
                       allow_abbrev=False)
    k.add_argument("a", help="first SBOM (.json)")
    k.add_argument("b", help="second SBOM (.json)")
    k.add_argument("--out-dir", default="sbomcheck-compare",
                   help="where compare.json and compare.md go (default: ./sbomcheck-compare)")
    k.set_defaults(fn=cmd_compare)

    u = sub.add_parser("setup", help="download generators ahead of time, at their default versions")
    u.add_argument("--tool", action="append", choices=generators.TOOLS,
                   help="generator to prepare; repeatable (default: all)")
    u.add_argument("--version", dest="tool_version", metavar="VERSION",
                   help="another version than the default one, with exactly one --tool")
    u.add_argument("--tool-version", action=_Gone, nargs="?",
                   gone="--tool-version was renamed: give the generator version with --version")
    u.set_defaults(fn=cmd_setup)

    a = p.parse_args(argv)
    if a.cmd == "check" and a.profile is None:
        a.profile = list(conformance.DEFAULT_PROFILES)
    previous = {}
    try:                                         # SIGTERM and SIGHUP stop the generator and clean up, like Ctrl-C
        for sig in (signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, _raise_interrupted)
    except ValueError:                           # not in the main thread
        pass
    try:
        return a.fn(a)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
