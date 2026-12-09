#!/usr/bin/env bash
#
# sbomcheck — end-to-end entry point for the SafeIoT supply-chain pipeline. `run.sh help` prints the usage;
# README.md next to this file has the details: every option, the evaluations, the environment variables
# and how the repository's stages map to this tool.
#
# Stages 2 (unpack, generate, parse) and 3 (check) run in one invocation of sbomcheck, whose code
# lives in 3_security_analysis/sbomcheck/. Results go to 4_analysis_output/sbomcheck/runs/<run>/
# (gitignored) unless --out-dir says otherwise; the committed example is in
# 4_analysis_output/sbomcheck/example_run/ and is never written to.
#
# Exit codes: 0 completed, nothing at or above --fail-on (default: warning); 1 completed with findings
# at or above --fail-on, the reports are written; 2 the run failed (also: this script could not prepare
# the tool, or was given an option it does not have); 130/143 interrupted.
#
# Environment: SBOMCHECK_PYTHON (optional interpreter override; otherwise auto-detected), SBOMCHECK_VENV
# (virtual environment, default 3_security_analysis/sbomcheck/.venv), SBOMCHECK_RUNS_DIR (default output
# root), SBOMCHECK_TOOLS_DIR (generator cache, default ~/.cache/sbomcheck/tools). For "evaluate rules":
# SBOMCHECK_PREVIOUS_SRC (src/ directories of earlier sbomcheck versions, ':'-separated),
# SBOMCHECK_BASELINES_DIR (where the external checkers are kept, default <generator cache>/../baselines).

set -euo pipefail

SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
HARNESS_DIR="$(dirname -- "$SELF")"
REPO_ROOT="$(cd -- "$HARNESS_DIR/../.." && pwd -P)"
TOOL_DIR="$REPO_ROOT/3_security_analysis/sbomcheck"
OBJECT_DIR="$REPO_ROOT/1_analysis_object/sbomcheck"
RUNS_DIR="${SBOMCHECK_RUNS_DIR:-$REPO_ROOT/4_analysis_output/sbomcheck/runs}"
VENV="${SBOMCHECK_VENV:-$TOOL_DIR/.venv}"
PYTHON="${SBOMCHECK_PYTHON:-}"

# The generator the example flow uses for its source-archive run, at its default version.
DEMO_TOOL=syft
DEMO_FORMAT=cyclonedx

say() { printf '==> %s\n' "$*" >&2; }
die() { printf 'run.sh: %s\n' "$*" >&2; exit 2; }

usage() {
  cat <<'EOF'
sbomcheck: check an SBOM against the NTIA 2021 and CISA 2026 minimum elements.

  # check an SBOM you already have
  ./run.sh check ../../1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json

  # fetch the source from GitHub, write an SPDX SBOM with the default version of Syft, check it
  ./run.sh check https://github.com/lf-edge/ekuiper --tool syft --format spdx

  Another version of the generator: add --version 1.56.0. The versions there are: ./run.sh tools
  --out-dir can be left out: the run prints where the report is when it ends.
  Every option of check: ./run.sh check --help
  The exit code is 1 when the check finds a warning or an error; the report is written all the same.

Commands
  check INPUT [options]         check an SBOM, a source directory or archive, or a public GitHub repository
  tools                         each generator's default version, downloaded versions and supported versions
  setup [--tools a,b] [--version V]   download generators ahead of time (optional; --version with one generator)
  compare A B                   compare two SBOMs
  rules                         the rules, with their identifiers and levels
  demo [--offline]              three example runs on the bundled samples; run.sh without arguments does the same
  test [pytest options]         the unit tests
  evaluate [rules|generators|compare]   the evaluations described in README.md
  --version                     the version of sbomcheck
  help                          this text

More in README.md next to this script.
EOF
}

# ---------------------------------------------------------------- environment
choose_python() {
  [ -n "$PYTHON" ] && return
  local candidate
  for candidate in "$VENV/bin/python" python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 \
      "${HOME}/anaconda3/bin/python" "${HOME}/miniconda3/bin/python"; do
    if command -v "$candidate" >/dev/null 2>&1 \
       && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PYTHON="$candidate"
      return
    fi
  done
  die "no Python 3.9+ found; install one or set SBOMCHECK_PYTHON"
}

ensure_env() {
  [ -f "$TOOL_DIR/pyproject.toml" ] || die "cannot find the tool in $TOOL_DIR"
  choose_python
  command -v "$PYTHON" >/dev/null 2>&1 \
    || die "$PYTHON was not found. Python 3.9 or newer is required (set SBOMCHECK_PYTHON to choose an interpreter)."
  "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "Python 3.9 or newer is required; $PYTHON is $("$PYTHON" -c 'import platform; print(platform.python_version())')."

  mkdir -p -- "$(dirname -- "$VENV")" 2>/dev/null && [ -w "$(dirname -- "$VENV")" ] \
    || die "cannot write to $(dirname -- "$VENV"); set SBOMCHECK_VENV to a writable location for the virtual environment"
  # Two pipeline jobs may start at the same time: only one of them builds the environment.
  exec 9>"$VENV.lock"
  if command -v flock >/dev/null 2>&1; then flock 9; fi

  if [ ! -x "$VENV/bin/python" ]; then
    "$PYTHON" -c 'import venv, ensurepip' >/dev/null 2>&1 \
      || die "the Python modules venv and ensurepip are missing. On Debian/Ubuntu: sudo apt install python3-venv"
    say "Creating virtual environment in $VENV"
    "$PYTHON" -m venv "$VENV" || die "could not create the virtual environment in $VENV"
  fi

  local fingerprint
  fingerprint="$("$VENV/bin/python" -c 'import hashlib, sys
print(sys.version.split()[0], hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest(), sys.argv[2])' \
    "$TOOL_DIR/pyproject.toml" "$TOOL_DIR")"
  if [ "$(cat "$VENV/.sbomcheck-install" 2>/dev/null || true)" != "$fingerprint" ] \
     || ! "$VENV/bin/python" -c 'import sbomcheck, yaml' >/dev/null 2>&1; then
    say "Installing sbomcheck into the virtual environment"
    "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --no-input -e "$TOOL_DIR" \
      || die "could not install sbomcheck. The first run needs network access to PyPI (setuptools, PyYAML)."
    printf '%s\n' "$fingerprint" > "$VENV/.sbomcheck-install"
  fi
  [ -x "$VENV/bin/sbomcheck" ] || die "the installation did not produce $VENV/bin/sbomcheck"
  exec 9>&-
}

new_run_dir() { printf '%s/%s%s-%s' "$RUNS_DIR" "$1" "$(date -u +%Y%m%dT%H%M%SZ)" "$$"; }

# ---------------------------------------------------------------- running a child and passing signals on
child=""
signalled=0
on_signal() {
  signalled="$1"
  if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null || true; fi
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP

run_child() {   # run "$@", forward INT/TERM/HUP to it, return its exit code
  local rc=0
  "$@" &
  child=$!
  wait "$child" || rc=$?
  while kill -0 "$child" 2>/dev/null; do wait "$child" || rc=$?; done   # a trapped signal ends `wait` early
  child=""
  if [ "$signalled" != 0 ]; then exit "$signalled"; fi
  return "$rc"
}

# ---------------------------------------------------------------- the example flow
demo_names=()
demo_codes=()
demo_dirs=()

demo_step() {   # demo_step NAME TITLE sbomcheck-args...
  local name="$1" title="$2" rc=0
  shift 2
  say "Example $name: $title"
  run_child "$VENV/bin/sbomcheck" check "$@" --out-dir "$DEMO_DIR/$name" || rc=$?
  demo_names+=("$name"); demo_codes+=("$rc"); demo_dirs+=("$DEMO_DIR/$name")
  printf '\n'
}

demo() {
  local offline=0 arg
  for arg in "$@"; do
    case "$arg" in
      --offline) offline=1 ;;
      *) die "demo: unknown option $arg (the only option is --offline)" ;;
    esac
  done
  ensure_env
  DEMO_DIR="$(new_run_dir demo-)"
  mkdir -p -- "$DEMO_DIR"
  say "sbomcheck example flow. This is a demonstration on the samples in 1_analysis_object/sbomcheck/."
  say "Results: $DEMO_DIR"
  printf '\n' >&2

  demo_step 01-sbom-cyclonedx "existing CycloneDX SBOM -> check -> report" \
    "$OBJECT_DIR/samples/sboms/nanomq.cdxgen13.cdx.json"
  demo_step 02-sbom-spdx "existing SPDX 2.3 SBOM -> check -> report" \
    "$OBJECT_DIR/samples/sboms/nanomq.syft.spdx.json"

  if [ "$offline" = 1 ]; then
    say "Example 03-source-archive skipped (--offline): it needs $DEMO_TOOL, downloaded on first use"
  else
    # Pack the sample source tree the same way every time, so the archive has the same SHA-256 on every machine.
    mkdir -p -- "$DEMO_DIR/input"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00:00Z' \
        --mode='u+rwX,go+rX,go-w' -C "$OBJECT_DIR/samples/source" -cf - demo-iot-gateway \
      | gzip -n > "$DEMO_DIR/input/demo-iot-gateway.tar.gz"
    demo_step 03-source-archive \
      "source archive -> $DEMO_TOOL, default version ($DEMO_FORMAT) -> SBOM -> check -> report" \
      "$DEMO_DIR/input/demo-iot-gateway.tar.gz" \
      --tool "$DEMO_TOOL" --format "$DEMO_FORMAT"
  fi

  local i failed=0
  printf 'Example flow summary\n'
  for i in "${!demo_names[@]}"; do
    case "${demo_codes[$i]}" in
      0) printf '  %-20s report written; no warning or error (exit 0)\n' "${demo_names[$i]}" ;;
      1) printf '  %-20s report written; the check found warnings or errors (exit 1, expected for these samples)\n' "${demo_names[$i]}" ;;
      *) printf '  %-20s RUN FAILED, no report (exit %s)\n' "${demo_names[$i]}" "${demo_codes[$i]}"; failed=1 ;;
    esac
    printf '  %-20s %s/report.md\n' "" "${demo_dirs[$i]}"
  done
  if [ "$failed" = 1 ]; then
    printf 'At least one example run failed; see status.json in its directory.\n'
    exit 2
  fi
  printf 'All example runs completed. A committed copy of such a run is in 4_analysis_output/sbomcheck/example_run/.\n'
}

# ---------------------------------------------------------------- dispatch
cmd="${1:-demo}"
if [ "$#" -gt 0 ]; then shift; fi

case "$cmd" in
  help|-h|--help)
    usage
    ;;
  demo)
    demo "$@"
    ;;
  setup)
    # setup                          all five generators, each at its default version
    # setup --tools a,b              the named generators, each at its default version
    # setup --tools a --version V    one generator at version V
    # Everything is refused here, before Python or a generator is touched, when the request cannot be met.
    tools=""; version=""; have_tools=0; have_version=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --tools) [ "$#" -ge 2 ] || die "setup: --tools needs a comma-separated list, for example --tools syft,trivy"
                 tools="$2"; have_tools=1; shift ;;
        --tools=*) tools="${1#--tools=}"; have_tools=1 ;;
        --version) [ "$#" -ge 2 ] || die "setup: --version needs a version, for example --tools syft --version 1.56.0"
                   version="$2"; have_version=1; shift ;;
        --version=*) version="${1#--version=}"; have_version=1 ;;
        --python-only) die "setup: --python-only was removed. Python is prepared by the first check, tools or --version; nothing was installed" ;;
        --all-tools) die "setup: --all-tools was removed. 'setup' without options prepares all five generators; nothing was installed" ;;
        --tool-version|--tool-version=*) die "setup: --tool-version was renamed to --version" ;;
        *) die "setup: unknown option $1 (the options are --tools a,b and --version V)" ;;
      esac
      shift
    done
    if [ "$have_tools" = 1 ]; then
      [ -n "$tools" ] || die "setup: --tools needs a comma-separated list, for example --tools syft,trivy"
    fi
    if [ "$have_version" = 1 ]; then
      [ -n "$version" ] || die "setup: --version needs a version, for example --tools syft --version 1.56.0"
      case "$tools" in
        "") die "setup: --version $version needs one generator: setup --tools syft --version $version" ;;
        *,*) die "setup: --version $version goes with exactly one generator, not with '$tools'" ;;
      esac
    fi
    ensure_env
    set --
    if [ "$have_tools" = 1 ]; then set -- "$@" --tools "$tools"; fi
    if [ "$have_version" = 1 ]; then set -- "$@" --version "$version"; fi
    run_child "$VENV/bin/python" -m sbomcheck.tools.bootstrap "$@"
    "$VENV/bin/sbomcheck" tools
    ;;
  check)
    ensure_env
    has_out=0
    for arg in "$@"; do
      case "$arg" in --out-dir|--out-dir=*|-h|--help) has_out=1 ;; esac
    done
    if [ "$has_out" = 0 ]; then set -- "$@" --out-dir "$(new_run_dir "")"; fi
    trap - INT TERM HUP
    exec "$VENV/bin/sbomcheck" check "$@"      # exec: signals and the exit code are sbomcheck's own
    ;;
  test)
    ensure_env
    "$VENV/bin/python" -c 'import pytest' >/dev/null 2>&1 \
      || "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --no-input 'pytest>=7' \
      || die "could not install pytest (network access to PyPI is needed once)"
    cd -- "$TOOL_DIR"
    trap - INT TERM HUP
    exec "$VENV/bin/python" -m pytest "$@"
    ;;
  evaluate)
    ensure_env
    case "${1:-}" in
      rules)
        out="$(new_run_dir rules-)"
        baselines="${SBOMCHECK_BASELINES_DIR:-$("$VENV/bin/python" -c 'import os; from sbomcheck import generators; print(os.path.join(os.path.dirname(generators.cache_dir()), "baselines"))')}"
        say "Preparing the external checkers in $baselines"
        run_child "$VENV/bin/python" "$TOOL_DIR/eval/fetch_baselines.py" "$baselines" \
          || say "The external checkers could not be prepared; they are recorded as not run."
        say "Judging the labelled samples in 1_analysis_object/sbomcheck/rule_cases; results: $out"
        set -- "$OBJECT_DIR/rule_cases" "$out" --baselines "$baselines"
        # one or more src/ directories of earlier versions, separated by ':'
        if [ -n "${SBOMCHECK_PREVIOUS_SRC:-}" ]; then
          old_ifs=$IFS; IFS=:
          for prev in $SBOMCHECK_PREVIOUS_SRC; do set -- "$@" --previous "$prev"; done
          IFS=$old_ifs
        fi
        run_child "$VENV/bin/python" "$TOOL_DIR/eval/run_rule_cases.py" "$@"
        exit 0
        ;;
      generators)
        shift
        out="$(new_run_dir generators-)"
        say "Fetching the evaluation projects listed in 1_analysis_object/sbomcheck/manifest.tsv"
        run_child "$OBJECT_DIR/fetch_samples.sh" "$@"
        say "Running ORT and ScanCode.io on each project, both formats; results: $out"
        run_child "$VENV/bin/python" "$TOOL_DIR/eval/run_source_generators.py" \
          "$OBJECT_DIR/manifest.tsv" "$OBJECT_DIR/downloads/archives" "$OBJECT_DIR/downloads/repos" "$out" "$@"
        exit 0
        ;;
      compare)
        shift
        if [ "$#" -eq 0 ]; then                  # default: every earlier generator run under the runs directory
          for d in "$RUNS_DIR"/evaluation-* "$RUNS_DIR"/generators-*; do [ -d "$d" ] && set -- "$@" "$d"; done
          [ "$#" -gt 0 ] || die "evaluate compare: no generator runs in $RUNS_DIR; run 'evaluate' or 'evaluate generators' first, or name run directories"
        fi
        out="$(new_run_dir compare-)"
        say "Comparing the SBOMs of each project across generators, versions, formats and inputs; results: $out"
        run_child "$VENV/bin/python" "$TOOL_DIR/eval/run_comparisons.py" "$out" "$@"
        exit 0
        ;;
      "") ;;
      *) die "evaluate: unknown evaluation '$1' (rules, generators, compare, or nothing for the 0.3.0 matrix)" ;;
    esac
    out="$(new_run_dir evaluation-)"
    say "Fetching the evaluation projects listed in 1_analysis_object/sbomcheck/manifest.tsv"
    run_child "$OBJECT_DIR/fetch_samples.sh"
    say "Running every generator setup on every project; results: $out"
    run_child "$VENV/bin/python" "$TOOL_DIR/eval/run_pipeline.py" \
      "$OBJECT_DIR/manifest.tsv" "$OBJECT_DIR/downloads/archives" "$out"
    ;;
  *)
    ensure_env
    trap - INT TERM HUP
    exec "$VENV/bin/sbomcheck" "$cmd" "$@"
    ;;
esac
