"""The command line as changed with 0.5.9: the default generator version, --version, the options that are
gone, the two version tables of `tools`, the help of run.sh, and the default exit threshold."""
import json
import os
import pathlib
import subprocess

import pytest

from sbomcheck import cli, generators
from sbomcheck.tools import bootstrap

from test_sbom_and_scan import cdx, fake_generator, software_zip, write

REPO = pathlib.Path(__file__).resolve().parents[3]
RUN_SH = REPO / "pipeline_harness" / "sbomcheck" / "run.sh"
CASES = REPO / "1_analysis_object" / "sbomcheck" / "rule_cases" / "samples"
NANOMQ = REPO / "1_analysis_object" / "sbomcheck" / "samples" / "sboms" / "nanomq.syft.spdx.json"
REPORTS = ["report.json", "report.md", "report.sarif", "status.json"]


def _status(out):
    return json.load(open(os.path.join(out, "status.json"), encoding="utf8"))


def _report(out):
    return json.load(open(os.path.join(out, "report.json"), encoding="utf8"))


# ------------------------------------------------------------------ the default version of a generator
def test_the_default_version_is_the_newest_verified_one_and_is_defined_once():
    assert {t: generators.default_version(t) for t in generators.TOOLS} == {
        "syft": "1.57.2", "trivy": "0.76.2", "cdxgen": "13.8.0", "ort": "99.2.0", "scancodeio": "38.3.2"}
    for tool in generators.TOOLS:
        assert generators.default_version(tool) == generators.known_versions(tool)[0]
    assert bootstrap.plan() == {t: generators.default_version(t) for t in generators.TOOLS}      # setup: same data


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A machine whose generator cache holds syft 1.57.1 and nothing else, with syft 1.57.1 on PATH as well.
    Downloads are replaced by a stand-in that writes a generator of the version asked for."""
    cache = tmp_path / "cache"
    old = cache / "syft" / "1.57.1"
    old.mkdir(parents=True)
    fake_generator(old, "syft", "1.57.1")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake_generator(bindir, "syft", "1.57.1")
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(cache))
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    monkeypatch.delenv("SBOMCHECK_SYFT_BIN", raising=False)
    fetched = []

    def download(tool, version, target):
        fetched.append((tool, version))
        os.makedirs(target, exist_ok=True)
        return fake_generator(pathlib.Path(target), tool, version)
    monkeypatch.setattr(generators, "_download_release", download)
    return fetched


def test_without_version_the_default_is_fetched_and_used_although_an_older_one_is_at_hand(tmp_path, machine, capsys):
    assert generators.downloaded_versions("syft") == ["1.57.1"]
    out = str(tmp_path / "out")
    rc = cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx", "--out-dir", out])
    text = capsys.readouterr().out
    assert rc == 1 and machine == [("syft", "1.57.2")]             # fetched; the 1.57.1 copies were not used instead
    gen = _report(out)["run"]["generator"]
    assert (gen["version"], gen["binary_source"]) == ("1.57.2", "download")
    assert _status(out)["generator"]["version"] == "1.57.2" and _status(out)["config"]["tool_version"] is None
    assert "sbom.syft-1.57.2.cdx.json" in os.listdir(out)
    assert "syft 1.57.2 (default version), cyclonedx" in text
    assert "| Generator chosen | syft 1.57.2" in open(os.path.join(out, "report.md"), encoding="utf8").read()

    # the older version is still there to be asked for, and nothing is fetched for it
    out2 = str(tmp_path / "out2")
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "1.57.1", "--format",
                     "cyclonedx", "--out-dir", out2]) == 1
    text = capsys.readouterr().out
    gen = _report(out2)["run"]["generator"]
    assert (gen["version"], gen["binary_source"]) == ("1.57.1", "cache") and machine == [("syft", "1.57.2")]
    assert _status(out2)["config"]["tool_version"] == "1.57.1" and "(default version)" not in text

    # both are listed as downloaded, newest first; a second run without --version fetches nothing more
    assert generators.downloaded_versions("syft") == ["1.57.2", "1.57.1"]
    assert cli.main(["tools"]) == 0
    assert "syft        1.57.2    1.57.2, 1.57.1\n" in capsys.readouterr().out
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "spdx", "--out-dir", out,
                     "--quiet"]) == 1
    capsys.readouterr()
    assert machine == [("syft", "1.57.2")] and _status(out)["generator"]["binary_source"] == "cache"


def test_without_downloads_a_missing_default_version_is_an_error_that_says_so(tmp_path, machine, capsys):
    out = str(tmp_path / "out")
    rc = cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx", "--no-download",
                   "--out-dir", out])
    err = capsys.readouterr().err
    st = _status(out)
    assert rc == 2 and machine == [] and (st["status"], st["failed_step"]) == ("failed", "generator-setup")
    assert st["error"] == ("syft 1.57.2 (the default version) is not installed (syft on PATH is 1.57.1, which is not "
                           "the default version) and downloads are disabled (--no-download)")
    assert "syft 1.57.2 (the default version) is not installed" in err and os.listdir(out) == ["status.json"]
    # what is on the machine can be run by asking for it
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "1.57.1", "--format",
                     "cyclonedx", "--no-download", "--out-dir", out, "--quiet"]) == 1
    capsys.readouterr()


def test_a_copy_on_path_is_used_when_it_is_the_selected_version(tmp_path, monkeypatch, machine):
    bindir = tmp_path / "bin2"
    bindir.mkdir()
    fake_generator(bindir, "syft", "1.57.2")
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    got = generators.resolve("syft", None)
    assert (got["version"], got["source"]) == ("1.57.2", "PATH") and machine == []
    assert generators.resolve("syft", "1.57.1")["source"] == "cache"


def test_a_binary_named_by_the_user_is_used_as_it_is(tmp_path, monkeypatch, machine):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.40.1"))
    got = generators.resolve("syft", None)
    assert (got["version"], got["source"]) == ("1.40.1", "SBOMCHECK_SYFT_BIN") and machine == []
    with pytest.raises(generators.GeneratorError, match="is syft 1.40.1, but version 1.57.2 was requested"):
        generators.resolve("syft", "1.57.2")


def test_cdxgen_gets_its_own_node_when_none_is_usable_and_downloads_are_allowed(monkeypatch):
    calls = []
    monkeypatch.setattr(generators, "_own_node", lambda fetch: calls.append(fetch) or True)
    runtime = {"node": None, "requires_node": ">=24", "satisfied": None}
    monkeypatch.setattr(generators, "cdxgen_runtime", lambda binary: runtime)
    resolved = {"binary": "/c/cdxgen", "version": "13.8.0", "source": "cache"}
    assert generators._with_node("cdxgen", resolved, allow_download=True) is resolved and calls == [True]
    runtime.update(node="22.1.0", satisfied=False)                  # a Node.js outside the declared range
    generators._with_node("cdxgen", resolved, allow_download=True)
    assert calls == [True, True]
    generators._with_node("cdxgen", resolved, allow_download=False)     # --no-download: nothing is fetched
    runtime.update(node="24.2.0", satisfied=True)                   # the user's own Node.js is good enough
    generators._with_node("cdxgen", resolved, allow_download=True)
    generators._with_node("syft", resolved, allow_download=True)
    assert calls == [True, True]


# ------------------------------------------------------------------ setup
def test_setup_plans_default_versions_or_one_version_of_one_generator():
    assert bootstrap.plan(["syft", "trivy"]) == {"syft": "1.57.2", "trivy": "0.76.2"}
    assert bootstrap.plan(["syft"], "1.56.0") == {"syft": "1.56.0"} == bootstrap.plan(["syft"], "v1.56.0")
    for wanted in (None, [], ["syft", "trivy"]):
        with pytest.raises(generators.GeneratorError, match="--version needs exactly one generator"):
            bootstrap.plan(wanted, "1.56.0")
    with pytest.raises(generators.GeneratorError, match="is not a version"):
        bootstrap.plan(["syft"], "latest")
    with pytest.raises(generators.GeneratorError, match="named twice"):
        bootstrap.plan(["syft", "syft"])


@pytest.mark.parametrize("argv, message", [
    (["--version", "1.56.0"], "--version needs exactly one generator"),
    (["--tools", "syft,trivy", "--version", "1.56.0"], "--version needs exactly one generator"),
    (["--tools", "syft,grype"], "unknown generator grype"),
    (["--tools", ","], "--tools needs a comma-separated list")])
def test_setup_refuses_a_request_it_cannot_meet_before_any_download(monkeypatch, capsys, tmp_path, argv, message):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(generators, "resolve", lambda *a, **k: pytest.fail("nothing is to be prepared"))
    assert bootstrap.main(argv) == 2
    assert message in capsys.readouterr().err and not (tmp_path / "cache").exists()


def test_setup_with_a_version_prepares_that_version_only(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "cache"))
    seen = []
    monkeypatch.setattr(generators, "resolve", lambda tool, version, allow_download=True: seen.append((tool, version))
                        or {"binary": "/c/x", "version": version, "source": "download"})
    monkeypatch.setattr(generators, "check_runtime", lambda tool, resolved: None)
    assert bootstrap.main(["--tools", "syft", "--version", "1.56.0"]) == 0 and seen == [("syft", "1.56.0")]
    assert "Ready: syft 1.56.0" in capsys.readouterr().out
    assert bootstrap.main(["--tools", "syft,trivy"]) == 0
    assert seen[1:] == [("syft", "1.57.2"), ("trivy", "0.76.2")]
    assert "Preparing syft 1.57.2 (default version)" in capsys.readouterr().out
    # the same rule in the command of the Python package
    assert cli.main(["setup", "--version", "1.56.0"]) == 2 and len(seen) == 3
    assert "--version needs exactly one --tool" in capsys.readouterr().err


# ------------------------------------------------------------------ options that are gone
@pytest.mark.parametrize("argv, says", [
    (["check", "x.json", "--coverage"], "--coverage was removed"),
    (["check", "src", "--tool", "syft", "--tool-version", "1.57.1", "--format", "spdx"], "--tool-version was renamed"),
    (["check", "src", "--tool", "syft", "--tool-version=1.57.1", "--format", "spdx"], "--tool-version was renamed"),
    (["setup", "--tool", "syft", "--tool-version", "1.57.1"], "--tool-version was renamed")])
def test_a_removed_option_is_a_usage_error_that_names_what_to_use(capsys, argv, says):
    with pytest.raises(SystemExit) as stop:
        cli.main(argv)
    assert stop.value.code == 2 and says in capsys.readouterr().err


def test_the_help_of_check_names_version_and_none_of_the_removed_options(capsys):
    with pytest.raises(SystemExit):
        cli.main(["check", "--help"])
    text = capsys.readouterr().out
    assert "--version VERSION" in text and "--no-coverage" in text and "--source SOURCE" in text
    assert "--tool-version" not in text and "--coverage " not in text and "default: warning" in text
    from sbomcheck import __version__
    with pytest.raises(SystemExit) as stop:                        # before the command: sbomcheck's own version
        cli.main(["--version"])
    assert stop.value.code == 0 and capsys.readouterr().out.strip() == __version__


def _run_sh(tmp_path, *args):
    env = dict(os.environ, SBOMCHECK_VENV=str(tmp_path / "venv"), SBOMCHECK_TOOLS_DIR=str(tmp_path / "cache"),
               SBOMCHECK_RUNS_DIR=str(tmp_path / "runs"))
    return subprocess.run([str(RUN_SH), *args], env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("args, says", [
    (["setup", "--python-only"], "--python-only was removed"),
    (["setup", "--all-tools"], "--all-tools was removed"),
    (["setup", "--tools", "syft", "--python-only"], "--python-only was removed"),
    (["setup", "--tool-version", "1.57.1"], "--tool-version was renamed to --version"),
    (["setup", "--version", "1.56.0"], "--version 1.56.0 needs one generator"),
    (["setup", "--tools", "syft,trivy", "--version", "1.56.0"], "goes with exactly one generator"),
    (["setup", "--tools", "syft", "--version"], "--version needs a version"),
    (["setup", "--tools"], "--tools needs a comma-separated list"),
    (["setup", "--everything"], "unknown option --everything")])
def test_run_sh_setup_refuses_before_it_installs_anything(tmp_path, args, says):
    p = _run_sh(tmp_path, *args)
    assert p.returncode == 2 and says in p.stderr and p.stdout == ""
    assert not (tmp_path / "venv").exists() and not (tmp_path / "cache").exists()     # no Python, no generator


def test_run_sh_help_starts_with_check_and_is_complete(tmp_path):
    p = _run_sh(tmp_path, "help")
    assert p.returncode == 0 and p.stderr == "" and not (tmp_path / "venv").exists()
    lines = p.stdout.splitlines()
    assert "  ./run.sh check ../../1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json" in lines
    assert "  ./run.sh check https://github.com/lf-edge/ekuiper --tool syft --format spdx" in lines
    assert (RUN_SH.parent / "../../1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json").is_file()
    text = p.stdout
    for part in ("--version 1.56.0", "./run.sh tools", "--out-dir can be left out", "./run.sh check --help",
                 "exit code is 1 when the check finds a warning or an error"):
        assert part in text
    commands = [ln.split()[0] for ln in text[text.index("Commands\n"):].splitlines()[1:] if ln.startswith("  ")]
    assert commands == ["check", "tools", "setup", "compare", "rules", "demo", "test", "evaluate", "--version", "help"]
    assert text.index("./run.sh check") < text.index("Commands\n")        # check comes first
    assert lines[-1] == "More in README.md next to this script." and "SBOMCHECK_" not in text
    assert all(len(ln) <= 120 for ln in lines)
    assert _run_sh(tmp_path, "--help").stdout == text == _run_sh(tmp_path, "-h").stdout


# ------------------------------------------------------------------ the default exit threshold
def test_only_notes_or_nothing_is_exit_0(tmp_path, capsys):
    for name, notes in (("valid-base.cdx.json", 0), ("valid-base.spdx.json", 2)):
        out = str(tmp_path / name)
        assert cli.main(["check", str(CASES / name), "--out-dir", out]) == 0
        st = _status(out)
        assert st["findings"] == {"error": 0, "warning": 0, "note": notes} and st["exit_code"] == 0
        assert st["config"]["fail_on"] == "warning" and sorted(os.listdir(out)) == REPORTS
        assert "no finding at or above --fail-on warning (exit 0)" in capsys.readouterr().out
    assert cli.main(["check", str(CASES / "valid-base.spdx.json"), "--out-dir", out, "--fail-on", "note",
                     "--quiet"]) == 1
    capsys.readouterr()


def test_a_warning_is_exit_1_by_default_and_the_reports_are_written_all_the_same(tmp_path, capsys):
    default, lenient = str(tmp_path / "default"), str(tmp_path / "lenient")
    assert cli.main(["check", str(NANOMQ), "--out-dir", default]) == 1
    text = capsys.readouterr().out
    assert "findings at or above --fail-on warning (exit 1)" in text
    assert cli.main(["check", str(NANOMQ), "--out-dir", lenient, "--fail-on", "error"]) == 0
    assert "no finding at or above --fail-on error (exit 0)" in capsys.readouterr().out
    a, b = _status(default), _status(lenient)
    assert a["findings"] == b["findings"] and a["findings"]["error"] == 0 and a["findings"]["warning"] > 0
    assert (a["status"], a["exit_code"], a["config"]["fail_on"]) == ("completed", 1, "warning")
    assert (b["status"], b["exit_code"], b["config"]["fail_on"]) == ("completed", 0, "error")
    assert sorted(os.listdir(default)) == REPORTS == sorted(os.listdir(lenient))
    ra, rb = _report(default), _report(lenient)
    assert ra["findings"] == rb["findings"] and ra["conformance"] == rb["conformance"]      # same judgements
    assert ra["consistency"] == rb["consistency"] and ra["format"] == rb["format"]
    assert (ra["run"]["exit_code"], rb["run"]["exit_code"]) == (1, 0)


def test_an_error_is_exit_1_and_a_failed_run_is_exit_2(tmp_path, capsys):
    doc = cdx()
    doc["dependencies"] = [{"ref": doc["components"][0]["bom-ref"], "dependsOn": ["nowhere"]}]
    out = str(tmp_path / "out")
    assert cli.main(["check", write(tmp_path, "s.json", doc), "--out-dir", out, "--quiet"]) == 1
    st = _status(out)
    assert st["findings"]["error"] >= 1 and st["status"] == "completed" and sorted(os.listdir(out)) == REPORTS
    assert cli.main(["check", write(tmp_path, "s.json", doc), "--out-dir", out, "--quiet", "--fail-on", "error"]) == 1
    assert cli.main(["check", write(tmp_path, "s.json", doc), "--out-dir", out, "--quiet", "--fail-on", "never"]) == 0
    # a run that fails is 2 whatever the threshold, and writes no report
    for threshold in ([], ["--fail-on", "never"]):
        assert cli.main(["check", write(tmp_path, "bad.json", {"x": 1}), "--out-dir", out, *threshold]) == 2
        assert (_status(out)["status"], _status(out)["exit_code"]) == ("failed", 2) and os.listdir(out) == ["status.json"]
    assert cli.main(["check", str(tmp_path / "missing.json"), "--out-dir", out]) == 2
    assert cli.main(["check", software_zip(tmp_path), "--out-dir", out, "--non-interactive"]) == 2     # no --tool
    capsys.readouterr()
