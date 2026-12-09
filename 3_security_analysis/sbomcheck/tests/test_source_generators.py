"""ORT and ScanCode.io: the capability table, what is run, and what happens when it goes wrong.

No generator is started here: the process runner is replaced. The real runs are recorded in
4_analysis_output/sbomcheck/evaluation/source_generators.
"""
import hashlib
import json
import os
import subprocess
import tarfile

import pytest

from sbomcheck import cli, generators, provision, sbom_load
from sbomcheck.generators import GENERATORS, GeneratorError
from sbomcheck.tools import bootstrap

ORT = {"binary": "/cache/ort/99.0.0/bin/ort", "version": "99.0.0", "source": "cache",
       "java": {"home": "/cache/jre", "version": "25.0.5"}, "python_inspector": {"bin": "/cache/pi/bin"}}
SCIO = {"binary": "/cache/scancodeio/38.2.0/bin/run", "version": "38.2.0", "source": "cache"}
CDX = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}


# ------------------------------------------------------------------ capability table
def test_the_table_lists_five_generators_with_what_they_take_and_write():
    assert generators.TOOLS == ("syft", "trivy", "cdxgen", "ort", "scancodeio")
    for tool, spec in GENERATORS.items():
        assert spec["default"] and spec["runtime"] and spec["analysis"] and spec["source"], tool
        assert set(spec["inputs"]) == {"directory", "archive"}, tool                # source tree, unpacked or packed
        assert set(spec["formats"]) == {"cyclonedx", "spdx"}, tool
        for fmt, f in spec["formats"].items():
            assert f["emits"] and f["checker"] in (True, False), (tool, fmt)
            if not f["checker"]:
                assert f["why"], (tool, fmt)                      # a refused combination says why


def test_no_generator_takes_an_image_firmware_or_binary():
    for spec in GENERATORS.values():
        assert not any(word in " ".join(spec["inputs"]).lower() for word in ("image", "firmware", "binary", "runtime"))


def test_what_each_new_generator_writes_is_a_version_the_checker_reads():
    for tool in ("ort", "scancodeio"):
        for fmt, name in (("cyclonedx", "CycloneDX"), ("spdx", "SPDX")):
            emits = GENERATORS[tool]["formats"][fmt]["emits"]
            assert emits.split() == [name, emits.split()[1], "JSON"], (tool, fmt, emits)
            assert emits.split()[1] in sbom_load.SUPPORTED[name], (tool, fmt, emits)
            assert GENERATORS[tool]["formats"][fmt]["checker"] is True


def test_cdxgen_spdx_is_recorded_as_spdx_3_and_refused_before_anything_runs():
    spec = GENERATORS["cdxgen"]["formats"]["spdx"]
    assert spec["checker"] is False and "SPDX 3" in spec["emits"]
    with pytest.raises(GeneratorError) as e:
        generators.check_choice("cdxgen", "spdx")
    assert "SPDX 3" in str(e.value) and "2.3" in str(e.value)
    generators.check_choice("cdxgen", "cyclonedx")
    for tool in ("ort", "scancodeio"):
        for fmt in generators.FORMATS:
            generators.check_choice(tool, fmt)


def test_tools_command_prints_the_table(capsys):
    assert cli.main(["tools", "--json"]) == 0
    table = json.loads(capsys.readouterr().out)
    assert {"ort", "scancodeio"} <= set(table["generators"])
    assert table["generators"]["ort"]["default"] == GENERATORS["ort"]["default"] == generators.default_version("ort")
    assert table["generators"]["ort"]["downloaded"] == generators.downloaded_versions("ort")


# ------------------------------------------------------------------ plans
def checkout(tmp_path):
    """A source directory under version control, as far as ORT's adapter looks: it has a .git entry."""
    src = tmp_path / "checkout"
    (src / ".git").mkdir(parents=True)
    (src / "setup.py").write_text("")
    return str(src)


def test_ort_runs_analyzer_then_reporter_and_nothing_else(tmp_path):
    src = checkout(tmp_path)
    plan = generators.build_plan("ort", ORT, src, str(tmp_path / "out.json"), "cyclonedx", str(tmp_path / "work"))
    names = [s["name"] for s in plan["steps"]]
    assert names == ["ORT Analyzer", "ORT Reporter"]
    analyze, report = (s["cmd"] for s in plan["steps"])
    assert analyze[0] == ORT["binary"] and analyze[analyze.index("analyze"):][:3] == ["analyze", "-i", src]
    assert plan["source_context"] is None and not (tmp_path / "work" / "ort-input").exists()   # analysed in place
    assert not any(word in analyze + report for word in ("scan", "advise", "evaluate", "download", "notify"))
    assert "ort.analyzer.packageManagers.PIP.options.analyzeSetupPyInsecurely=false" in analyze
    assert report[report.index("-f") + 1] == "CycloneDX" and "CycloneDX=output.file.formats=json" in report
    assert plan["steps"][0]["ok"] == (0, 2) and plan["steps"][1]["ok"] == (0,)
    assert plan["env"]["JAVA_HOME"] == "/cache/jre" and plan["env"]["PATH"].startswith("/cache/pi/bin" + os.pathsep)
    assert plan["env"]["ORT_DATA_DIR"].startswith(str(tmp_path / "work"))   # never the user's ~/.ort
    assert plan["result"].endswith("bom.cyclonedx.json")
    config = next(iter(plan["files"].values()))
    assert 'type: "SPDX"' in config and "ScanCode" not in config


def test_ort_spdx_is_asked_for_as_2_3_json(tmp_path):
    plan = generators.build_plan("ort", ORT, checkout(tmp_path), str(tmp_path / "o.json"), "spdx", str(tmp_path / "w"))
    report = plan["steps"][1]["cmd"]
    assert report[report.index("-f") + 1] == "SpdxDocument"
    assert "SpdxDocument=spdxVersion=SPDX-2.3" in report and "SpdxDocument=output.file.formats=json" in report
    assert plan["result"].endswith("bom.spdx.json")


@pytest.mark.parametrize("fmt", ["cyclonedx", "spdx"])
def test_scancodeio_runs_one_source_pipeline_and_writes_the_sbom_to_stdout(tmp_path, monkeypatch, fmt):
    src = tmp_path / "src"
    src.mkdir()
    (src / "go.mod").write_text("module example.com/x\n")
    monkeypatch.delenv("SBOMCHECK_SCANCODEIO_PIPELINE", raising=False)
    out = str(tmp_path / "sbom.json")
    plan = generators.build_plan("scancodeio", SCIO, str(src), out, fmt, str(tmp_path / "work"))
    (step,) = plan["steps"]
    assert step["cmd"][:2] == [SCIO["binary"], "inspect_packages:StaticResolver"] and step["cmd"][-2:] == ["--format", fmt]
    assert step["stdout"] == out and plan["result"] == out
    staged = step["cmd"][2]
    # ScanCode.io 38.2.0 fails on a manifest at the top of the scanned directory: the tree is one level down
    assert os.path.isfile(os.path.join(staged, os.listdir(staged)[0], "go.mod"))
    assert plan["env"]["SCANCODEIO_DB_NAME"].startswith(str(tmp_path / "work"))
    assert "scancode" not in os.path.basename(step["cmd"][0])                # the ScanCode.io entry point, not Toolkit


def test_scancodeio_pipeline_can_be_chosen_from_the_source_pipelines_only(monkeypatch):
    monkeypatch.setenv("SBOMCHECK_SCANCODEIO_PIPELINE", "scan_codebase")
    assert generators.scancodeio_pipeline() == "scan_codebase"
    monkeypatch.setenv("SBOMCHECK_SCANCODEIO_PIPELINE", "analyze_docker_image")
    with pytest.raises(GeneratorError) as e:
        generators.scancodeio_pipeline()
    assert "analyze_docker_image" in str(e.value)


# ------------------------------------------------------------------ running
def fake_runner(script):
    """script: list of (exit code, stderr, file to write or None, content). One entry per step."""
    calls = []

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        code, err, write, content = script[len(calls)]
        calls.append({"cmd": cmd, "env": env, "stdout_file": stdout_file, "cwd": cwd})
        target = stdout_file or write
        if target and content is not None:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf8") as fh:
                fh.write(content)
        return subprocess.CompletedProcess(cmd, code, "", err)
    return run, calls


def analyzer_result(path, issues):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf8") as fh:
        json.dump({"analyzer": {"result": {"issues": issues}}}, fh)


def test_ort_analyzer_issues_are_kept_and_the_sbom_is_still_delivered(tmp_path, monkeypatch):
    out = tmp_path / "sbom.json"
    calls = []

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        calls.append(cmd)
        if "analyze" in cmd:
            analyzer_result(os.path.join(cmd[cmd.index("-o") + 1], "analyzer-result.json"),
                            {"NPM::web/package.json:": [{"severity": "ERROR", "message": "No lockfile\n found"}]})
            return subprocess.CompletedProcess(cmd, 2, "", "Unresolved issues: 1 errors")
        target = os.path.join(cmd[cmd.index("-o") + 1], "bom.cyclonedx.json")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf8") as fh:
            json.dump(CDX, fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(generators, "_run", run)
    log = tmp_path / "generator.log"
    rec = generators.generate("ort", None, "cyclonedx", str(tmp_path), str(out), str(log), resolved=ORT)
    assert json.loads(out.read_text())["bomFormat"] == "CycloneDX" and len(calls) == 2
    assert rec["issues"] == [{"severity": "ERROR", "where": "NPM::web/package.json:", "message": "No lockfile found"}]
    assert rec["command"].count("&&") == 1 and [c[0] for c in rec["commands"]] == ["ort", "ort"]
    assert rec["emits"] == "CycloneDX 1.6 JSON" and rec["binary_sha256"] is None
    assert "issues recorded by the ORT Analyzer" in log.read_text() and "No lockfile found" in log.read_text()
    assert not any(os.path.basename(p).startswith(".partial-") for p in os.listdir(tmp_path))


def test_ort_analyzer_crash_stops_the_run_and_leaves_no_sbom(tmp_path, monkeypatch):
    out = tmp_path / "sbom.json"
    out.write_text("{}")                                      # left by an earlier run
    run, calls = fake_runner([(1, "Exception in thread main: VcsInfo cannot be found", None, None)])
    monkeypatch.setattr(generators, "_run", run)
    with pytest.raises(GeneratorError) as e:
        generators.generate("ort", None, "spdx", str(tmp_path), str(out), str(tmp_path / "g.log"), resolved=ORT)
    assert "ORT Analyzer: exit 1" in str(e.value) and "no SBOM was produced" in str(e.value)
    assert "VcsInfo" in str(e.value) and len(calls) == 1      # the Reporter is not started
    assert not out.exists() and "exit code" in (tmp_path / "g.log").read_text()


def test_a_java_stack_trace_is_reported_by_its_message_not_its_last_frames(tmp_path, monkeypatch):
    trace = ("12:00:00 INFO  something\n"
             'Exception in thread "main" java.lang.IllegalArgumentException: The VcsInfo(type=Git) of project '
             "'PIP::x:1.0' cannot be found in Repository(vcs=VcsInfo(type=))\n"
             + "".join(f"\tat org.example.Frame{i}.run(Frame.kt:{i})\n" for i in range(40)))
    run, _ = fake_runner([(1, trace, None, None)])
    monkeypatch.setattr(generators, "_run", run)
    with pytest.raises(GeneratorError) as e:
        generators.generate("ort", None, "cyclonedx", str(tmp_path), str(tmp_path / "s.json"), resolved=ORT)
    assert "cannot be found in Repository" in str(e.value) and "Frame39" not in str(e.value)


def test_ort_reporter_failure_is_named(tmp_path, monkeypatch):
    run, calls = fake_runner([(0, "", None, None), (1, "reporter broke", None, None)])
    monkeypatch.setattr(generators, "_run", run)
    with pytest.raises(GeneratorError) as e:
        generators.generate("ort", None, "cyclonedx", str(tmp_path), str(tmp_path / "s.json"), resolved=ORT)
    assert "ORT Reporter: exit 1" in str(e.value) and len(calls) == 2


@pytest.mark.parametrize("content, problem", [("", "wrote no SBOM"), ("Traceback ...", "not valid JSON"),
                                              ("[1, 2]", "not a JSON object")])
def test_scancodeio_output_that_is_not_an_sbom_is_a_failure(tmp_path, monkeypatch, content, problem):
    src = tmp_path / "src"
    src.mkdir()
    (src / "setup.py").write_text("")
    run, _calls = fake_runner([(0, "", None, content)])
    monkeypatch.setattr(generators, "_run", run)
    out = tmp_path / "sbom.json"
    with pytest.raises(GeneratorError) as e:
        generators.generate("scancodeio", None, "spdx", str(src), str(out), resolved=SCIO)
    assert problem in str(e.value) and not out.exists()


def test_scancodeio_success_moves_stdout_into_place(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("requests==2.32.0\n")
    run, calls = fake_runner([(0, "", None, json.dumps(CDX))])
    monkeypatch.setattr(generators, "_run", run)
    out = tmp_path / "sbom.json"
    rec = generators.generate("scancodeio", None, "cyclonedx", str(src), str(out), resolved=SCIO)
    assert json.loads(out.read_text()) == CDX and rec["issues"] == []
    assert rec["command"][:2] == ["run", "inspect_packages:StaticResolver"] and rec["command"][-2:] == [">", str(out)]
    assert "<work>" in " ".join(rec["command"]) and rec["environment"]["SCANCODEIO_DB_NAME"].startswith("<work>")


def test_a_generator_that_does_not_finish_is_stopped_and_reported(tmp_path, monkeypatch):
    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        raise subprocess.TimeoutExpired(cmd, timeout)
    monkeypatch.setattr(generators, "_run", run)
    with pytest.raises(GeneratorError) as e:
        generators.generate("ort", None, "cyclonedx", str(tmp_path), str(tmp_path / "s.json"), resolved=ORT, timeout=5)
    assert "did not finish within 5 s (ORT Analyzer)" in str(e.value)


def test_check_reports_a_failed_generator_in_status_json_and_writes_no_report(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "setup.py").write_text("")
    monkeypatch.setattr(generators, "resolve", lambda tool, version, allow_download=True: ORT)
    monkeypatch.setattr(generators, "check_runtime", lambda *a, **k: None)
    run, _ = fake_runner([(1, "boom", None, None)])
    monkeypatch.setattr(generators, "_run", run)
    out = tmp_path / "out"
    code = cli.main(["check", str(src), "--tool", "ort", "--format", "cyclonedx", "--out-dir", str(out), "--quiet"])
    assert code == 2
    status = json.loads((out / "status.json").read_text())
    assert status["status"] == "failed" and status["failed_step"] == "generate" and "ORT Analyzer: exit 1" in status["error"]
    assert sorted(os.listdir(out)) == ["generator.log", "status.json"]


def test_check_with_ort_writes_reports_and_records_the_generator(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    (src / "setup.py").write_text("")
    monkeypatch.setattr(generators, "resolve", lambda tool, version, allow_download=True: ORT)
    monkeypatch.setattr(generators, "check_runtime", lambda *a, **k: None)

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        if "analyze" in cmd:
            analyzer_result(os.path.join(cmd[cmd.index("-o") + 1], "analyzer-result.json"), {})
        else:
            target = os.path.join(cmd[cmd.index("-o") + 1], "bom.spdx.json")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf8") as fh:
                json.dump({"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
                           "name": "x", "documentNamespace": "https://example.com/x",
                           "creationInfo": {"created": "2026-10-01T08:30:00Z", "creators": ["Tool: ort-99.0.0"]},
                           "packages": []}, fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(generators, "_run", run)
    out = tmp_path / "out"
    code = cli.main(["check", str(src), "--tool", "ort", "--format", "spdx", "--out-dir", str(out), "--quiet",
                     "--fail-on", "never"])
    assert code == 0
    rep = json.loads((out / "report.json").read_text())
    assert rep["run"]["generator"]["tool"] == "ort" and rep["run"]["generator"]["emits"] == "SPDX 2.3 JSON"
    assert rep["sbom_summary"]["format"] == "SPDX" and rep["sbom_summary"]["spec_version"] == "2.3"
    assert "sbom.ort-99.0.0.spdx.json" in os.listdir(out)


# ------------------------------------------------------------------ provisioning
def test_managed_generators_are_not_installed_when_downloads_are_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path))
    monkeypatch.delenv("SBOMCHECK_SCANCODEIO_BIN", raising=False)
    with pytest.raises(GeneratorError) as e:
        generators.resolve("scancodeio", None, allow_download=False)
    default = generators.default_version("scancodeio")
    assert f"sbomcheck setup --tool scancodeio --version {default}" in str(e.value)
    assert not any(tmp_path.iterdir()) or not (tmp_path / "scancodeio" / default / "bin" / "run").exists()


def test_ort_needs_java_25_and_says_so_when_it_cannot_get_one(tmp_path, monkeypatch):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path))
    monkeypatch.delenv("SBOMCHECK_JAVA_HOME", raising=False)
    monkeypatch.setattr(provision, "java_version", lambda java: "21.0.2")
    monkeypatch.setattr(provision.shutil, "which", lambda name: "/usr/bin/java" if name == "java" else None)
    with pytest.raises(GeneratorError) as e:
        generators.resolve("ort", None, allow_download=False)
    assert "25" in str(e.value)


def test_a_downloaded_archive_with_the_wrong_sha256_is_not_installed(tmp_path, monkeypatch):
    def download(url, dest):
        with open(dest, "wb") as fh:
            fh.write(b"not the release")
        return hashlib.sha256(b"not the release").hexdigest()
    monkeypatch.setattr(provision, "download", download)
    monkeypatch.setattr(provision, "ensure_java", lambda *a, **k: {"home": "/j", "version": "25"})
    with pytest.raises(provision.ProvisionError) as e:
        provision.install_ort(str(tmp_path), "99.0.0")
    assert "checksum mismatch" in str(e.value) and not (tmp_path / "ort" / "99.0.0" / "bin" / "ort").exists()


def test_release_archives_cannot_write_outside_their_directory(tmp_path):
    bad = tmp_path / "bad.tgz"
    payload = tmp_path / "x"
    payload.write_text("x")
    with tarfile.open(bad, "w:gz") as tar:
        tar.add(payload, arcname="ort-99.0.0/../../escape")
    with pytest.raises(provision.ProvisionError):
        provision.extract_release(str(bad), str(tmp_path / "dest"))
    assert not (tmp_path / "escape").exists()


def test_staging_keeps_the_tree_and_adds_one_level(tmp_path):
    src = tmp_path / "proj"
    (src / "pkg").mkdir(parents=True)
    (src / "go.mod").write_text("module x\n")
    (src / "pkg" / "a.go").write_text("package pkg\n")
    stage = provision.stage_one_level_down(str(src), str(tmp_path / "work"))
    (inner,) = os.listdir(stage)
    assert sorted(os.listdir(os.path.join(stage, inner))) == ["go.mod", "pkg"]
    assert open(os.path.join(stage, inner, "pkg", "a.go")).read() == "package pkg\n"
    assert (src / "go.mod").read_text() == "module x\n"


# ------------------------------------------------------------------ one setup for all
def _recording_resolve(monkeypatch):
    seen = []

    def resolve(tool, version, allow_download=True):
        seen.append((tool, version))
        return {"binary": f"/c/{tool}/{version}/{tool}", "version": version, "source": "cache"}
    monkeypatch.setattr(generators, "resolve", resolve)
    monkeypatch.setattr(generators, "check_runtime", lambda tool, resolved: None)
    return seen


def test_setup_prepares_all_five_at_their_default_versions(monkeypatch):
    seen = _recording_resolve(monkeypatch)
    record = bootstrap.setup()
    assert seen == [(t, generators.default_version(t)) for t in generators.TOOLS]
    assert set(record["tools"]) == set(generators.TOOLS)


def test_setup_can_be_limited_and_refuses_unknown_names(monkeypatch):
    seen = _recording_resolve(monkeypatch)
    record = bootstrap.setup(["ort", "scancodeio"])
    assert list(record["tools"]) == ["ort", "scancodeio"]
    assert seen == [("ort", generators.default_version("ort")), ("scancodeio", generators.default_version("scancodeio"))]
    with pytest.raises(GeneratorError, match="unknown generator fossa"):
        bootstrap.setup(["ort", "fossa"])
    assert len(seen) == 2                                         # refused before anything was prepared


# ------------------------------------------------------------------ ORT and a source without version control
COMMIT = "a20fc6dce1bfa47657e50760458383f815944ba2"


def plain_source(tmp_path):
    src = tmp_path / "unpacked" / "fledge-1.0"
    (src / "python").mkdir(parents=True)
    (src / "python" / "setup.py").write_text('setup(name="x", url="https://github.com/example/x")\n')
    return src


def test_version_control_is_found_at_or_above_the_source(tmp_path):
    src = plain_source(tmp_path)
    assert provision.version_control_root(str(src)) is None
    (tmp_path / "unpacked" / ".hg").mkdir()
    assert provision.version_control_root(str(src / "python")) == str(tmp_path / "unpacked")
    (src / ".git").write_text("gitdir: ../elsewhere\n")            # a worktree or submodule: .git is a file
    assert provision.version_control_root(str(src / "python")) == str(src)


@pytest.mark.parametrize("commit", [COMMIT, None])
def test_ort_gets_a_copy_with_a_placeholder_git_context_when_the_source_has_none(tmp_path, commit):
    src = plain_source(tmp_path)
    work = tmp_path / "work"
    plan = generators.build_plan("ort", ORT, str(src), str(tmp_path / "o.json"), "cyclonedx", str(work), commit)
    analyze = plan["steps"][0]["cmd"]
    staged = analyze[analyze.index("-i") + 1]
    assert staged == str(work / "ort-input" / "fledge-1.0") and staged != str(src)
    assert open(os.path.join(staged, "python", "setup.py")).read() == (src / "python" / "setup.py").read_text()
    # the source itself is not written to
    assert sorted(os.listdir(src)) == ["python"]
    head = open(os.path.join(staged, ".git", "HEAD")).read()
    assert head == ((commit + "\n") if commit else "ref: refs/heads/main\n")
    config = open(os.path.join(staged, ".git", "config")).read()
    url = "https://sbomcheck.invalid/source-without-version-control/fledge-1.0"
    assert f"url = {url}\n" in config
    # no objects, no history: nothing is stated but the URL and, if the input records one, the commit
    assert os.listdir(os.path.join(staged, ".git", "objects")) == []
    assert os.listdir(os.path.join(staged, ".git", "refs", "heads")) == []
    repo = plan["source_context"]["placeholder_repository"]
    assert plan["source_context"]["version_control"] == "none" and repo["url"] == url
    assert repo["revision"] == (commit or "")
    assert repo["revision_source"].startswith("commit id recorded in the input archive" if commit else "none")


def test_the_placeholder_url_is_unresolvable_and_keeps_odd_names_inside_one_path_segment(tmp_path):
    src = tmp_path / "my project #1"
    src.mkdir()
    _staged, ctx = provision.stage_with_repository_context(str(src), str(tmp_path / "w"))
    url = ctx["placeholder_repository"]["url"]
    assert url == "https://sbomcheck.invalid/source-without-version-control/my%20project%20%231"
    assert url.split("/")[2].endswith(".invalid")                 # RFC 6761: never resolves


def test_the_placeholder_context_is_recorded_in_the_run_and_the_log(tmp_path, monkeypatch):
    src = plain_source(tmp_path)
    seen = {}

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        if "analyze" in cmd:
            seen["input"] = cmd[cmd.index("-i") + 1]
            seen["head"] = open(os.path.join(seen["input"], ".git", "HEAD")).read().strip()
            analyzer_result(os.path.join(cmd[cmd.index("-o") + 1], "analyzer-result.json"), {})
        else:
            target = os.path.join(cmd[cmd.index("-o") + 1], "bom.cyclonedx.json")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf8") as fh:
                json.dump(CDX, fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(generators, "_run", run)
    log = tmp_path / "generator.log"
    rec = generators.generate("ort", None, "cyclonedx", str(src), str(tmp_path / "s.json"), str(log), resolved=ORT,
                              source_commit=COMMIT)
    assert seen["head"] == COMMIT and seen["input"].endswith(os.path.join("ort-input", "fledge-1.0"))
    assert rec["source_context"]["placeholder_repository"]["revision"] == COMMIT
    assert "<work>/ort-input/fledge-1.0" in rec["command"]
    text = log.read_text()
    assert "source without version control" in text and "sbomcheck.invalid" in text and COMMIT in text
    assert not os.path.exists(seen["input"])                       # the copy is removed with the work directory


def test_a_checkout_is_analysed_in_place_and_nothing_is_recorded(tmp_path, monkeypatch):
    src = checkout(tmp_path)

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        if "analyze" in cmd:
            assert cmd[cmd.index("-i") + 1] == src
            analyzer_result(os.path.join(cmd[cmd.index("-o") + 1], "analyzer-result.json"), {})
        else:
            target = os.path.join(cmd[cmd.index("-o") + 1], "bom.cyclonedx.json")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf8") as fh:
                json.dump(CDX, fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(generators, "_run", run)
    rec = generators.generate("ort", None, "cyclonedx", src, str(tmp_path / "s.json"), resolved=ORT,
                              source_commit=COMMIT)
    assert "source_context" not in rec


def test_only_ort_gets_the_placeholder_context(tmp_path, monkeypatch):
    src = plain_source(tmp_path)
    monkeypatch.delenv("SBOMCHECK_SCANCODEIO_PIPELINE", raising=False)
    plan = generators.build_plan("scancodeio", SCIO, str(src), str(tmp_path / "o.json"), "spdx", str(tmp_path / "w"),
                                 COMMIT)
    staged = plan["steps"][0]["cmd"][2]
    assert not os.path.exists(os.path.join(staged, "fledge-1.0", ".git")) and "source_context" not in plan


def make_tar(path, top, comment=None):
    info = tarfile.TarInfo(f"{top}/setup.py")
    data = b"from setuptools import setup\n"
    info.size = len(data)
    import io
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT,
                      pax_headers={"comment": comment} if comment else None) as tar:
        tar.addfile(info, io.BytesIO(data))


@pytest.mark.parametrize("comment, expected", [(COMMIT, COMMIT), (None, None), ("not a commit id", None),
                                               (COMMIT.upper(), None), (COMMIT[:39], None)])
def test_the_commit_a_git_archive_records_is_read_from_a_tar_file(tmp_path, comment, expected):
    from sbomcheck import intake
    archive = tmp_path / "src.tar.gz"
    make_tar(archive, "proj-1.0", comment)
    info = intake.extract(str(archive), str(tmp_path / "out"))
    assert info["commit"] == expected and info["files"] == 1


def test_the_commit_a_git_archive_records_is_read_from_a_zip_file(tmp_path):
    import zipfile
    from sbomcheck import intake
    archive = tmp_path / "src.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("proj-1.0/setup.py", "")
        zf.comment = COMMIT.encode()
    assert intake.extract(str(archive), str(tmp_path / "a"))["commit"] == COMMIT
    with zipfile.ZipFile(archive, "a") as zf:
        zf.comment = b"released by hand"
    assert intake.extract(str(archive), str(tmp_path / "b"))["commit"] is None


def test_check_passes_the_archive_commit_to_ort_and_reports_the_placeholder(tmp_path, monkeypatch):
    archive = tmp_path / "proj.tar.gz"
    make_tar(archive, "proj-1.0", COMMIT)
    monkeypatch.setattr(generators, "resolve", lambda tool, version, allow_download=True: ORT)
    monkeypatch.setattr(generators, "check_runtime", lambda *a, **k: None)
    seen = {}

    def run(cmd, env, timeout, stdout_file=None, cwd=None):
        if "analyze" in cmd:
            seen["head"] = open(os.path.join(cmd[cmd.index("-i") + 1], ".git", "HEAD")).read().strip()
            analyzer_result(os.path.join(cmd[cmd.index("-o") + 1], "analyzer-result.json"), {})
        else:
            target = os.path.join(cmd[cmd.index("-o") + 1], "bom.cyclonedx.json")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf8") as fh:
                json.dump(CDX, fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(generators, "_run", run)
    out = tmp_path / "out"
    code = cli.main(["check", str(archive), "--tool", "ort", "--format", "cyclonedx", "--out-dir", str(out), "--quiet",
                     "--fail-on", "never"])
    assert code == 0 and seen["head"] == COMMIT
    rep = json.loads((out / "report.json").read_text())
    assert rep["run"]["extraction"]["recorded_commit"] == COMMIT
    ctx = rep["run"]["generator"]["source_context"]["placeholder_repository"]
    assert ctx["revision"] == COMMIT and ctx["url"].endswith("/proj-1.0")
    md = (out / "report.md").read_text()
    assert "| Source version control | none." in md and "sbomcheck.invalid" in md and COMMIT in md
