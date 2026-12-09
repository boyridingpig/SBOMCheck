"""Behaviour a pipeline relies on: run status, exit codes, no mixing of runs, no stale SBOM, interrupts."""
import json
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from sbomcheck import cli, conformance, generators, intake

from test_sbom_and_scan import cdx, fake_generator, software_zip, spdx, write


def status(out):
    return json.load(open(os.path.join(out, "status.json"), encoding="utf8"))


def script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


# ---------------------------------------------------------------- run record and status
def test_a_completed_run_records_input_identity_configuration_and_status(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    archive, out = software_zip(tmp_path), str(tmp_path / "out")
    rc = cli.main(["check", archive, "--tool", "syft", "--version", "1.57.1", "--format", "cyclonedx",
                   "--out-dir", out])
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    run, st = res["run"], status(out)
    assert run["input_identity"] == {"sha256": intake.file_sha256(archive), "bytes": os.path.getsize(archive)}
    assert run["sbom_sha256"] == intake.file_sha256(run["sbom"])
    assert run["config"]["tool_version"] == "1.57.1" and run["config"]["fail_on"] == "warning"     # the default
    assert run["generator"]["binary_sha256"] and run["generator"]["exit_code"] == 0
    assert run["status"] == "completed" and run["exit_code"] == rc and run["host"]["python"]
    assert st["status"] == "completed" and st["exit_code"] == rc and st["failed_step"] is None
    assert st["pipeline"] == "generate-and-check" and st["generator"]["version"] == "1.57.1"
    assert {"report.json", "report.md", "report.sarif", "status.json", "generator.log",
            "sbom.syft-1.57.1.cdx.json"} == set(st["files"])
    text = capsys.readouterr().out
    for part in ("input", archive, "software -> SBOM generator -> check -> report", "syft 1.57.1, cyclonedx",
                 "findings", "result", "output", out):
        assert part in text
    md = open(os.path.join(out, "report.md"), encoding="utf8").read()
    assert f"| Input SHA-256 | `{run['input_identity']['sha256']}` |" in md
    sarif = json.load(open(os.path.join(out, "report.sarif"), encoding="utf8"))
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_directory_input_is_identified_by_a_tree_digest(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    src = tmp_path / "my project"
    (src / "sub").mkdir(parents=True)
    (src / "a.txt").write_text("a")
    (src / "sub" / "b.txt").write_text("b")
    one = intake.identify(str(src), "directory")
    assert one["files"] == 2 and one == intake.identify(str(src), "directory")
    (src / "sub" / "b.txt").write_text("changed")
    assert intake.identify(str(src), "directory")["tree_sha256"] != one["tree_sha256"]
    out = str(tmp_path / "out dir")
    assert cli.main(["check", str(src), "--tool", "syft", "--format", "spdx", "--out-dir", out, "--quiet"]) in (0, 1)
    assert status(out)["input_identity"]["files"] == 2
    capsys.readouterr()


def test_findings_and_failures_have_different_exit_codes_and_reports_survive_findings(tmp_path, capsys):
    sbom, out = write(tmp_path, "s.json", cdx()), str(tmp_path / "out")
    assert cli.main(["check", sbom, "--out-dir", out, "--fail-on", "warning", "--quiet"]) == 1
    st = status(out)
    assert st["status"] == "completed" and st["exit_code"] == 1 and st["outcome"] == "findings at or above --fail-on"
    assert all(os.path.isfile(os.path.join(out, f)) for f in ("report.json", "report.md", "report.sarif"))
    assert cli.main(["check", sbom, "--out-dir", out, "--fail-on", "never", "--quiet"]) == 0
    assert status(out)["outcome"] == "no finding at or above --fail-on"
    capsys.readouterr()


@pytest.mark.parametrize("make_input,step,needle", [
    (lambda t: str(t / "missing.json"), "input", "no such file"),
    (lambda t: write(t, "notes.txt", {}), "input", "cannot tell what"),
    (lambda t: (t / "broken.json").write_text("{ not json") and str(t / "broken.json"), "parse", ""),
    (lambda t: write(t, "other.json", {"hello": "world"}), "parse", "unsupported SBOM"),
    (lambda t: (t / "bad.zip").write_bytes(b"this is not a zip archive") and str(t / "bad.zip"), "unpack", ""),
    (lambda t: (t / "bad.tar.gz").write_bytes(b"\x1f\x8b broken") and str(t / "bad.tar.gz"), "unpack", ""),
])
def test_bad_inputs_fail_with_exit_2_and_leave_a_status_but_no_report(tmp_path, monkeypatch, capsys, make_input, step, needle):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    out = str(tmp_path / "out")
    rc = cli.main(["check", make_input(tmp_path), "--tool", "syft", "--format", "spdx", "--out-dir", out])
    st, err = status(out), capsys.readouterr().err
    assert rc == 2 and st["status"] == "failed" and st["exit_code"] == 2 and st["failed_step"] == step
    assert st["outcome"] == "tool failure" and st["error"] and needle in err
    assert not any(f.startswith("report.") for f in os.listdir(out))


def test_a_truncated_archive_is_an_input_error_and_cdxgen_spdx_is_refused_before_any_download(tmp_path, monkeypatch, capsys):
    import tarfile
    src = tmp_path / "proj"
    src.mkdir()
    (src / "big.txt").write_bytes(os.urandom(200_000))
    whole = tmp_path / "whole.tar.gz"
    with tarfile.open(whole, "w:gz") as tf:
        tf.add(src, arcname="proj")
    cut = tmp_path / "cut.tar.gz"
    cut.write_bytes(whole.read_bytes()[:5000])
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    out = str(tmp_path / "out")
    assert cli.main(["check", str(cut), "--tool", "syft", "--format", "spdx", "--out-dir", out]) == 2
    assert "cannot unpack" in status(out)["error"] and "internal error" not in status(out)["error"]
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "empty-cache"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert cli.main(["check", str(whole), "--tool", "cdxgen", "--version", "13.8.0", "--format", "spdx",
                     "--out-dir", out]) == 2
    st = status(out)
    assert "SPDX 3.0.1" in st["error"] and st["failed_step"] == "input"
    assert not os.path.exists(tmp_path / "empty-cache")                 # nothing was fetched
    capsys.readouterr()


def test_an_internal_error_is_a_failure_not_a_finding(tmp_path, monkeypatch, capsys):
    def boom(*_a, **_k):
        raise RuntimeError("bug")
    monkeypatch.setattr(conformance, "check_profile", boom)
    out = str(tmp_path / "out")
    assert cli.main(["check", write(tmp_path, "s.json", cdx()), "--out-dir", out]) == 2
    st = status(out)
    assert st["failed_step"] == "check" and "internal error: RuntimeError: bug" in st["error"]
    capsys.readouterr()


def test_cbom_and_ai_bom_components_are_reported_as_not_checked(tmp_path, capsys):
    doc = cdx()
    doc["components"].append({"type": "cryptographic-asset", "bom-ref": "crypto-1", "name": "AES-128-GCM",
                              "cryptoProperties": {"assetType": "algorithm"}})
    doc["components"].append({"type": "machine-learning-model", "bom-ref": "ml-1", "name": "keyword-spotter"})
    out = str(tmp_path / "out")
    cli.main(["check", write(tmp_path, "cbom.json", doc), "--out-dir", out, "--quiet"])
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    item = next(i for i in res["consistency"] if i["rule"] == "Q-UNCHECKED-TYPE")
    assert item["count"] == 2 and "not implemented" in item["message"]
    assert any(f["level"] == "note" and "CBOM and AI-BOM checks are not implemented" in f["message"]
               for f in res["findings"])
    plain = str(tmp_path / "plain")
    cli.main(["check", write(tmp_path, "plain.json", cdx()), "--out-dir", plain, "--quiet"])
    res = json.load(open(os.path.join(plain, "report.json"), encoding="utf8"))
    assert not [i for i in res["consistency"] if i["rule"] == "Q-UNCHECKED-TYPE"]
    capsys.readouterr()


# ---------------------------------------------------------------- runs do not mix
def test_a_later_run_in_the_same_directory_removes_what_the_earlier_one_wrote(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    out = str(tmp_path / "out")
    os.makedirs(out)
    open(os.path.join(out, "my-notes.txt"), "w").close()               # not ours: left alone
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "spdx", "--out-dir", out,
                     "--quiet", "--fail-on", "error"]) == 0
    assert {"generator.log", "sbom.syft-1.57.1.spdx.json"} <= set(os.listdir(out))
    assert cli.main(["check", write(tmp_path, "s.json", spdx()), "--out-dir", out, "--quiet"]) in (0, 1)
    left = set(os.listdir(out))
    assert left == {"my-notes.txt", "report.json", "report.md", "report.sarif", "status.json"}
    assert status(out)["pipeline"] == "check-only" and status(out)["generator"] is None
    assert cli.main(["check", str(tmp_path / "nope.json"), "--out-dir", out]) == 2      # a failed run leaves no report
    assert set(os.listdir(out)) == {"my-notes.txt", "status.json"}
    capsys.readouterr()


def test_an_sbom_inside_the_output_directory_can_be_checked_again(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    out = str(tmp_path / "out")
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx", "--out-dir", out,
                     "--quiet", "--fail-on", "error"]) == 0
    generated = os.path.join(out, "sbom.syft-1.57.1.cdx.json")
    assert cli.main(["check", generated, "--out-dir", out, "--quiet", "--fail-on", "error"]) == 0
    assert os.path.isfile(generated)
    capsys.readouterr()


# ---------------------------------------------------------------- the generator
def test_a_generator_that_writes_nothing_never_leads_to_an_old_sbom_being_read(tmp_path, monkeypatch, capsys):
    out = str(tmp_path / "out")
    os.makedirs(out)
    stale = os.path.join(out, "sbom.syft-1.57.1.cdx.json")
    json.dump(cdx(), open(stale, "w"))                                   # left by an earlier run
    silent = script(tmp_path, "syft", 'if [ "$1" = "--version" ]; then echo "syft 1.57.1"; fi\nexit 0\n')
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", silent)
    rc = cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "1.57.1", "--format",
                   "cyclonedx", "--out-dir", out])
    assert rc == 2 and not os.path.exists(stale) and status(out)["failed_step"] == "generate"
    assert "wrote no SBOM" in capsys.readouterr().err
    assert os.path.isfile(os.path.join(out, "generator.log"))            # the log of the failed run is kept
    # called directly, without the command line: the stale file is still removed first
    json.dump(cdx(), open(stale, "w"))
    with pytest.raises(generators.GeneratorError):
        generators.generate("syft", "1.57.1", "cyclonedx", str(tmp_path), stale)
    assert not os.path.exists(stale)


def test_generator_output_that_is_not_json_is_a_failure(tmp_path, monkeypatch, capsys):
    bad = script(tmp_path, "trivy", 'if [ "$1" = "--version" ]; then echo "Version: 0.76.2"; exit 0; fi\n'
                                    'for a in "$@"; do case "$a" in *.json) echo "<html>" > "$a";; esac; done\n')
    monkeypatch.setenv("SBOMCHECK_TRIVY_BIN", bad)
    out = str(tmp_path / "out")
    assert cli.main(["check", software_zip(tmp_path), "--tool", "trivy", "--format", "cyclonedx", "--out-dir", out]) == 2
    assert "not valid JSON" in capsys.readouterr().err
    assert not [f for f in os.listdir(out) if f.startswith(("sbom.", ".partial"))]


def test_a_missing_or_mismatching_generator_is_refused_without_download(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "cache"))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake_generator(bindir, "syft", "1.50.0")
    out, archive = str(tmp_path / "out"), software_zip(tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")                         # no generator anywhere
    assert cli.main(["check", archive, "--tool", "syft", "--version", "1.57.1", "--format", "spdx",
                     "--no-download", "--out-dir", out]) == 2
    assert "not installed and downloads are disabled" in capsys.readouterr().err
    assert status(out)["failed_step"] == "generator-setup"
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")               # another version on PATH: not used instead
    assert cli.main(["check", archive, "--tool", "syft", "--version", "1.57.1", "--format", "spdx",
                     "--no-download", "--out-dir", out]) == 2
    assert "syft on PATH is 1.50.0, which is not the requested version" in capsys.readouterr().err
    assert cli.main(["check", archive, "--tool", "syft", "--version", "1.50.0", "--format", "spdx",
                     "--no-download", "--out-dir", out, "--quiet", "--fail-on", "error"]) == 0
    assert status(out)["generator"]["version"] == "1.50.0" and status(out)["generator"]["binary_source"] == "PATH"
    capsys.readouterr()


@pytest.mark.parametrize("version,rng,expected", [
    ("22.23.4", ">=24", False), ("24.1.0", ">=24", True), ("22.23.4", "^20 || ^22 || ^24 || ^25 || ^26", True),
    ("21.0.0", "^20 || ^22", False), ("20.19.0", "^20.19.0 || >=22.12.0", True), ("22.11.0", "^20.19.0 || >=22.12.0", False),
    ("19.0.0", ">=18 <21", True), ("21.0.0", ">= 18 < 21", False), ("16.3.0", "16.x", True), ("1.0.0", "latest", None),
])
def test_node_ranges(version, rng, expected):
    assert generators.node_range_ok(version, rng) is expected


def test_cdxgen_is_not_run_on_a_node_version_its_package_does_not_support(tmp_path, monkeypatch, capsys):
    pkg = tmp_path / "node_modules" / "@cdxgen" / "cdxgen"
    (pkg / "bin").mkdir(parents=True)
    (pkg / "package.json").write_text(json.dumps({"name": "@cdxgen/cdxgen", "version": "13.8.0",
                                                  "engines": {"node": ">=24"}}))
    real = fake_generator(pkg / "bin", "cdxgen", "13.8.0")
    bindir = tmp_path / "path"
    bindir.mkdir()
    script(bindir, "node", 'echo "v22.23.4"\n')
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    monkeypatch.setenv("SBOMCHECK_CDXGEN_BIN", real)
    assert generators.cdxgen_runtime(real) == {"node": "22.23.4", "requires_node": ">=24", "satisfied": False}
    out, archive = str(tmp_path / "out"), software_zip(tmp_path)
    args = ["check", archive, "--tool", "cdxgen", "--version", "13.8.0", "--format", "cyclonedx", "--out-dir", out]
    assert cli.main(args) == 2
    assert "declares Node.js >=24, but node on PATH is 22.23.4" in capsys.readouterr().err
    assert cli.main(args + ["--allow-unsupported-runtime", "--quiet", "--fail-on", "error"]) == 0
    assert status(out)["generator"]["runtime"]["satisfied"] is False             # recorded, not hidden
    script(bindir, "node", 'echo "v24.2.0"\n')
    assert cli.main(args + ["--quiet", "--fail-on", "error"]) == 0
    assert status(out)["generator"]["runtime"]["satisfied"] is True
    capsys.readouterr()


# ---------------------------------------------------------------- no terminal, interrupts
def run_cli(args, **kw):
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src")}
    env.update(kw.pop("env", {}))
    return subprocess.Popen([sys.executable, "-m", "sbomcheck.cli", *args], env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True, **kw)


def running(pid: int) -> bool:
    """True while the process executes; a killed process that nobody has reaped yet does not count."""
    try:
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def test_without_a_terminal_nothing_is_asked(tmp_path):
    out = str(tmp_path / "out")
    proc = run_cli(["check", software_zip(tmp_path), "--out-dir", out])
    _, err = proc.communicate(timeout=60)
    assert proc.returncode == 2 and "needs --tool" in err and status(out)["failed_step"] == "input"


def test_sigterm_stops_the_generator_cleans_up_and_is_reported(tmp_path):
    marker = tmp_path / "started"
    slow = script(tmp_path, "syft", f'if [ "$1" = "--version" ]; then echo "syft 1.57.1"; exit 0; fi\n'
                                    f'echo $$ > "{marker}"\nsleep 300 &\necho $! >> "{marker}"\nwait\n')
    out, tmp = str(tmp_path / "out"), tmp_path / "tmp"
    tmp.mkdir()
    proc = run_cli(["check", software_zip(tmp_path), "--tool", "syft", "--format", "spdx", "--out-dir", out],
                   env={"SBOMCHECK_SYFT_BIN": slow, "TMPDIR": str(tmp)})
    for _ in range(200):
        if marker.exists() and len(marker.read_text().split()) == 2:
            break
        time.sleep(0.05)
    pids = [int(x) for x in marker.read_text().split()]
    proc.send_signal(signal.SIGTERM)
    proc.communicate(timeout=30)
    assert proc.returncode == 143
    st = status(out)
    assert st["status"] == "interrupted" and st["exit_code"] == 143 and st["failed_step"] == "generate"
    assert not any(f.startswith(("report.", "sbom.", ".partial")) for f in os.listdir(out))
    assert os.listdir(tmp) == []                                          # the unpacked archive is gone
    time.sleep(0.3)
    for pid in pids:                                                      # the generator and its child are gone
        assert not running(pid)
