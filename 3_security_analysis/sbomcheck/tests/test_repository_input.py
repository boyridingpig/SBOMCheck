"""`sbomcheck check https://github.com/<owner>/<repo>` (added with 0.5.6).

The address is cloned with `git clone --depth 1` into a temporary directory of the run, and the checkout
then goes the way of a local source directory. The tests need no network: a Git configuration that exists
only for the test rewrites https://github.com/ to a directory of local repositories, so the product code
runs exactly the command it runs against GitHub.
"""
import json
import os
import shutil
import stat
import subprocess
import tempfile

import pytest

from sbomcheck import cli, intake

from test_sbom_and_scan import cdx, write

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


# ------------------------------------------------------------------ which inputs are repository addresses
@pytest.mark.parametrize("text, owner, repo", [
    ("https://github.com/lf-edge/ekuiper", "lf-edge", "ekuiper"),
    ("https://github.com/lf-edge/ekuiper/", "lf-edge", "ekuiper"),
    ("https://github.com/lf-edge/ekuiper.git", "lf-edge", "ekuiper"),
    ("https://github.com/lf-edge/ekuiper.git/", "lf-edge", "ekuiper"),
    ("https://github.com/eclipse-paho/paho.mqtt.c", "eclipse-paho", "paho.mqtt.c"),
    ("HTTPS://GitHub.com/DaveGamble/cJSON", "DaveGamble", "cJSON")])
def test_a_github_https_address_names_a_repository(text, owner, repo):
    r = intake.repository(text)
    assert (r["host"], r["owner"], r["repository"], r["url"]) == ("github.com", owner, repo, text)
    assert r["clone_url"] == f"https://github.com/{owner}/{repo}.git"


@pytest.mark.parametrize("text", [
    "http://github.com/lf-edge/ekuiper",                       # not HTTPS
    "https://gitlab.com/group/project", "https://example.org/a/b.git",
    "git@github.com:lf-edge/ekuiper.git", "ssh://git@github.com/lf-edge/ekuiper.git", "git://github.com/a/b",
    "https://github.com/lf-edge", "https://github.com/", "https://github.com/lf-edge/.git",
    "https://github.com/lf-edge/ekuiper/tree/master", "https://github.com/lf-edge/ekuiper/blob/master/go.mod",
    "https://github.com/lf-edge/ekuiper//", "https://github.com/lf-edge/ekuiper?tab=readme",
    "https://github.com/lf-edge/ekuiper#readme", "https://user:secret@github.com/lf-edge/ekuiper",
    "https://github.com/lf-edge/..", "https://github.com/-bad/repo", "file:///tmp/repo", "https://github.com/a/b c"])
def test_other_addresses_are_refused_and_not_taken_for_file_names(text):
    with pytest.raises(intake.IntakeError, match="a repository is given as https://github.com/<owner>/<repo>"):
        intake.repository(text)


@pytest.mark.parametrize("text", ["sbom.json", "app.tar.gz", "src", "./src", "/abs/path", "github.com/lf-edge/ekuiper",
                                  "C:\\work\\src", "https-notes.json"])
def test_a_path_is_not_an_address(text):
    assert intake.repository(text) is None


# ------------------------------------------------------------------ a local stand-in for github.com
def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def github(tmp_path, monkeypatch):
    """https://github.com/ rewritten to tmp_path/remotes/, for this test only. Returns a factory for repositories."""
    remotes = tmp_path / "remotes"
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(
        f'[user]\n\tname = Test\n\temail = test@example.invalid\n'
        f'[url "file://{remotes}/"]\n\tinsteadOf = https://github.com/\n', encoding="utf8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / "xdg"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT"):
        monkeypatch.delenv(name, raising=False)
    scratch = tmp_path / "tmp"                      # where the run puts its temporary directory
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))

    def make(owner, name, branch="trunk"):
        repo = remotes / owner / f"{name}.git"
        repo.mkdir(parents=True)
        _git(repo, "init", "-q")
        _git(repo, "symbolic-ref", "HEAD", f"refs/heads/{branch}")
        (repo / "CMakeLists.txt").write_text("include(FetchContent)\nFetchContent_Declare(fmt GIT_REPOSITORY x)\n")
        (repo / "requirements.txt").write_text("requests==2.32.0\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "first")
        (repo / "west.yml").write_text("manifest:\n  projects: []\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "second")
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                              text=True).stdout.strip()
        return repo, head

    make.scratch = scratch
    return make


def recording_generator(tmp_path, name="syft", version="1.57.1"):
    """A stand-in generator that notes what it was run on, then writes a fixed SBOM where the real tool would."""
    fixture = write(tmp_path, f"{name}-fixture.json", cdx(components=[
        {"bom-ref": "b", "type": "library", "name": "requests", "version": "2.32.0",
         "purl": "pkg:pypi/requests@2.32.0"}], dependencies=[]))
    seen = tmp_path / f"{name}-seen.txt"
    script = tmp_path / name
    script.write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "{name} {version}"; exit 0; fi
out=""
for a in "$@"; do
  case "$a" in
    dir:*) src="${{a#dir:}}"; echo "source=$src" > "{seen}"; ls -A "$src" | sort | tr '\\n' ' ' >> "{seen}";;
    *=*.json) out="${{a#*=}}";;
  esac
done
cp "{fixture}" "$out"
""", encoding="utf8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script), seen


def _status(out):
    return json.load(open(os.path.join(out, "status.json"), encoding="utf8"))


# ------------------------------------------------------------------ one call: fetch, generate, check
@needs_git
@pytest.mark.parametrize("suffix", ["", "/", ".git"])
def test_one_check_call_clones_the_repository_generates_and_reports(tmp_path, monkeypatch, capsys, github, suffix):
    remote, head = github("acme", "widget")                      # a name no manifest of this project lists
    binary, seen = recording_generator(tmp_path)
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", binary)
    url = "https://github.com/acme/widget" + suffix
    out = str(tmp_path / "out")
    rc = cli.main(["check", url, "--tool", "syft", "--format", "cyclonedx", "--out-dir", out, "--quiet",
                   "--fail-on", "error"])
    capsys.readouterr()
    assert rc == 0
    assert sorted(os.listdir(out)) == ["generator.log", "report.json", "report.md", "report.sarif",
                                       "sbom.syft-1.57.1.cdx.json", "status.json"]
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    run = res["run"]
    # the run metadata: the address as given, and the commit that was checked out
    assert run["input"] == url and run["input_kind"] == "directory" and run["pipeline"] == "generate-and-check"
    assert run["source"] == {"type": "git", "host": "github.com", "url": url,
                             "clone_url": "https://github.com/acme/widget.git", "commit": head, "branch": "trunk"}
    assert len(head) == 40 and run["input_identity"]["commit"] == head
    # the digest is that of the working tree, the same for every clone of this commit
    tree = intake.identify(str(remote), "directory", skip_top=(".git",))
    assert {k: run["input_identity"][k] for k in ("tree_sha256", "files", "bytes")} == tree and tree["files"] == 3
    # the generator ran on the checkout, in a temporary directory that is gone afterwards
    text = seen.read_text()
    where = text.splitlines()[0].split("=", 1)[1]
    assert where.startswith(str(github.scratch)) and where.endswith("/widget")
    assert ".git CMakeLists.txt requirements.txt west.yml" in text
    assert os.listdir(github.scratch) == [] and not os.path.exists(where)
    assert run["generator"]["tool"] == "syft" and run["generator"]["version"] == "1.57.1"
    assert "dir:<source>" in run["generator"]["command"]          # no temporary path in the report
    # the same coverage check as for a local source directory
    cov = res["coverage"]
    assert cov["status"] == "evaluated" and {r["mechanism"] for r in cov["rows"]} == {
        "cmake_fetchcontent", "zephyr_west", "python_requirements"}
    assert cov["rows"][0]["locations"][0]["path"] in ("CMakeLists.txt", "west.yml", "requirements.txt")
    md = open(os.path.join(out, "report.md"), encoding="utf8").read()
    assert f"| Input | `{url}` |" in md and f"| Commit | `{head}` |" in md
    assert "| Source | `git clone --depth 1` of `https://github.com/acme/widget.git`, branch `trunk` |" in md
    st = _status(out)
    assert (st["status"], st["exit_code"], st["failed_step"]) == ("completed", 0, None)
    assert st["source"]["commit"] == head and st["input"] == url


@needs_git
def test_generator_version_and_format_are_the_users_choice_for_a_repository_too(tmp_path, monkeypatch, capsys, github):
    remote, head = github("acme", "gadget")
    binary, seen = recording_generator(tmp_path, name="syft", version="1.42.0")
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", binary)
    out = str(tmp_path / "out")
    assert cli.main(["check", "https://github.com/acme/gadget", "--tool", "syft", "--version", "1.42.0",
                     "--format", "cyclonedx", "--no-coverage", "--keep-workdir", "--out-dir", out, "--quiet",
                     "--fail-on", "error"]) == 0
    capsys.readouterr()
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    assert res["run"]["generator"]["version"] == "1.42.0" and res["coverage"]["status"] == "off"
    assert res["run"]["source"]["commit"] == head
    (kept,) = os.listdir(github.scratch)                          # --keep-workdir keeps the clone
    assert os.path.isdir(os.path.join(github.scratch, kept, "gadget", ".git"))
    # without --tool nothing is cloned: the choice is checked first, as for an archive
    out2 = str(tmp_path / "out2")
    assert cli.main(["check", "https://github.com/acme/gadget", "--format", "cyclonedx", "--out-dir", out2,
                     "--quiet", "--non-interactive"]) == 2
    capsys.readouterr()
    assert _status(out2)["failed_step"] == "input" and len(os.listdir(github.scratch)) == 1


# ------------------------------------------------------------------ the download fails
@needs_git
def test_a_failed_clone_is_a_failed_run_with_exit_2_and_nothing_left_behind(tmp_path, monkeypatch, capsys, github):
    binary, seen = recording_generator(tmp_path)
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", binary)
    out = str(tmp_path / "out")
    url = "https://github.com/acme/no-such-repository"            # nothing was created under remotes/
    rc = cli.main(["check", url, "--tool", "syft", "--format", "cyclonedx", "--out-dir", out, "--quiet"])
    err = capsys.readouterr().err
    assert rc == 2
    st = _status(out)
    assert (st["status"], st["exit_code"], st["failed_step"]) == ("failed", 2, "source-download")
    assert st["error"].startswith("source download failed: git clone of https://github.com/acme/no-such-repository.git "
                                  "failed (exit ")
    assert st["source"] == {"type": "git", "host": "github.com", "url": url,
                            "clone_url": "https://github.com/acme/no-such-repository.git", "commit": None,
                            "branch": None}
    assert st["input"] == url and st["generator"] is None and st["files"] == ["status.json"]
    assert os.listdir(out) == ["status.json"]                     # no report, no SBOM
    assert os.listdir(github.scratch) == []                       # the temporary directory is gone
    assert not seen.exists()                                      # the generator never ran
    assert "source download failed" in err and "run failed at step 'source-download' (exit 2)" in err


def _fake_git(tmp_path, monkeypatch, body):
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    git = bin_dir / "git"
    git.write_text("#!/bin/sh\n" + body + "\n", encoding="utf8")
    git.chmod(git.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin")


def test_what_git_says_is_passed_on_and_a_missing_repository_is_named_as_such(tmp_path, monkeypatch, capsys):
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    _fake_git(tmp_path, monkeypatch, "echo \"fatal: could not read Username for 'https://github.com': terminal "
                                     "prompts disabled\" >&2; exit 128")
    out = str(tmp_path / "out")
    rc = cli.main(["check", "https://github.com/acme/private", "--tool", "syft", "--format", "spdx",
                   "--out-dir", out, "--quiet"])
    capsys.readouterr()
    st = _status(out)
    assert rc == 2 and st["failed_step"] == "source-download"
    assert "failed (exit 128): fatal: could not read Username" in st["error"]
    assert st["error"].endswith("(the repository does not exist or is not public)")
    assert os.listdir(scratch) == []


def test_git_is_called_with_an_argument_list_and_never_asks_for_a_password(tmp_path, monkeypatch):
    seen = tmp_path / "args.txt"
    _fake_git(tmp_path, monkeypatch, f'for a in "$@"; do printf "%s\\n" "$a" >> "{seen}"; done\n'
                                     f'echo "prompt=$GIT_TERMINAL_PROMPT" >> "{seen}"\nexit 128')
    repo = intake.repository("https://github.com/acme/widget")
    with pytest.raises(intake.IntakeError, match="source download failed"):
        intake.clone(repo, str(tmp_path / "dest"))
    assert seen.read_text().splitlines() == ["clone", "--depth", "1", "--quiet", "--",
                                              "https://github.com/acme/widget.git",
                                              str(tmp_path / "dest" / "widget"), "prompt=0"]


def test_a_clone_that_does_not_finish_and_a_missing_git_are_reported(tmp_path, monkeypatch):
    repo = intake.repository("https://github.com/acme/widget")
    _fake_git(tmp_path, monkeypatch, "sleep 5")
    with pytest.raises(intake.IntakeError, match="did not finish within 1 seconds"):
        intake.clone(repo, str(tmp_path / "a"), timeout=1)
    monkeypatch.setenv("PATH", str(tmp_path / "nowhere"))
    with pytest.raises(intake.IntakeError, match="git is not installed"):
        intake.clone(repo, str(tmp_path / "b"))


def test_an_unsupported_address_is_a_failed_run_with_a_status_file(tmp_path, capsys):
    out = str(tmp_path / "out")
    rc = cli.main(["check", "https://gitlab.com/group/project", "--tool", "syft", "--format", "cyclonedx",
                   "--out-dir", out, "--quiet"])
    capsys.readouterr()
    st = _status(out)
    assert rc == 2 and (st["status"], st["failed_step"], st["source"]) == ("failed", "input", None)
    assert st["input"] == "https://gitlab.com/group/project" and "unsupported address" in st["error"]


# ------------------------------------------------------------------ the other inputs are as before
def test_the_digest_of_a_local_directory_still_covers_everything_in_it(tmp_path):
    src = tmp_path / "src"
    (src / ".git").mkdir(parents=True)
    (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (src / "a.c").write_text("int a;\n")
    whole = intake.identify(str(src), "directory")
    assert whole["files"] == 2                                    # a local directory: .git is part of the input
    assert intake.identify(str(src), "directory", skip_top=(".git",))["files"] == 1
    assert whole["tree_sha256"] != intake.identify(str(src), "directory", skip_top=(".git",))["tree_sha256"]
