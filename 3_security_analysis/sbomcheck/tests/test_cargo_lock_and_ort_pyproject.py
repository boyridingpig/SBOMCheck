"""0.5.11: which Cargo.lock applies to a Cargo.toml, and ORT's conditional reading of pyproject.toml.

`rust_cargo_toml` means "Cargo.toml without lock". A package of a workspace is locked by the Cargo.lock in
the workspace root; a package of no workspace by the one beside its manifest.
"""
import pytest

from sbomcheck import coverage, detect_rules
from sbomcheck.support import SupportTable

from test_detect import make
from test_sbom_and_scan import PY_COMPONENT, _run, cdx, write

ROOT = '[workspace]\nmembers = [\n    "core",      # the library\n    "crates/*",\n]\nresolver = "2"\n'
PKG = '[package]\nname = "{}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nserde = "1"\n'
LOCK = 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\n'


def workspace(lock=True, extra=None):
    files = {"Cargo.toml": ROOT, "core/Cargo.toml": PKG.format("core"), "core/src/lib.rs": "",
             "crates/cli/Cargo.toml": PKG.format("cli"), "crates/web/Cargo.toml": PKG.format("web")}
    if lock:
        files["Cargo.lock"] = LOCK
    files.update(extra or {})
    return files


def cargo(root):
    found = detect_rules.detect(str(root))
    return (sorted(d.path for d in found if d.mechanism == "rust_cargo_toml"),
            sorted(d.path for d in found if d.mechanism == "rust_cargo_lock"))


# ---------------------------------------------------------------- the three cases of the report
def test_workspace_with_a_root_lockfile_has_no_manifest_without_lock(tmp_path):
    make(tmp_path, workspace())
    assert cargo(tmp_path) == ([], ["Cargo.lock"])          # root and three members are locked; the lock is still found


def test_the_same_workspace_without_its_root_lockfile_is_without_lock(tmp_path):
    make(tmp_path, workspace(lock=False))
    without, locks = cargo(tmp_path)
    assert without == ["Cargo.toml", "core/Cargo.toml", "crates/cli/Cargo.toml", "crates/web/Cargo.toml"] and locks == []
    detail = {d.path: d.detail for d in detect_rules.detect(str(tmp_path)) if d.mechanism == "rust_cargo_toml"}
    assert detail["Cargo.toml"] == "no Cargo.lock beside it"
    assert detail["core/Cargo.toml"] == "member of the workspace at ./, which has no Cargo.lock"


@pytest.mark.parametrize("where, files", [
    # a project beside the workspace, in a repository whose workspace lives in a subdirectory
    ("tools/gen/Cargo.toml", None),
    # inside the workspace directory but excluded from it
    ("fuzz/Cargo.toml", {"Cargo.toml": ROOT + 'exclude = ["fuzz"]\n'}),
    # inside the workspace directory with a workspace table of its own
    ("xtask/Cargo.toml", {"xtask/Cargo.toml": PKG.format("xtask") + "\n[workspace]\n"}),
    # inside the workspace directory, neither a member nor a path dependency of one
    ("scratch/Cargo.toml", None),
])
def test_an_independent_project_without_lockfile_is_still_reported(tmp_path, where, files):
    if where.startswith("tools/"):
        layout = {"ws/" + k: v for k, v in workspace().items()}
    else:
        layout = workspace()
    layout[where] = PKG.format("standalone")
    layout.update(files or {})
    make(tmp_path, layout)
    without, locks = cargo(tmp_path)
    assert without == [where]                               # the lockfile elsewhere in the repository does not cover it
    assert locks == ["ws/Cargo.lock" if where.startswith("tools/") else "Cargo.lock"]


# ---------------------------------------------------------------- what decides
def test_an_independent_project_with_its_own_lockfile_is_not_reported(tmp_path):
    make(tmp_path, workspace(extra={"fuzz/Cargo.toml": PKG.format("fuzz"), "fuzz/Cargo.lock": LOCK,
                                    "Cargo.toml": ROOT + 'exclude = ["fuzz"]\n'}))
    assert cargo(tmp_path) == ([], ["Cargo.lock", "fuzz/Cargo.lock"])


def test_a_lockfile_in_a_member_directory_does_not_lock_the_workspace(tmp_path):
    make(tmp_path, workspace(lock=False, extra={"core/Cargo.lock": LOCK}))
    without, locks = cargo(tmp_path)
    assert "core/Cargo.toml" in without and "Cargo.toml" in without and locks == ["core/Cargo.lock"]


def test_a_path_dependency_of_a_member_belongs_to_the_workspace(tmp_path):
    dep = PKG.format("cli") + 'helper = { path = "../../helper" }\n'
    make(tmp_path, workspace(extra={"crates/cli/Cargo.toml": dep, "helper/Cargo.toml": PKG.format("helper")}))
    assert cargo(tmp_path) == ([], ["Cargo.lock"])          # helper/ is not in `members`, Cargo adds it as a member
    make(tmp_path / "b", workspace(lock=False, extra={"crates/cli/Cargo.toml": dep, "helper/Cargo.toml": PKG.format("helper")}))
    assert "helper/Cargo.toml" in cargo(tmp_path / "b")[0]


def test_package_workspace_key_points_to_the_root(tmp_path):
    member = PKG.format("far").replace('edition = "2021"', 'edition = "2021"\nworkspace = "../ws"')
    make(tmp_path, {"ws/Cargo.toml": '[workspace]\nmembers = ["../far"]\n', "ws/Cargo.lock": LOCK, "far/Cargo.toml": member})
    assert cargo(tmp_path) == ([], ["ws/Cargo.lock"])


def test_a_single_package_is_judged_by_the_lockfile_beside_it(tmp_path):
    make(tmp_path / "a", {"Cargo.toml": PKG.format("a"), "Cargo.lock": LOCK})
    make(tmp_path / "b", {"Cargo.toml": PKG.format("b")})
    assert cargo(tmp_path / "a") == ([], ["Cargo.lock"]) and cargo(tmp_path / "b") == (["Cargo.toml"], [])


def test_commented_out_members_and_other_tables_are_not_members(tmp_path):
    root = ('[workspace]\n# members = ["old"]\nmembers = [\'core\']\n\n[workspace.dependencies]\nserde = "1"\n'
            '\n[workspace.metadata.x]\nmembers = ["old"]\n')
    make(tmp_path, {"Cargo.toml": root, "Cargo.lock": LOCK, "core/Cargo.toml": PKG.format("core"),
                    "old/Cargo.toml": PKG.format("old")})
    assert cargo(tmp_path) == (["old/Cargo.toml"], ["Cargo.lock"])


def test_cargo_is_not_run_and_nothing_is_written(tmp_path):
    make(tmp_path, workspace(lock=False))
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    detect_rules.detect(str(tmp_path))
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == before   # no Cargo.lock appeared


def test_other_file_rules_are_as_before(tmp_path):
    """Only Cargo manifests are judged by a lockfile; package.json is left as it was (a known limit)."""
    make(tmp_path, {"package.json": "{}", "package-lock.json": "{}", "go.mod": "module x\n", "requirements.txt": "a==1\n"})
    found = sorted({d.mechanism for d in detect_rules.detect(str(tmp_path))})
    assert found == ["go_mod", "npm_lock", "npm_package_json", "python_requirements"]


# ---------------------------------------------------------------- through the comparison and the report
@pytest.mark.parametrize("tool, version", [("syft", "1.57.1"), ("trivy", "0.76.2"), ("cdxgen", "12.8.6"),
                                           ("cdxgen", "13.8.0"), ("ort", "99.0.0"), ("scancodeio", "38.2.0")])
def test_locked_workspace_gives_one_cargo_row_for_every_generator(tmp_path, tool, version):
    make(tmp_path, workspace())
    cov = coverage.coverage(detect_rules.detect(str(tmp_path)), SupportTable(), tool, version)
    assert [(r["mechanism"], r["declared"]) for r in cov["rows"]] == [("rust_cargo_lock", "yes")]


def test_unlocked_workspace_row_reaches_the_comparison_with_its_reason(tmp_path):
    make(tmp_path, workspace(lock=False))
    cov = coverage.coverage(detect_rules.detect(str(tmp_path)), SupportTable(), "ort", "99.0.0")
    (row,) = cov["rows"]
    assert (row["mechanism"], row["declared"], row["files"]) == ("rust_cargo_toml", "partial", 4)
    assert row["locations"][1]["detail"] == "member of the workspace at ./, which has no Cargo.lock"


# ---------------------------------------------------------------- ORT 99.0.0 and pyproject.toml
POETRY = {"pyproject.toml": '[tool.poetry]\nname = "app"\n\n[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2.32"\n',
          "poetry.lock": '[[package]]\nname = "requests"\nversion = "2.32.0"\n'}
CONDITION = "read only together with a poetry.lock in the same directory"
NOT_ALONE = "does not declare that it finds a project from a pyproject.toml alone or takes the dependencies from it"


def test_table_row_states_the_file_the_commit_and_the_condition():
    r = SupportTable().lookup("ort", "99.0.0", "python_pyproject")
    assert (r["declared"], r["docs_version"], r["exact_version"]) == ("partial", "99.0.0", True)
    assert r["basis"] == (
        "plugins/package-managers/python/src/main/kotlin/Poetry.kt:81 (the definition file of the Poetry package manager "
        "is poetry.lock); plugins/package-managers/python/src/main/kotlin/Poetry.kt:91 (it reads the pyproject.toml beside "
        "poetry.lock for dependency group names); plugins/package-managers/python/src/main/kotlin/Poetry.kt:143 (and for "
        "the Python version constraint) @ commit dbd50cd75509")
    assert r["docs_commit"].startswith("dbd50cd75509")
    assert CONDITION in r["note"] and NOT_ALONE in r["note"] and "commit dbd50cd75509" in r["note"]


@pytest.mark.parametrize("files, mechanisms", [
    (POETRY, {"python_pyproject": "partial", "python_lock": "partial"}),
    ({"pyproject.toml": POETRY["pyproject.toml"]}, {"python_pyproject": "partial"}),    # no poetry.lock: the condition must still be said
])
def test_from_the_source_sample_to_the_report(tmp_path, capsys, files, mechanisms):
    src = tmp_path / "src"
    make(src, files)
    doc = cdx(components=PY_COMPONENT, dependencies=[])
    doc["metadata"]["tools"] = {"components": [{"type": "application", "name": "OSS Review Toolkit", "version": "99.0.0"}]}
    rc, res, md = _run(["check", write(tmp_path, "s.cdx.json", doc), "--source", str(src)], str(tmp_path / "out"))
    cov = res["coverage"]
    assert rc == 0 and cov["status"] == "evaluated" and cov["docs"]["version"] == "99.0.0"
    assert {r["mechanism"]: r["declared"] for r in cov["rows"]} == mechanisms
    row = next(r for r in cov["rows"] if r["mechanism"] == "python_pyproject")
    assert row["verdict"] == "partial" and row["locations"][0]["path"] == "pyproject.toml"
    assert CONDITION in row["note"] and NOT_ALONE in row["note"]
    # the report: the row, its basis, and the condition in the finding that goes with it
    line = next(x for x in md.splitlines() if x.startswith("| Python pyproject.toml |"))
    assert "| `partial` |" in line and "Poetry.kt:81" in line and "Poetry.kt:91" in line and "@ commit dbd50cd75509" in line
    finding = next(f for f in res["findings"] if f["rule"] == "SBC002" and "pyproject.toml" in f["message"])
    assert finding["level"] == "note" and CONDITION in finding["message"] and NOT_ALONE in finding["message"]
    assert CONDITION in md and NOT_ALONE in md
    assert not [f for f in res["findings"] if f["rule"] == "SBC001" and "pyproject" in f["message"]]
    capsys.readouterr()


def test_other_ort_rows_and_scancodeio_are_unchanged():
    t = SupportTable()
    assert t.lookup("ort", "99.0.0", "python_lock")["declared"] == "partial"
    assert t.lookup("ort", "99.0.0", "python_requirements")["declared"] == "yes"
    assert t.lookup("scancodeio", "38.2.0", "python_pyproject")["declared"] == "yes"
    changed = [m["id"] for m in t.resolve("ort", "99.0.0")[2]["mechanisms"] if "@ commit" in m["basis"]]
    assert changed == ["python_pyproject"]
