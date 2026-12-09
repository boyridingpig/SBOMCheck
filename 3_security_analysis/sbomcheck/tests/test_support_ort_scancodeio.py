"""ORT and ScanCode.io in the documentation support table (0.5.10).

What these tests hold fixed: the two versions of the generation records hit their own table entries;
one mechanism per generator goes from source evidence to the final verdict with its official basis;
the entries of Syft, Trivy and cdxgen are the ones 0.5.9 shipped.
"""
import hashlib
import json

import pytest

from sbomcheck import coverage, detect_rules
from sbomcheck.support import SupportTable
from sbomcheck.tools import extract_tool_support as ex

from test_detect import make
from test_sbom_and_scan import PY_COMPONENT, _run, _unpacked, cdx, write

ORT, SCIO = ("ort", "99.0.0"), ("scancodeio", "38.2.0")


# ---------------------------------------------------------------- the two versions hit their entries
@pytest.mark.parametrize("name, version, key, tag, commit", [
    ("ort", "99.0.0", "ort", "99.0.0", "dbd50cd755093305319ca85f9aa2a3f5d20320fe"),
    ("OSS Review Toolkit", "99.0.0", "ort", "99.0.0", "dbd50cd755093305319ca85f9aa2a3f5d20320fe"),   # CycloneDX metadata.tools
    ("scancodeio", "38.2.0", "scancodeio", "v38.2.0", "07f65237559bf4b9b0a5e5c8ae58f603fa35f244"),
    ("ScanCode.io", "38.2.0", "scancodeio", "v38.2.0", "07f65237559bf4b9b0a5e5c8ae58f603fa35f244"),  # as its SBOMs name it
])
def test_the_recorded_versions_hit_their_documentation_entries(name, version, key, tag, commit):
    t = SupportTable()
    used, exact, rec = t.resolve(name, version)
    assert t.key(name) == key and (used, exact) == (version, True)
    assert (rec["tag"], rec["commit"]) == (tag, commit)


def test_a_name_that_only_contains_a_generator_name_is_not_that_generator():
    t = SupportTable()
    assert t.key("Acme ORT exporter") is None and t.key("") is None and t.key(None) is None
    assert t.lookup("Acme ORT exporter", "1.0", "go_mod")["declared"] == "unknown-tool"


def test_another_version_falls_back_to_the_recorded_one_and_says_so():
    r = SupportTable().lookup("ort", "99.2.0", "go_mod")           # the default ORT version of 0.5.9
    assert (r["docs_version"], r["exact_version"], r["declared"]) == ("99.0.0", False, "yes")
    r = SupportTable().lookup("scancodeio", "38.3.2", "go_mod")
    assert (r["docs_version"], r["exact_version"]) == ("38.2.0", False)


def test_scancodeio_entry_records_the_pipeline_and_the_toolkit_version_it_was_read_from():
    rec = SupportTable().resolve(*SCIO)[2]
    tk = rec["depends_on"]["scancode-toolkit"]
    assert rec["pipeline"] == "inspect_packages:StaticResolver"
    assert (tk["version"], tk["tag"], tk["commit"]) == ("32.5.0", "v32.5.0", "abd87fb81609ea4a29ab4cdda755c188b8be3601")
    assert tk["pinned_in"].startswith("pyproject.toml:")
    assert all(e["at"] and e["shows"] for e in rec["evidence"]) and len(rec["evidence"]) >= 8
    # only the handlers the pipeline calls: application package handlers, no system package handlers
    units = {e["unit"] for e in rec["entries"]}
    assert "pip_requirements" in units and "alpine_installed_db" not in units and "debian_installed_status_db" not in units
    assert rec["handlers"]["application_handlers_without_a_datasource_id_of_their_own"] == []


def test_ort_entry_records_the_package_managers_the_analyzer_enables():
    rec = SupportTable().resolve(*ORT)[2]
    enabled = {x.lower() for x in rec["analyzer"]["enabled_by_default"]}
    assert rec["analyzer"]["source"].startswith("model/src/main/kotlin/config/AnalyzerConfiguration.kt:")
    by_id = {e["plugin_id"]: e for e in rec["entries"]}
    assert by_id["PIP"]["patterns"] == ["*requirements*.txt", "setup.py"] and by_id["PIP"]["dir_scan_default"] is True
    assert by_id["Conan"]["patterns"] == ["conanfile*.txt", "conanfile*.py"]
    assert by_id["GitHubAction"]["patterns"] == [".github/workflows/*.{yml,yaml}"]        # a `$CONST` template, resolved
    assert by_id["NPM"]["patterns"] == ["package.json"]                                   # a named constant, resolved
    assert by_id["Gradle"]["dir_scan_default"] is False and "gradle" not in enabled       # not enabled by default
    assert by_id["GoMod"]["listed_in_docs"].startswith("website/docs/tools/analyzer.md:")


@pytest.mark.parametrize("tool, version, mech, declared", [
    (*ORT, "go_mod", "yes"), (*ORT, "python_requirements", "yes"), (*ORT, "python_setup_py", "yes"),
    (*ORT, "python_pyproject", "partial"), (*ORT, "python_lock", "partial"),
    (*ORT, "rust_cargo_lock", "yes"), (*ORT, "rust_cargo_toml", "partial"),
    (*ORT, "npm_lock", "yes"), (*ORT, "npm_package_json", "partial"),
    (*ORT, "conanfile_txt", "partial"), (*ORT, "conanfile_py", "partial"), (*ORT, "conan_lock", "partial"),
    (*ORT, "bazel_module", "partial"), (*ORT, "cmake_find_package", "not-declared"),
    (*ORT, "git_submodule", "not-declared"), (*ORT, "vendored_dir", "not-declared"),
    (*ORT, "zephyr_west", "not-declared"), (*ORT, "yocto_recipe", "not-declared"),
    (*SCIO, "go_mod", "yes"), (*SCIO, "python_requirements", "yes"), (*SCIO, "python_pyproject", "yes"),
    (*SCIO, "python_setup_py", "yes"), (*SCIO, "python_lock", "partial"), (*SCIO, "rust_cargo_lock", "yes"),
    (*SCIO, "rust_cargo_toml", "yes"), (*SCIO, "npm_lock", "yes"), (*SCIO, "npm_package_json", "yes"),
    (*SCIO, "conanfile_py", "yes"), (*SCIO, "conanfile_txt", "not-declared"), (*SCIO, "conan_lock", "not-declared"),
    (*SCIO, "autotools_pkgconfig", "not-declared"), (*SCIO, "cmake_find_package", "not-declared"),
    (*SCIO, "git_submodule", "not-declared"), (*SCIO, "zephyr_west", "not-declared"),
])
def test_declarations_of_the_two_generators(tool, version, mech, declared):
    assert SupportTable().lookup(tool, version, mech)["declared"] == declared


def test_no_row_of_the_two_generators_says_the_generator_cannot_do_something():
    """`no` is reserved for documentation that says a file is not parsed; silence is `not-declared`."""
    t = SupportTable()
    for tool, version in (ORT, SCIO):
        values = {m["declared"] for m in t.resolve(tool, version)[2]["mechanisms"]}
        assert values <= {"yes", "partial", "not-declared"}, (tool, values)


# ---------------------------------------------------------------- source evidence -> verdict, one mechanism each
def test_ort_go_mod_from_the_source_file_to_the_verdict(tmp_path):
    root = tmp_path / "repo"
    make(root, {"go.mod": "module example.org/app\n\ngo 1.22\n\nrequire github.com/x/y v1.2.3\n",
                "west.yml": "manifest:\n  projects: []\n"})
    cov = coverage.coverage(detect_rules.detect(str(root)), SupportTable(), *ORT)
    rows = {r["mechanism"]: r for r in cov["rows"]}
    go = rows["go_mod"]
    assert go["locations"][0]["path"] == "go.mod"                         # the evidence in the source
    assert (go["declared"], go["verdict"]) == ("yes", "declared")         # the verdict
    assert go["basis"] == "plugins/package-managers/go/src/main/kotlin/GoMod.kt:117 (GoMod; analyzer.md:33)"
    assert (go["docs_version"], go["exact_version"]) == ("99.0.0", True)
    assert (rows["zephyr_west"]["declared"], rows["zephyr_west"]["verdict"]) == ("not-declared", "gap")
    d = cov["docs"]
    assert cov["status"] == "evaluated" and (d["repository"], d["tag"]) == ("oss-review-toolkit/ort", "99.0.0")
    assert cov["summary"] == {"mechanisms": 2, "declared": 1, "partial": 0, "gap": 1, "unknown": 0}


def test_scancodeio_requirements_from_the_source_file_to_the_verdict(tmp_path):
    root = tmp_path / "repo"
    make(root, {"requirements.txt": "requests==2.32.0\n", "west.yml": "manifest:\n  projects: []\n"})
    cov = coverage.coverage(detect_rules.detect(str(root)), SupportTable(), *SCIO)
    rows = {r["mechanism"]: r for r in cov["rows"]}
    req = rows["python_requirements"]
    assert req["locations"][0]["path"] == "requirements.txt"
    assert (req["declared"], req["verdict"]) == ("yes", "declared")
    assert req["basis"] == ("scancode-toolkit@v32.5.0:docs/source/reference/scancode-supported-packages.rst:745 "
                            "(pip_requirements)")
    assert rows["zephyr_west"]["verdict"] == "gap"
    d = cov["docs"]
    assert (d["repository"], d["tag"], d["pipeline"]) == ("aboutcode-org/scancode.io", "v38.2.0",
                                                          "inspect_packages:StaticResolver")
    assert d["depends_on"]["scancode-toolkit"]["tag"] == "v32.5.0"


@pytest.mark.parametrize("named, version, docs_version", [("OSS Review Toolkit", "99.0.0", "99.0.0"),
                                                          ("ScanCode.io", "38.2.0", "38.2.0")])
def test_check_compares_an_sbom_of_either_generator_with_its_documentation(tmp_path, capsys, named, version, docs_version):
    doc = cdx(components=PY_COMPONENT, dependencies=[])
    doc["metadata"]["tools"] = {"components": [{"type": "application", "name": named, "version": version}]}
    rc, res, md = _run(["check", write(tmp_path, "s.cdx.json", doc), "--source", _unpacked(tmp_path)],
                       str(tmp_path / "out"))
    cov = res["coverage"]
    assert rc == 0 and cov["status"] == "evaluated" and cov["docs"]["version"] == docs_version
    declared = {r["mechanism"]: r["declared"] for r in cov["rows"]}
    assert declared == {"cmake_fetchcontent": "not-declared", "zephyr_west": "not-declared", "python_requirements": "yes"}
    assert f"- Generator: {named} {version}" in md and "- Documentation read: " in md and "Not compared" not in md
    capsys.readouterr()


def test_a_generator_whose_name_merely_contains_ort_is_not_compared_with_ort(tmp_path, capsys):
    doc = cdx(components=PY_COMPONENT, dependencies=[])
    doc["metadata"]["tools"] = {"components": [{"type": "application", "name": "Acme SBOM Exporter", "version": "1.0"}]}
    rc, res, md = _run(["check", write(tmp_path, "s.cdx.json", doc), "--source", _unpacked(tmp_path)],
                       str(tmp_path / "out"))
    cov = res["coverage"]
    assert rc == 0 and cov["status"] == "not_compared" and cov["docs"] is None
    assert "no documentation data for Acme SBOM Exporter" in cov["reason"] and "- Generator: Acme SBOM Exporter 1.0" in md
    capsys.readouterr()


# ---------------------------------------------------------------- the three earlier generators are as they were
def test_entries_of_syft_trivy_and_cdxgen_are_those_of_0_5_9():
    d = SupportTable().data
    rows = [[tool, v, m["id"], m["declared"], m["basis"], m["note"], m["license"], m["license_note"]]
            for tool in ("syft", "trivy", "cdxgen") for v in sorted(d["tools"][tool]["versions"])
            for m in d["tools"][tool]["versions"][v]["mechanisms"]]
    assert len(rows) == 272
    assert hashlib.sha256(json.dumps(rows, ensure_ascii=False).encode()).hexdigest() == \
        "cc3d790f03f14155e8a3a81e6e7f510d39192c9f8d5b9e05cd984042d36a1df7"
    assert all("names" not in d["tools"][t] for t in ("syft", "trivy", "cdxgen"))


# ---------------------------------------------------------------- the extraction helpers (no network)
def test_kotlin_list_values_are_resolved_without_running_anything():
    consts = {"GLEAM_TOML": '"gleam.toml"', "DIR": '".github/workflows"', "A": 'listOf("a", "b")', "B": 'listOf("c")'}
    assert ex._kt_strings('listOf(GLEAM_TOML)', consts) == ["gleam.toml"]
    assert ex._kt_strings('listOf("$DIR/*.{yml,yaml}")', consts) == [".github/workflows/*.{yml,yaml}"]
    assert ex._kt_strings("A + B", consts) == ["a", "b", "c"]
    assert ex._kt_strings('listOf(\n  "*.csproj", // C# projects.\n  "packages.config" // NuGet.\n)', consts) == \
        ["*.csproj", "packages.config"]
    assert ex._kt_strings("emptyList<String>()", consts) == []
    assert ex._kt_strings("listOf(NodePackageManagerType.DEFINITION_FILE)", {"DEFINITION_FILE": '"package.json"'}) == \
        ["package.json"]


def test_analyzer_page_list_is_read_with_groups_limitations_and_lines(tmp_path):
    page = tmp_path / "website" / "docs" / "tools"
    page.mkdir(parents=True)
    (page / "analyzer.md").write_text(
        "# Analyzer\n\nCurrently, the following package managers are supported:\n\n"
        "* C / C++\n  * [Bazel](https://bazel.build/) (limitations: see [open tasks](https://x/264))\n"
        "  * [Conan 1.x and 2.x](https://conan.io/)\n"
        "* JavaScript / Node.js\n  * [Yarn 1](https://y1)\n  * [Yarn 2+](https://y2)\n"
        "* Unmanaged\n  * This is a special \"package manager\".\n\n## Fallback Package Managers\n\n* [NotAManager](x)\n",
        encoding="utf8")
    listed = ex._ort_listed(str(tmp_path))
    assert listed["bazel"] == ("C / C++", 6, "limitations: see open tasks")
    assert ex._ort_find(listed, "Conan", "Conan") == ("C / C++", 7, "")
    assert ex._ort_find(listed, "Yarn", "Yarn")[1] == 9 and ex._ort_find(listed, "Yarn2", "Yarn 2+")[1] == 10
    assert ex._ort_find(listed, "Unmanaged")[0] == "Unmanaged" and ex._ort_find(listed, "GitHubAction", "GitHub Action") is None
    assert "notamanager" not in listed
