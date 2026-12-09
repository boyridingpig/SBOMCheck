"""Comparison of two SBOMs: normalization, matching, the similarity measure, the command and the batch run."""
import csv
import importlib.util
import json
import os

import pytest

from sbomcheck import cli
from sbomcheck.compare import compare
from sbomcheck.sbom_load import parse

HERE = os.path.dirname(__file__)


def cdx(components, root=True):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": "2026-11-01T00:00:00Z",
                        "tools": {"components": [{"type": "application", "name": "gen", "version": "1"}]}},
           "components": [dict({"type": "library"}, **c) for c in components]}
    if root:
        doc["metadata"]["component"] = {"type": "application", "name": "/tmp/tmpx1y2z3", "bom-ref": "root"}
    return doc


def spdx(packages):
    pk = [{"SPDXID": "SPDXRef-root", "name": "/tmp/other-temp-dir", "downloadLocation": "NOASSERTION"}]
    for i, p in enumerate(packages):
        e = {"SPDXID": f"SPDXRef-p{i}", "name": p["name"], "downloadLocation": "NOASSERTION"}
        if "version" in p:
            e["versionInfo"] = p["version"]
        if "purl" in p:
            e["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                  "referenceLocator": p["purl"]}]
        pk.append(e)
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "x",
            "documentNamespace": "https://example.com/x", "documentDescribes": ["SPDXRef-root"],
            "creationInfo": {"created": "2026-11-01T00:00:00Z", "creators": ["Tool: gen-1"]}, "packages": pk}


def run(a, b):
    return compare(parse(a), parse(b))


LIBS = [{"name": "zlib", "version": "1.3.1", "purl": "pkg:generic/zlib@1.3.1"},
        {"name": "requests", "version": "2.32.0", "purl": "pkg:pypi/requests@2.32.0"},
        {"name": "tinycbor"}]


def test_identical_documents_are_similarity_one_also_without_versions():
    m = run(cdx(LIBS), cdx(LIBS))["metrics"]
    assert (m["similarity"], m["package_overlap"], m["version_agreement"]) == (1.0, 1.0, 1.0)
    assert (m["components_a"], m["matched"], m["full_without_version"]) == (3, 3, 1)


def test_the_same_packages_in_cyclonedx_and_spdx_are_identical():
    """The described component (named after a temporary path) and CycloneDX file entries are left out."""
    a = cdx(LIBS + [{"type": "file", "name": "/python/requirements.txt"}])
    res = run(a, spdx(LIBS))
    assert res["metrics"]["similarity"] == 1.0
    assert res["left_out"]["a"] == {"described component": 1, "CycloneDX file entries": 1, "no name and no package URL": 0,
                                    "repeated entries of one package": 0}
    assert res["left_out"]["b"]["described component"] == 1


def test_a_version_disagreement_counts_half():
    b = [dict(LIBS[0]), dict(LIBS[1], version="2.31.0", purl="pkg:pypi/requests@2.31.0"), {"name": "cjson", "version": "1.7"}]
    res = run(cdx(LIBS), cdx(b))
    m = res["metrics"]
    # shared: zlib (same), requests (version differs); only A: tinycbor; only B: cjson -> union 4
    assert (m["matched"], m["full"], m["partial_version_differs"], m["union"]) == (2, 1, 1, 4)
    assert m["similarity"] == pytest.approx((1 + 0.5) / 4, abs=1e-4)
    assert m["similarity"] == pytest.approx(m["package_overlap"] * (1 + m["version_agreement"]) / 2, abs=1e-4)
    assert [p["how"] for p in res["pairs"]] == ["purl+version", "purl"]
    assert m["purl_agreement"] == 0.5


def test_a_version_on_one_side_only_is_a_partial_match():
    res = run(cdx([{"name": "tinycbor", "version": "0.6.0"}]), cdx([{"name": "tinycbor"}]))
    assert res["pairs"][0]["versions"] == "absent on one side" and res["metrics"]["similarity"] == 0.5


def test_package_urls_are_compared_as_normalized_and_a_leading_v_is_ignored():
    a = cdx([{"name": "Django_Foo", "version": "1.0", "purl": "pkg:PyPI/Django_Foo@1.0"},
             {"name": "github.com/foo/bar", "version": "v1.2.3", "purl": "pkg:golang/github.com/foo/bar@v1.2.3"}])
    b = spdx([{"name": "django-foo", "version": "1.0", "purl": "pkg:pypi/django-foo@1.0?extension=tar.gz"},
              {"name": "bar", "version": "1.2.3", "purl": "pkg:golang/github.com/foo/bar@1.2.3"}])
    res = run(a, b)
    assert res["metrics"]["similarity"] == 1.0 and {p["how"] for p in res["pairs"]} == {"purl+version"}
    assert res["metrics"]["purl_agreement"] == 1.0


def test_names_alone_never_pair_packages_of_different_types():
    a = cdx([{"name": "debug", "version": "4.3.4", "purl": "pkg:npm/debug@4.3.4"}])
    b = cdx([{"name": "debug", "version": "4.3.4", "purl": "pkg:pypi/debug@4.3.4"}])
    m = run(a, b)["metrics"]
    assert (m["matched"], m["similarity"]) == (0, 0.0)
    # without a package URL on one side the name decides
    m = run(a, cdx([{"name": "Debug", "version": "4.3.4"}]))["metrics"]
    assert (m["matched"], m["full"]) == (1, 1)


def test_a_package_listed_twice_is_one_component_and_its_repeats_are_counted():
    a = cdx([LIBS[0], dict(LIBS[0], purl="pkg:generic/zlib@1.3.1?download_url=x"), LIBS[1], {"name": "Tinycbor"}, LIBS[2]])
    res = run(a, cdx(LIBS))
    assert res["metrics"]["similarity"] == 1.0 and res["metrics"]["components_a"] == 3
    assert res["left_out"]["a"]["repeated entries of one package"] == 2
    zlib = next(p["a"] for p in res["pairs"] if p["a"]["name"] == "zlib")
    assert (zlib["pointer"], zlib["also_at"]) == ("/components/0", ["/components/1"])


def test_matching_is_one_to_one():
    a = cdx([LIBS[1], dict(LIBS[1], version="2.31.0", purl="pkg:pypi/requests@2.31.0")])
    res = run(a, cdx([LIBS[1]]))
    m = res["metrics"]
    assert (m["matched"], m["full"], m["only_a"], m["only_b"]) == (1, 1, 1, 0)
    assert res["only_a"][0]["version"] == "2.31.0"
    assert m["similarity"] == 0.5


def test_the_measure_is_symmetric():
    b = [LIBS[0], {"name": "requests", "version": "2.31.0"}, {"name": "cjson"}]
    ab, ba = run(cdx(LIBS), spdx(b))["metrics"], run(spdx(b), cdx(LIBS))["metrics"]
    for k in ("similarity", "package_overlap", "version_agreement", "matched", "union"):
        assert ab[k] == ba[k]


def test_disjoint_documents_are_similarity_zero_and_an_empty_side_is_not_compared():
    assert run(cdx(LIBS[:1]), cdx(LIBS[1:2]))["metrics"]["similarity"] == 0.0
    res = run(cdx(LIBS), cdx([]))
    assert res["comparable"] is False and res["reason"] == "no component to compare on side B"
    res = run(cdx([]), spdx([]))
    assert res["comparable"] is False and res["metrics"]["similarity"] is None


def test_the_compare_command(tmp_path, capsys):
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(cdx(LIBS)))
    pb.write_text(json.dumps(spdx(LIBS[:2])))
    out = tmp_path / "out"
    assert cli.main(["compare", str(pa), str(pb), "--out-dir", str(out)]) == 0
    res = json.loads((out / "compare.json").read_text())
    assert res["metrics"]["similarity"] == pytest.approx(2 / 3, abs=1e-4)
    assert res["inputs"]["a"]["format"] == "CycloneDX 1.6" and res["inputs"]["b"]["tools"] == ["gen 1"]
    assert res["only_a"] == [{"pointer": "/components/2", "name": "tinycbor", "version": "", "purl": ""}]
    md = (out / "compare.md").read_text()
    assert "| Similarity S | **0.667** |" in md and "## Only in A (1)" in md
    assert "similarity 0.667" in capsys.readouterr().out


def test_the_compare_command_refuses_an_unreadable_sbom(tmp_path, capsys):
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(cdx(LIBS)))
    pb.write_text(json.dumps({"spdxVersion": "SPDX-2.2", "SPDXID": "SPDXRef-DOCUMENT"}))
    assert cli.main(["compare", str(pa), str(pb), "--out-dir", str(tmp_path / "out")]) == 2
    assert "SPDX-2.2" in capsys.readouterr().err


def _batch():
    path = os.path.join(HERE, "..", "eval", "run_comparisons.py")
    spec = importlib.util.spec_from_file_location("run_comparisons", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_dir(root, project, name, tool, version, fmt, doc):
    d = root / project / name
    d.mkdir(parents=True)
    (d / "report.json").write_text(json.dumps({"run": {"input_kind": "archive", "generator": {
        "tool": tool, "version": version, "format": fmt}}}))
    if doc is not None:
        (d / f"sbom.{tool}-{version}.json").write_text(json.dumps(doc))


def test_the_batch_run_counts_a_project_only_when_both_runs_succeeded(tmp_path):
    root = tmp_path / "runs"
    for project, docs in {"p1": (cdx(LIBS), spdx(LIBS), cdx(LIBS[:2])),
                          "p2": (cdx(LIBS), spdx(LIBS), cdx([])),
                          "p3": (cdx(LIBS), None, cdx(LIBS))}.items():
        _run_dir(root, project, "gen-1-cyclonedx", "gen", "1", "cyclonedx", docs[0])
        _run_dir(root, project, "gen-1-spdx", "gen", "1", "spdx", docs[1])
        _run_dir(root, project, "other-2-cyclonedx", "other", "2", "cyclonedx", docs[2])
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    rows = list(csv.DictReader(open(out / "pairs.csv")))
    got = {(r["project"], r["kind"]): (r["status"], r["similarity"]) for r in rows}
    assert got[("p1", "format")] == ("counted", "1.0")
    assert got[("p1", "tool")] == ("counted", str(round(2 / 3, 4)))
    assert got[("p2", "tool")] == ("not counted", "")
    assert got[("p3", "format")][0] == "not counted"
    reasons = {(r["project"], r["kind"]): r["reason"] for r in rows}
    assert reasons[("p2", "tool")] == "no component to compare on side B"
    assert reasons[("p3", "format")] == "B: the generator wrote no SBOM"
    summary = {r["kind"]: r for r in csv.DictReader(open(out / "summary.csv"))}
    assert (summary["tool"]["projects_counted"], summary["tool"]["projects_not_counted"]) == ("2", "1")
    assert summary["format"]["mean_similarity"] == "1.0"


# ------------------------------------------------------------------ found in the review of 0.5.0
def maven(ns, version):
    return {"name": "core", "version": version, "purl": f"pkg:maven/{ns}/core@{version}"}


def test_names_never_pair_two_packages_whose_package_urls_differ_in_namespace():
    m = run(cdx([maven("org.apache", "1.0")]), cdx([maven("org.other", "1.0")]))["metrics"]
    assert (m["matched"], m["similarity"], m["package_overlap"]) == (0, 0.0, 0.0)


def test_a_namespace_conflict_does_not_take_the_place_of_the_same_package_at_another_version():
    res = run(cdx([maven("org.apache", "1.0")]), cdx([maven("org.other", "1.0"), maven("org.apache", "2.0")]))
    (p,) = res["pairs"]
    assert (p["how"], p["versions"], p["b"]["purl"]) == ("purl", "differ", "pkg:maven/org.apache/core@2.0")
    assert [e["purl"] for e in res["only_b"]] == ["pkg:maven/org.other/core@1.0"]


@pytest.mark.parametrize("order", [("1", "2"), ("2", "1")])
def test_a_package_url_without_version_keeps_two_versions_apart(order):
    a = cdx([{"name": "core", "version": v, "purl": "pkg:pypi/core"} for v in order])
    res = run(a, cdx([{"name": "core", "version": "2", "purl": "pkg:pypi/core@2"}]))
    m = res["metrics"]
    assert (m["components_a"], m["matched"], m["full"], m["only_a"], m["similarity"]) == (2, 1, 1, 1, 0.5)
    assert res["left_out"]["a"]["repeated entries of one package"] == 0


def test_the_same_package_and_version_written_twice_is_still_one_component():
    a = cdx([{"name": "core", "version": "2", "purl": "pkg:pypi/core"},
             {"name": "core", "version": "2", "purl": "pkg:pypi/core@2"}])
    res = run(a, cdx([{"name": "core", "version": "2", "purl": "pkg:pypi/core@2"}]))
    assert res["metrics"]["components_a"] == 1 and res["metrics"]["similarity"] == 1.0
    assert res["left_out"]["a"]["repeated entries of one package"] == 1
    assert res["pairs"][0]["a"]["also_at"] == ["/components/1"]


def test_the_compare_command_does_not_write_over_an_input(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    other = tmp_path / "b.json"
    other.write_text(json.dumps(cdx(LIBS)))
    # the input is out/compare.json itself
    direct = out / "compare.json"
    direct.write_text(json.dumps(cdx(LIBS[:1])))
    before = direct.read_text()
    assert cli.main(["compare", str(direct), str(other), "--out-dir", str(out)]) == 2
    assert direct.read_text() == before and not (out / "compare.md").exists()
    assert "would overwrite input" in capsys.readouterr().err
    # out/compare.md is a link to the input
    out2 = tmp_path / "out2"
    out2.mkdir()
    (out2 / "compare.md").symlink_to(other)
    before = other.read_text()
    assert cli.main(["compare", str(direct), str(other), "--out-dir", str(out2)]) == 2
    assert other.read_text() == before and not (out2 / "compare.json").exists()
    # a hard link to the input
    out3 = tmp_path / "out3"
    out3.mkdir()
    os.link(other, out3 / "compare.json")
    assert cli.main(["compare", str(direct), str(other), "--out-dir", str(out3)]) == 2
    assert other.read_text() == before


def _status_run(root, project, name, tool, version, fmt, doc, snapshot="a" * 64, date="2026-11-17T00:00:00Z",
                kind="archive", failed=False):
    """A run as sbomcheck check leaves it: status.json always, report.json and the SBOM when it completed."""
    d = root / project / name
    d.mkdir(parents=True)
    ident = {"sha256": snapshot, "bytes": 1} if kind == "archive" else {"tree_sha256": snapshot, "files": 1, "bytes": 1}
    status = {"status": "failed" if failed else "completed", "date": date, "input_kind": kind,
              "input_identity": ident, "generator": {"tool": tool, "version": version, "format": fmt},
              "failed_step": "generate" if failed else None,
              "error": "syft exited with code 1\nlast lines of its output" if failed else None}
    (d / "status.json").write_text(json.dumps(status))
    if not failed:
        (d / "report.json").write_text(json.dumps({"run": status}))
        (d / f"sbom.{tool}-{version}.json").write_text(json.dumps(doc))


def test_repeated_runs_do_not_add_weight_to_a_project(tmp_path):
    root = tmp_path / "runs"
    for project, a_doc, b_doc in (("p1", cdx(LIBS[:2]), cdx(LIBS[:1])), ("p2", cdx(LIBS), cdx(LIBS))):
        _status_run(root, project, "gen-1-cyclonedx", "gen", "1", "cyclonedx", a_doc)
        _status_run(root, project, "other-2-cyclonedx", "other", "2", "cyclonedx", b_doc)
    # p1 again, each tool once more, the same source and the same result
    _status_run(root, "p1", "gen-1-cyclonedx-again", "gen", "1", "cyclonedx", cdx(LIBS[:2]), date="2026-11-18T00:00:00Z")
    _status_run(root, "p1", "other-2-cyclonedx-again", "other", "2", "cyclonedx", cdx(LIBS[:1]), date="2026-11-18T00:00:00Z")
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    rows = [r for r in csv.DictReader(open(out / "pairs.csv")) if r["kind"] == "tool"]
    assert sorted((r["project"], r["a"], r["b"]) for r in rows) == [
        ("p1", "gen-1-cyclonedx-again", "other-2-cyclonedx-again"), ("p2", "gen-1-cyclonedx", "other-2-cyclonedx")]
    (s,) = [r for r in csv.DictReader(open(out / "summary.csv")) if r["kind"] == "tool"]
    assert (s["projects_counted"], s["projects_not_counted"]) == ("2", "0")
    assert float(s["mean_similarity"]) == pytest.approx(0.75)
    assert json.loads((out / "environment.json").read_text())["runs_used"] == 4


def test_a_repeated_run_that_failed_does_not_hide_the_one_that_completed(tmp_path):
    root = tmp_path / "runs"
    _status_run(root, "p", "gen-1-cyclonedx", "gen", "1", "cyclonedx", cdx(LIBS))
    _status_run(root, "p", "gen-1-cyclonedx-later", "gen", "1", "cyclonedx", None, failed=True, date="2026-11-18T00:00:00Z")
    _status_run(root, "p", "other-2-cyclonedx", "other", "2", "cyclonedx", cdx(LIBS))
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    (row,) = list(csv.DictReader(open(out / "pairs.csv")))
    assert (row["status"], row["a"]) == ("counted", "gen-1-cyclonedx")


def test_runs_of_different_source_snapshots_are_not_compared(tmp_path):
    root = tmp_path / "runs"
    _status_run(root, "p", "gen-1-cyclonedx", "gen", "1", "cyclonedx", cdx(LIBS), snapshot="a" * 64)
    _status_run(root, "p", "other-2-cyclonedx", "other", "2", "cyclonedx", cdx(LIBS), snapshot="b" * 64)
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    (row,) = list(csv.DictReader(open(out / "pairs.csv")))
    assert (row["status"], row["reason"], row["similarity"]) == (
        "not counted", "the two runs read different source snapshots", "")
    (s,) = list(csv.DictReader(open(out / "summary.csv")))
    assert (s["projects_counted"], s["projects_not_counted"]) == ("0", "1")


def test_runs_of_different_input_forms_are_still_compared(tmp_path):
    """A checkout, an archive and a directory record identities that differ by their form."""
    root = tmp_path / "runs"
    _status_run(root, "p", "gen-1-cyclonedx-checkout", "gen", "1", "cyclonedx", cdx(LIBS), snapshot="c" * 64, kind="directory")
    _status_run(root, "p", "gen-1-cyclonedx-archive", "gen", "1", "cyclonedx", cdx(LIBS), snapshot="d" * 64)
    _status_run(root, "p", "gen-1-spdx-archive", "gen", "1", "spdx", spdx(LIBS), snapshot="d" * 64)
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    got = {(r["kind"], r["pair"]): (r["status"], r["similarity"]) for r in csv.DictReader(open(out / "pairs.csv"))}
    assert got[("input", "gen 1 cyclonedx: checkout vs archive")] == ("counted", "1.0")
    assert got[("format", "gen 1 (archive): cyclonedx vs spdx")] == ("counted", "1.0")


def test_a_failed_run_that_left_only_status_json_is_reported_not_counted(tmp_path):
    root = tmp_path / "runs"
    for project in ("ok", "broken"):
        _status_run(root, project, "gen-1-cyclonedx", "gen", "1", "cyclonedx", cdx(LIBS))
    _status_run(root, "ok", "other-2-cyclonedx", "other", "2", "cyclonedx", cdx(LIBS))
    _status_run(root, "broken", "other-2-cyclonedx", "other", "2", "cyclonedx", None, failed=True)
    assert not (root / "broken" / "other-2-cyclonedx" / "report.json").exists()
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    rows = {r["project"]: r for r in csv.DictReader(open(out / "pairs.csv"))}
    assert rows["ok"]["status"] == "counted" and rows["ok"]["similarity"] == "1.0"
    assert (rows["broken"]["status"], rows["broken"]["similarity"]) == ("not counted", "")
    assert rows["broken"]["reason"] == "B: the run failed at step generate: syft exited with code 1"
    (s,) = list(csv.DictReader(open(out / "summary.csv")))
    assert (s["projects_counted"], s["projects_not_counted"], s["mean_similarity"], s["not_counted"]) == (
        "1", "1", "1.0", "broken")
    # a run with both status.json and report.json is one run
    assert json.loads((out / "environment.json").read_text())["runs"] == 4


# ------------------------------------------------------------------ found in the review of 0.5.1
def test_a_run_that_failed_before_its_generator_ran_is_reported_not_counted(tmp_path):
    """The status.json of a real run: trivy 0.76.2 was not installed and downloads were disabled, so
    the run failed at generator-setup. Its "generator" is null; "config" names what was asked for."""
    record = json.loads(open(os.path.join(HERE, "data", "failed-generator-setup-status.json")).read())
    assert record["generator"] is None and record["failed_step"] == "generator-setup"
    snapshot = record["input_identity"]["sha256"]
    root = tmp_path / "runs"
    _status_run(root, "good", "syft-1.57.1-cyclonedx", "syft", "1.57.1", "cyclonedx", cdx(LIBS), snapshot=snapshot)
    _status_run(root, "good", "trivy-0.76.2-cyclonedx", "trivy", "0.76.2", "cyclonedx", cdx(LIBS[:2] + [{"name": "y"}]),
                snapshot=snapshot)
    _status_run(root, "bad", "syft-1.57.1-cyclonedx", "syft", "1.57.1", "cyclonedx", cdx(LIBS), snapshot=snapshot)
    failed = root / "bad" / "trivy-0.76.2-cyclonedx"
    failed.mkdir(parents=True)
    (failed / "status.json").write_text(json.dumps(record))
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    assert json.loads((out / "environment.json").read_text())["runs"] == 4
    rows = {r["project"]: r for r in csv.DictReader(open(out / "pairs.csv"))}
    assert rows["good"]["status"] == "counted"
    assert (rows["bad"]["pair"], rows["bad"]["status"], rows["bad"]["similarity"]) == (
        "cyclonedx: syft 1.57.1 vs trivy 0.76.2", "not counted", "")
    assert rows["bad"]["reason"] == ("B: the run failed at step generator-setup: trivy 0.76.2 is not installed "
                                     "(trivy on PATH is 0.71.0, which is not the requested version) and downloads "
                                     "are disabled (--no-download)")
    (s,) = list(csv.DictReader(open(out / "summary.csv")))
    assert (s["pair"], s["projects_counted"], s["projects_not_counted"], s["not_counted"]) == (
        "cyclonedx: syft 1.57.1 vs trivy 0.76.2", "1", "1", "bad")
    assert s["mean_similarity"] == rows["good"]["similarity"]


def test_a_failed_check_of_an_existing_sbom_is_not_a_generator_run(tmp_path):
    root = tmp_path / "runs"
    _status_run(root, "p", "gen-1-cyclonedx", "gen", "1", "cyclonedx", cdx(LIBS))
    d = root / "p" / "existing-sbom"
    d.mkdir()
    (d / "status.json").write_text(json.dumps({"status": "failed", "pipeline": "check-only", "generator": None,
                                               "config": {"tool": None, "tool_version": None, "format": None}}))
    out = tmp_path / "out"
    assert _batch().main(["x", str(out), str(root)]) == 0
    assert json.loads((out / "environment.json").read_text())["runs"] == 1
