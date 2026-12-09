import io
import json
import os
import stat
import tarfile
import zipfile

import pytest

from sbomcheck import cli, conformance, coverage, detect_rules, generators, intake, report
from sbomcheck.mechanisms import CATALOG
from sbomcheck.sbom_load import SbomError, load
from sbomcheck.support import SupportTable, parse_tool_spec

from test_detect import make

SHA256 = "a" * 64


def cdx(**over):
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
        "metadata": {
            "timestamp": "2026-11-16T10:00:00Z",
            "authors": [{"name": "Example Org"}],
            "lifecycles": [{"phase": "pre-build"}],
            "tools": {"components": [{"type": "application", "name": "syft", "version": "1.57.1"}]},
            "component": {"bom-ref": "root", "type": "application", "name": "app", "version": "1.0"},
        },
        "components": [
            {"bom-ref": "a", "type": "library", "name": "fmt", "version": "10.2.1", "purl": "pkg:conan/fmt@10.2.1",
             "supplier": {"name": "fmtlib"}, "licenses": [{"license": {"id": "MIT"}}],
             "hashes": [{"alg": "SHA-256", "content": SHA256}]},
            {"bom-ref": "b", "type": "library", "name": "requests", "version": "2.32.0",
             "purl": "pkg:pypi/requests@2.32.0"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["a", "b"]}, {"ref": "a", "dependsOn": []}],
    }
    doc.update(over)
    return doc


def spdx():
    return {
        "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x", "dataLicense": "CC0-1.0", "documentNamespace": "https://x/1",
        "creationInfo": {"created": "2026-11-16T10:00:00Z", "creators": ["Organization: Example Org", "Tool: syft-1.57.1"]},
        "packages": [
            {"SPDXID": "SPDXRef-root", "name": "app", "versionInfo": "1.0", "supplier": "NOASSERTION",
             "downloadLocation": "NOASSERTION",
             "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                               "referenceLocator": "pkg:generic/app@1.0"}],
             "checksums": [{"algorithm": "SHA1", "checksumValue": "a" * 40}]},
            {"SPDXID": "SPDXRef-a", "name": "zlib", "versionInfo": "1.3", "supplier": "NOASSERTION",
             "downloadLocation": "NOASSERTION",
             "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
             "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                               "referenceLocator": "pkg:generic/zlib@1.3"}],
             "checksums": [{"algorithm": "SHA1", "checksumValue": "b" * 40}]},
        ],
        "files": [{"SPDXID": "SPDXRef-File-a", "fileName": "a.c",
                   "checksums": [{"algorithm": "SHA1", "checksumValue": "c" * 40}]}],
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-root"},
                          {"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-a"},
                          {"spdxElementId": "SPDXRef-a", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-File-a"}],
    }


def write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf8")
    return str(p)


def row(prof, field):
    return next(r for r in prof["rows"] if r["field"] == field)


def fake_generator(tmp_path, name="syft", version="9.9.9", sbom=None, fail=False):
    """A stand-in generator: answers --version and writes a fixed SBOM where the real tool would."""
    fixture = write(tmp_path, f"{name}-fixture.json", sbom or cdx())
    script = tmp_path / name
    script.write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "{name} {version}"; exit 0; fi
{"echo boom >&2; exit 3" if fail else ""}
out=""
prev=""
for a in "$@"; do
  case "$a" in *=*.json) out="${{a#*=}}";; esac
  if [ "$prev" = "--output" ] || [ "$prev" = "-o" ]; then case "$a" in *=*) ;; *.json) out="$a";; esac; fi
  prev="$a"
done
cp "{fixture}" "$out"
""", encoding="utf8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


# ---------------------------------------------------------------- choosing the pipeline from the input
@pytest.mark.parametrize("name,kind", [
    ("sbom.json", "sbom"), ("SBOM.CDX.JSON", "sbom"), ("app.zip", "archive"), ("app.tar.gz", "archive"),
    ("app.tgz", "archive"), ("app.tar", "archive"), ("app.tar.bz2", "archive"), ("app.tar.xz", "archive"),
])
def test_pipeline_is_chosen_from_the_suffix(name, kind):
    assert intake.classify(name) == kind


def test_directory_is_software_and_other_suffixes_are_rejected(tmp_path):
    assert intake.classify(str(tmp_path)) == "directory"
    for bad in ("app.exe", "notes.txt", "sbom.xml", "noext"):
        with pytest.raises(intake.IntakeError):
            intake.classify(bad)


def test_zip_and_tar_extraction_with_single_top_directory(tmp_path):
    z = tmp_path / "app.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("app-1.0/CMakeLists.txt", "project(app)\n")
        zf.writestr("app-1.0/src/main.c", "int main(){}\n")
    info = intake.extract(str(z), str(tmp_path / "z"))
    assert os.path.basename(info["root"]) == "app-1.0" and info["files"] == 2 and info["skipped"] == 0
    assert os.path.isfile(os.path.join(info["root"], "src", "main.c"))

    t = tmp_path / "app.tar.gz"
    with tarfile.open(t, "w:gz") as tf:
        for name, data in (("a.txt", b"a"), ("b/c.txt", b"c")):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    info = intake.extract(str(t), str(tmp_path / "t"))
    assert info["root"] == str(tmp_path / "t") and info["files"] == 2     # two top-level entries: no single root


def test_extraction_refuses_paths_and_links_that_leave_the_target(tmp_path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../escaped.txt", "x")
        zf.writestr("/abs.txt", "x")
        zf.writestr("ok/fine.txt", "x")
    info = intake.extract(str(z), str(tmp_path / "out"))
    assert info["skipped"] == 2 and info["files"] == 1
    assert not (tmp_path / "escaped.txt").exists()

    t = tmp_path / "evil.tar"
    with tarfile.open(t, "w") as tf:
        ti = tarfile.TarInfo("../../escaped2.txt")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(link)
        ok = tarfile.TarInfo("ok.txt")
        ok.size = 1
        tf.addfile(ok, io.BytesIO(b"x"))
    info = intake.extract(str(t), str(tmp_path / "out2"))
    assert info["skipped"] == 2 and info["files"] == 1 and not os.path.lexists(tmp_path / "out2" / "link")

    (tmp_path / "broken.zip").write_text("not a zip")
    with pytest.raises(intake.IntakeError):
        intake.extract(str(tmp_path / "broken.zip"), str(tmp_path / "out3"))


# ---------------------------------------------------------------- generators: tool, version, format
def test_commands_follow_the_chosen_tool_and_format():
    c, env = generators.build_command("syft", "syft", "/src", "/o.json", "spdx")
    assert c == ["syft", "scan", "dir:/src", "-q", "-o", "spdx-json=/o.json"] and env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    assert "cyclonedx-json=/o.json" in generators.build_command("syft", "syft", "/src", "/o.json", "cyclonedx")[0]
    c, _ = generators.build_command("trivy", "trivy", "/src", "/o.json", "cyclonedx")
    assert c[:4] == ["trivy", "fs", "--format", "cyclonedx"] and "--offline-scan" in c and c[-1] == "/src"
    assert "spdx-json" in generators.build_command("trivy", "trivy", "/src", "/o.json", "spdx")[0]
    c, _ = generators.build_command("cdxgen", "cdxgen", "/src", "/o.json", "cyclonedx")
    assert "--no-install-deps" in c and c[c.index("--lifecycle") + 1] == "pre-build"
    with pytest.raises(generators.GeneratorError, match="SPDX 3"):
        generators.build_command("cdxgen", "cdxgen", "/src", "/o.json", "spdx")
    with pytest.raises(generators.GeneratorError):
        generators.build_command("syft", "syft", "/src", "/o.json", "xml")


def test_release_names_and_npm_package_follow_the_version(monkeypatch):
    monkeypatch.setattr(generators.platform, "system", lambda: "Linux")
    monkeypatch.setattr(generators.platform, "machine", lambda: "x86_64")
    url, sums, name = generators.release_asset("syft", "1.57.1")
    assert name == "syft_1.57.1_linux_amd64.tar.gz" and url.endswith("/v1.57.1/" + name) and sums.endswith("syft_1.57.1_checksums.txt")
    assert generators.release_asset("trivy", "0.76.2")[2] == "trivy_0.76.2_Linux-64bit.tar.gz"
    monkeypatch.setattr(generators.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(generators.platform, "machine", lambda: "arm64")
    assert generators.release_asset("trivy", "0.76.2")[2] == "trivy_0.76.2_macOS-ARM64.tar.gz"
    assert generators.cdxgen_package("12.8.6") == "@cyclonedx/cdxgen" and generators.cdxgen_package("13.8.0") == "@cdxgen/cdxgen"


def test_resolve_uses_the_requested_version_or_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.2.3"))
    assert generators.resolve("syft", None)["version"] == "1.2.3"
    assert generators.resolve("syft", "v1.2.3")["source"] == "SBOMCHECK_SYFT_BIN"
    with pytest.raises(generators.GeneratorError, match="1.2.3.*9.0.0"):
        generators.resolve("syft", "9.0.0")
    monkeypatch.delenv("SBOMCHECK_SYFT_BIN")
    monkeypatch.setenv("PATH", str(tmp_path / "nothing-here"))
    with pytest.raises(generators.GeneratorError, match="downloads are disabled"):
        generators.resolve("syft", "1.2.3", allow_download=False)
    # no version asked for and nothing at hand: the default version is fetched, not refused
    default, asked = generators.default_version("syft"), []

    def fetch(tool, version, target):
        asked.append((tool, version))
        raise generators.GeneratorError("no network in this test")
    monkeypatch.setattr(generators, "_download_release", fetch)
    with pytest.raises(generators.GeneratorError, match="no network in this test"):
        generators.resolve("syft", None)
    assert asked == [("syft", default)]
    with pytest.raises(generators.GeneratorError, match=rf"syft {default} \(the default version\) is not installed "
                                                        "and downloads are disabled"):
        generators.resolve("syft", None, allow_download=False)
    with pytest.raises(generators.GeneratorError, match="unknown generator"):
        generators.resolve("grype", "1.0.0")


def test_checksum_mismatch_stops_the_download(tmp_path, monkeypatch):
    monkeypatch.setattr(generators.platform, "system", lambda: "Linux")
    monkeypatch.setattr(generators.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(generators, "_fetch", lambda url: (b"deadbeef  syft_1.0.0_linux_amd64.tar.gz\n"
                                                            if url.endswith("checksums.txt") else b"not the archive"))
    with pytest.raises(generators.GeneratorError, match="checksum mismatch"):
        generators._download_release("syft", "1.0.0", str(tmp_path / "t"))
    assert not (tmp_path / "t" / "syft").exists()


def test_cdxgen_reports_its_own_version_not_the_runtime(tmp_path):
    script = tmp_path / "cdxgen"
    script.write_text('#!/bin/sh\necho "CycloneDX Generator 13.8.0"\necho "Runtime: Node.js, Version: 22.23.4"\n')
    script.chmod(0o755)
    assert generators.installed_version(str(script)) == "13.8.0"


# ---------------------------------------------------------------- required fields of both standards
def test_each_standard_lists_all_of_its_required_fields_in_its_own_words(tmp_path):
    s = load(write(tmp_path, "s.json", cdx()))
    ntia, cisa = (conformance.check_profile(s, p) for p in ("ntia-2021", "cisa-2026"))
    assert [r["label"] for r in ntia["rows"]] == [
        "Supplier Name", "Component Name", "Version of the Component", "Other Unique Identifiers",
        "Dependency Relationship", "Author of SBOM Data", "Timestamp"]
    assert [r["label"] for r in cisa["rows"]] == [
        "SBOM Author", "SBOM Author Signature", "SBOM Data Format Name", "SBOM Data Format Version",
        "SBOM Generation Context", "SBOM Timestamp", "SBOM Tool Name", "SBOM Tool Version", "SBOM Version",
        "Component Name", "Component Version", "Component Producer", "Component Identifiers",
        "Component Hash Value", "Component Hash Algorithm", "Component License",
        "Component Dependency Relationship"]
    assert ntia["summary"]["required"] == 7 and cisa["summary"]["required"] == 17
    assert all(r["where"] for r in cisa["rows"])


def test_cyclonedx_results_and_missing_summary(tmp_path):
    s = load(write(tmp_path, "s.json", cdx()))
    p = conformance.check_profile(s, "cisa-2026")
    assert row(p, "author")["result"] == "present" and row(p, "generation_context")["result"] == "present"
    assert row(p, "author_signature")["result"] == "missing"
    # The described component (metadata.component) is a component too: both standards ask for the data
    # fields of every component. It has a name and a version here and nothing else.
    assert row(p, "license")["result"] == "partial" and row(p, "license")["detail"] == "1 of 3 components"
    # No component names a manufacturer; the one supplier that is named is not read as the producer.
    assert row(p, "hash_value")["result"] == "partial" and row(p, "producer")["result"] == "missing"
    assert row(p, "dependency_relationship")["result"] == "present" and row(p, "identifiers")["result"] == "partial"
    assert [i["pointer"] for i in row(p, "identifiers")["instances"]] == ["/metadata/component"]
    assert set(p["summary"]["missing"]) == {"SBOM Author Signature", "Component Producer"}
    assert set(p["summary"]["partial"]) == {"Component Hash Value", "Component Hash Algorithm",
                                            "Component License", "Component Identifiers"}
    assert p["summary"]["present"] == 11
    n = conformance.check_profile(s, "ntia-2021")
    assert n["summary"]["partial"] == ["Supplier Name", "Other Unique Identifiers"] and n["summary"]["present"] == 5


def test_timestamp_rfc9557_and_legacy_tools_array(tmp_path):
    doc = cdx()
    doc["metadata"]["timestamp"] = "2026-11-16 10:00"
    doc["metadata"]["tools"] = [{"vendor": "aquasecurity", "name": "trivy", "version": "0.76.2"}]
    s = load(write(tmp_path, "s.json", doc))
    p = conformance.check_profile(s, "cisa-2026")
    assert row(p, "timestamp")["result"] == "malformed" and [(t["name"], t["version"]) for t in s["tools"]] == [("trivy", "0.76.2")]
    # Changed with 0.4.0. The old test accepted an RFC 9557 suffix such as [Europe/Paris] anywhere. CycloneDX
    # declares metadata.timestamp as `format: date-time` (RFC 3339), which has no such suffix, so the value is
    # judged by the form its own format requires. An RFC 3339 value is also a valid RFC 9557 value.
    assert conformance.timestamp_problem("2026-11-16T10:00:00+01:00", "CycloneDX") is None
    assert conformance.timestamp_problem("2026-11-16T10:00:00+01:00[Europe/Paris]", "CycloneDX")


def test_tool_without_version_is_reported_by_name(tmp_path):
    doc = cdx()
    doc["metadata"]["tools"] = {"components": [{"name": "git"}, {"name": "cdxgen", "version": "13.8.0"}]}
    r = row(conformance.check_profile(load(write(tmp_path, "s.json", doc)), "cisa-2026"), "tool_version")
    assert r["result"] == "missing" and r["detail"] == "no version for: git"


def test_spdx_noassertion_is_unspecified_and_two_fields_are_not_expressible(tmp_path):
    s = load(write(tmp_path, "s.spdx.json", spdx()))
    assert s["format"] == "SPDX" and [(t["name"], t["version"]) for t in s["tools"]] == [("syft", "1.57.1")] and len(s["components"]) == 1
    p = conformance.check_profile(s, "cisa-2026")
    for f in ("author_signature", "sbom_version"):
        assert row(p, f)["result"] == "not expressible"
    # There is no creator comment, and no originator: the unasserted supplier says nothing about the producer.
    assert row(p, "generation_context")["result"] == "missing" and row(p, "producer")["result"] == "missing"
    assert row(p, "license")["result"] == "unspecified"
    assert row(conformance.check_profile(s, "ntia-2021"), "supplier")["result"] == "unspecified"
    assert row(p, "hash_value")["result"] == "present" and row(p, "dependency_relationship")["result"] == "present"
    assert row(p, "name")["where"] == "packages[].name"
    assert conformance.check_consistency(s) == []          # file elements are valid relationship targets


def test_empty_sbom_has_no_components_to_check(tmp_path):
    # 0.5.12: empty means neither a described component nor a listed one. With metadata.component kept,
    # the document holds one component and its fields are judged (tests/test_root_only.py).
    doc = cdx(components=[], dependencies=[])
    del doc["metadata"]["component"]
    s = load(write(tmp_path, "s.json", doc))
    p = conformance.check_profile(s, "ntia-2021")
    assert row(p, "name")["result"] == "no components"
    assert len(p["summary"]["no_components"]) == 5 and p["summary"]["present"] == 2 and p["summary"]["missing"] == []


def test_each_standard_is_checked_against_its_own_fields_only(tmp_path):
    s = load(write(tmp_path, "s.json", cdx()))
    ntia, cisa = (conformance.check_profile(s, p) for p in ("ntia-2021", "cisa-2026"))
    assert [r["minimum"] for r in ntia["rows"]] == [1] * 7
    # NTIA's four recommended data fields: named by the standard, not minimum elements
    assert [(r["label"], r["minimum"]) for r in ntia["other_fields"]] == [
        ("Hash of the Component", 0), ("Lifecycle Phase", 0), ("Other Component Relationships", 0),
        ("License Information", 0)]
    assert len(cisa["rows"]) == 17 and cisa["other_fields"] == []
    ntia_labels = {r["label"] for r in ntia["rows"] + ntia["other_fields"]}
    assert not ntia_labels & {"SBOM Author Signature", "SBOM Tool Name", "SBOM Tool Version", "SBOM Version",
                              "SBOM Data Format Name", "SBOM Data Format Version"}
    extra = {r["field"]: r for r in ntia["other_fields"]}
    assert extra["license"]["result"] == "partial"
    # fields that are not minimum elements never count against the standard
    assert ntia["summary"]["required"] == 7 and "License Information" not in ntia["summary"]["partial"]


def test_other_component_relationships_are_read_from_both_formats(tmp_path):
    d = cdx()
    d["components"][0]["pedigree"] = {"ancestors": [{"type": "library", "name": "upstream", "version": "1"}]}
    s = load(write(tmp_path, "c.json", d))
    row = {r["field"]: r for r in conformance.check_profile(s, "ntia-2021")["other_fields"]}["other_relationships"]
    assert row["pass"] == 1 and row["result"] in ("partial", "present")
    sp = spdx()
    a = sp["packages"][-1]["SPDXID"]
    sp["relationships"].append({"spdxElementId": a, "relationshipType": "VARIANT_OF", "relatedSpdxElement": "NOASSERTION"})
    s = load(write(tmp_path, "p.json", sp))
    row = {r["field"]: r for r in conformance.check_profile(s, "ntia-2021")["other_fields"]}["other_relationships"]
    assert row["pass"] == 1 and "VARIANT_OF" in row["where"]


def test_unsupported_input_is_rejected(tmp_path):
    with pytest.raises(SbomError):
        load(write(tmp_path, "x.json", {"hello": "world"}))


def test_consistency_checks(tmp_path):
    doc = cdx()
    doc["components"][0]["hashes"][0]["content"] = "abc123"                      # wrong length for SHA-256
    doc["components"][1]["purl"] = "pkg:pypi/requests@2.31.0"                     # disagrees with version
    doc["components"].append({"bom-ref": "c", "type": "library", "name": "libssl-dev", "version": "3.0",
                              "purl": "pkg:deb/ubuntu/libssl-dev@3.0"})           # host package in a source SBOM
    doc["dependencies"].append({"ref": "a", "dependsOn": ["ghost"]})              # dangling reference
    doc["metadata"]["authors"] = [{"name": "OWASP Foundation"}]
    doc["metadata"]["tools"] = {"components": [{"name": "cdxgen", "version": "12.8.6"}]}
    rules = {i["rule"]: i for i in conformance.check_consistency(load(write(tmp_path, "s.json", doc)))}
    assert {"C-HASH-LENGTH", "C-PURL-VERSION", "C-DANGLING-DEP", "Q-HOST-PACKAGE", "Q-DEFAULT-AUTHOR"} <= set(rules)
    assert rules["C-DANGLING-DEP"]["kind"] == "error" and rules["Q-HOST-PACKAGE"]["kind"] == "suspicious"
    assert conformance.check_consistency(load(write(tmp_path, "ok.json", cdx()))) == []
    anchore = cdx()
    anchore["metadata"]["authors"] = [{"name": "Anchore, Inc"}]
    assert [i["rule"] for i in conformance.check_consistency(load(write(tmp_path, "a.json", anchore)))] == ["Q-DEFAULT-AUTHOR"]


# ---------------------------------------------------------------- pipeline 2: SBOM input
def test_sbom_input_is_checked_directly_and_report_lists_every_required_field(tmp_path, capsys):
    out = str(tmp_path / "out")
    assert cli.main(["check", write(tmp_path, "sbom.json", cdx()), "--out-dir", out, "--quiet",
                     "--fail-on", "error"]) == 0
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    assert res["run"]["pipeline"] == "check-only" and res["run"]["generator"] is None
    assert [p["profile"] for p in res["conformance"]] == ["ntia-2021", "cisa-2026"]     # both by default
    md = open(os.path.join(out, "report.md"), encoding="utf8").read()
    assert "## 2. NTIA 2021\n" in md and "## 3. CISA 2026\n" in md
    assert md.count("| # | Field | Rule | Minimum element | Read from | Result | Detail |") == 2
    ntia = md[md.index("## 2. NTIA 2021"):md.index("## 3. CISA 2026")]
    cisa = md[md.index("## 3. CISA 2026"):md.index("## 4. Format Issues")]
    assert ntia.count("\n| ") - 1 == 11 and cisa.count("\n| ") - 1 == 17          # each lists its own fields only
    assert ("| Supplier Name | NTIA-SUPPLIER-NAME | 1 |" in ntia and "| License Information | NTIA-REC-LICENSE | 0 |" in ntia
            and "| Hash of the Component | NTIA-REC-HASH | 0 |" in ntia)
    assert "SBOM Author Signature" not in ntia and "SBOM Tool Name" not in ntia and "Component License" not in ntia
    assert "| Component License | CISA-LICENSE | 1 |" in cisa and " | 0 | " not in cisa
    for gone in ("Pipeline", "Generation stage", "Level", "All fields found", "side by side",
                 "What this report does not claim", "Required fields"):
        assert gone not in md, gone
    assert md.rstrip().endswith("with its JSON Pointer into the SBOM.")        # 0.5.7: no closing paragraph after it
    assert "inventory" not in res and "comparison" not in res
    assert not os.path.exists(os.path.join(out, "generator.log"))
    capsys.readouterr()


def test_single_profile_and_exit_codes(tmp_path, capsys):
    sbom, out = write(tmp_path, "sbom.json", cdx()), str(tmp_path / "out")
    assert cli.main(["check", sbom, "--out-dir", out, "--quiet", "--profile", "ntia-2021", "--fail-on", "error"]) == 0
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    assert [p["profile"] for p in res["conformance"]] == ["ntia-2021"]
    assert cli.main(["check", sbom, "--out-dir", out, "--quiet"]) == 1               # the default: warning
    assert cli.main(["check", sbom, "--out-dir", out, "--quiet", "--fail-on", "warning"]) == 1
    assert cli.main(["check", sbom, "--out-dir", out, "--quiet", "--fail-on", "never"]) == 0
    assert cli.main(["check", write(tmp_path, "bad.json", {"x": 1}), "--out-dir", out]) == 2
    assert cli.main(["check", str(tmp_path / "missing.json"), "--out-dir", out]) == 2
    (tmp_path / "app.exe").write_text("x")
    assert cli.main(["check", str(tmp_path / "app.exe"), "--out-dir", out]) == 2
    f = [{"level": "warning"}, {"level": "note"}]
    assert report.exit_code(f, "error") == 0 and report.exit_code(f, "note") == 1
    capsys.readouterr()


# ---------------------------------------------------------------- pipeline 1: software input
def software_zip(tmp_path):
    z = tmp_path / "app.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("app/CMakeLists.txt", "project(p)\nFetchContent_Declare(fmt GIT_REPOSITORY https://x/fmt)\n")
        zf.writestr("app/west.yml", "manifest:\n  projects: []\n")
        zf.writestr("app/requirements.txt", "requests\n")
    return str(z)


def test_software_input_runs_the_chosen_generator_then_checks(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    out = str(tmp_path / "out")
    rc = cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "1.57.1", "--format", "spdx",
                   "--out-dir", out, "--quiet", "--fail-on", "error"])
    assert rc == 0
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    g = res["run"]["generator"]
    assert res["run"]["pipeline"] == "generate-and-check" and res["run"]["input_kind"] == "archive"
    assert (g["tool"], g["version"], g["format"]) == ("syft", "1.57.1", "spdx")
    assert any(c.startswith("spdx-json=") for c in g["command"]) and "dir:<source>" in g["command"]
    assert os.path.isfile(os.path.join(out, "sbom.syft-1.57.1.spdx.json"))
    assert os.path.isfile(os.path.join(out, "generator.log")) and res["run"]["stage"] == "pre-build"
    md = open(os.path.join(out, "report.md"), encoding="utf8").read()
    assert "Generator chosen | syft 1.57.1" in md and "Format chosen | spdx" in md
    rc = cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx", "--out-dir", out, "--quiet",
                   "--fail-on", "error"])
    assert rc == 0 and os.path.isfile(os.path.join(out, "sbom.syft-1.57.1.cdx.json"))
    capsys.readouterr()


def test_software_input_needs_tool_and_format_and_reports_generator_failures(tmp_path, monkeypatch, capsys):
    out = str(tmp_path / "out")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))            # not a terminal: no questions are asked
    assert cli.main(["check", software_zip(tmp_path), "--out-dir", out]) == 2
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--out-dir", out]) == 2
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1"))
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "2.0.0", "--format", "spdx",
                     "--out-dir", out]) == 2                                             # wrong version
    monkeypatch.setenv("SBOMCHECK_CDXGEN_BIN", fake_generator(tmp_path, "cdxgen", "13.8.0"))
    assert cli.main(["check", software_zip(tmp_path), "--tool", "cdxgen", "--format", "spdx", "--out-dir", out]) == 2
    monkeypatch.setenv("SBOMCHECK_TRIVY_BIN", fake_generator(tmp_path, "trivy", "0.76.2", fail=True))
    assert cli.main(["check", software_zip(tmp_path), "--tool", "trivy", "--format", "spdx", "--out-dir", out]) == 2
    err = capsys.readouterr().err
    assert "needs --tool" in err and "needs --format" in err and "SPDX 3" in err and "failed (exit 3)" in err


def test_directory_input_and_trivy_output_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_TRIVY_BIN", fake_generator(tmp_path, "trivy", "0.76.2"))
    src = tmp_path / "src"
    make(src, {"CMakeLists.txt": "project(p)\n"})
    out = str(tmp_path / "out")
    assert cli.main(["check", str(src), "--tool", "trivy", "--format", "cyclonedx", "--out-dir", out, "--quiet",
                     "--fail-on", "error"]) == 0
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8"))
    assert res["run"]["input_kind"] == "directory" and res["run"]["generator"]["version"] == "0.76.2"
    capsys.readouterr()


# ---------------------------------------------------------------- dependency mechanisms and generator documentation
def test_table_has_a_row_for_every_catalog_mechanism():
    t = SupportTable()
    ids = [m.id for m in CATALOG]
    for tool, versions in t.tools().items():
        for v in versions:
            assert [m["id"] for m in t.data["tools"][tool]["versions"][v]["mechanisms"]] == ids, (tool, v)


@pytest.mark.parametrize("tool,version,mech,expected", [
    ("syft", "1.57.1", "conan_lock", "yes"), ("syft", "1.57.1", "vcpkg_manifest", "yes"),
    ("syft", "1.57.1", "cmake_fetchcontent", "not-declared"), ("syft", "1.57.1", "git_submodule", "not-declared"),
    ("syft", "1.57.1", "npm_package_json", "not-in-dir-scan"),
    ("trivy", "0.76.2", "conan_lock", "yes"), ("trivy", "0.76.2", "conanfile_txt", "not-declared"),
    ("trivy", "0.76.2", "vcpkg_manifest", "not-declared"),
    ("cdxgen", "12.8.6", "cmake_fetchcontent", "not-declared"), ("cdxgen", "12.8.6", "git_submodule", "not-declared"),
    ("cdxgen", "13.0.0", "cmake_fetchcontent", "needs-build"), ("cdxgen", "13.0.0", "git_submodule", "yes"),
    ("cdxgen", "13.8.0", "cmake_fetchcontent", "yes"), ("cdxgen", "13.8.0", "cmake_externalproject", "yes"),
    ("cdxgen", "13.8.0", "conanfile_py", "no"), ("cdxgen", "13.8.0", "vendored_dir", "partial"),
    ("cdxgen", "13.8.0", "zephyr_west", "not-declared"), ("cdxgen", "13.8.0", "yocto_recipe", "not-declared"),
])
def test_declared_support_matches_the_docs(tool, version, mech, expected):
    assert SupportTable().lookup(tool, version, mech)["declared"] == expected


def test_unknown_version_falls_back_to_the_closest_lower_one():
    t = SupportTable()
    r = t.lookup("cdxgen", "13.5.0", "cmake_fetchcontent")
    assert (r["docs_version"], r["exact_version"], r["declared"]) == ("13.4.0", False, "yes")
    assert t.lookup("nosuchtool", "1.0", "conan_lock")["declared"] == "unknown-tool"
    assert parse_tool_spec("Syft@v1.57.1") == ("syft", "1.57.1") and parse_tool_spec("trivy") == ("trivy", None)


def test_every_declaration_cites_a_source():
    t = SupportTable()
    for tool, versions in t.tools().items():
        for v in versions:
            for m in t.data["tools"][tool]["versions"][v]["mechanisms"]:
                if m["declared"] != "not-declared":
                    assert m["basis"], (tool, v, m["id"])
                assert "REVIEW NEEDED" not in m["note"], (tool, v, m["id"])


# Changed with 0.5.4. Up to 0.5.3 the comparison ran only with --coverage. It now runs whenever the source
# tree is at hand; --coverage is still accepted and --no-coverage turns the comparison off.
PY_COMPONENT = [{"bom-ref": "b", "type": "library", "name": "requests", "version": "2.32.0",
                 "purl": "pkg:pypi/requests@2.32.0"}]


def _run(args, out):
    rc = cli.main(args + ["--out-dir", out, "--quiet"] + ([] if "--fail-on" in args else ["--fail-on", "error"]))
    res = json.load(open(os.path.join(out, "report.json"), encoding="utf8")) if rc in (0, 1) else None
    md = open(os.path.join(out, "report.md"), encoding="utf8").read() if rc in (0, 1) else ""
    return rc, res, md


def _unpacked(tmp_path):
    root = tmp_path / "tree"
    with zipfile.ZipFile(software_zip(tmp_path)) as zf:
        zf.extractall(root)
    return str(root / "app")


@pytest.mark.parametrize("kind", ["archive", "directory"])
@pytest.mark.parametrize("flag", [[]])
def test_software_input_is_compared_with_the_generator_docs_by_default(tmp_path, monkeypatch, capsys, kind, flag):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1",
                                                            sbom=cdx(components=PY_COMPONENT, dependencies=[])))
    source = software_zip(tmp_path) if kind == "archive" else _unpacked(tmp_path)
    out = str(tmp_path / "out")
    rc, res, md = _run(["check", source, "--tool", "syft", "--format", "cyclonedx"] + flag, out)
    assert rc == 0 and res["run"]["config"]["coverage"] is True
    cov = res["coverage"]
    assert (cov["status"], cov["tool"], cov["version"]) == ("evaluated", "syft", "1.57.1")
    assert cov["docs"]["version"] == "1.57.1" and cov["docs"]["exact_version"] and cov["docs"]["tag"] == "v1.57.1"
    assert len(cov["docs"]["commit"]) == 40 and cov["docs"]["repository"] == "anchore/syft"
    rows = {r["mechanism"]: r for r in cov["rows"]}
    assert {m: r["declared"] for m, r in rows.items()} == {
        "cmake_fetchcontent": "not-declared", "zephyr_west": "not-declared", "python_requirements": "yes"}
    assert rows["cmake_fetchcontent"]["locations"][0]["path"] == "CMakeLists.txt"
    assert rows["cmake_fetchcontent"]["locations"][0]["line"] == 2          # the line of FetchContent_Declare
    assert rows["zephyr_west"]["locations"][0] ["path"] == "west.yml"
    assert cov["summary"] == {"mechanisms": 3, "declared": 1, "partial": 0, "gap": 2, "unknown": 0}
    gaps = {f["mechanism"] for f in res["findings"] if f["rule"] == "SBC001"}
    assert gaps == {"cmake_fetchcontent", "zephyr_west"} and any(f["rule"] == "SBC005" for f in res["findings"])
    sarif = json.load(open(os.path.join(out, "report.sarif"), encoding="utf8"))
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(res["findings"])
    # the report: mechanisms, evidence with line, the generator, the documentation version, what it declares
    section = md[md.index("Dependency mechanisms of the project and the generator's documentation"):md.index("Findings\n")]
    assert "- Generator: syft 1.57.1" in section
    assert "- Documentation read: syft 1.57.1 (anchore/syft, tag v1.57.1, commit " in section
    assert "| CMake FetchContent | `CMakeLists.txt:2` | 1 | `not-declared` |" in section
    assert "`west.yml`" in section and "`requirements.txt`" in section and "| `yes` |" in section
    assert "not part of the NTIA / CISA minimum-element results" in section
    assert "`not-declared`: the documentation of that version does not mention it." in section
    capsys.readouterr()


def test_no_coverage_turns_the_comparison_off_and_leaves_the_minimum_elements_alone(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, "syft", "1.57.1",
                                                            sbom=cdx(components=PY_COMPONENT, dependencies=[])))
    base = ["check", software_zip(tmp_path), "--tool", "syft", "--format", "cyclonedx"]
    rc, on, _ = _run(base, str(tmp_path / "on"))
    rc2, off, md = _run(base + ["--no-coverage"], str(tmp_path / "off"))
    assert rc == rc2 == 0 and off["run"]["config"]["coverage"] is False
    assert off["coverage"]["status"] == "off" and off["coverage"]["rows"] == [] and "composition" not in off
    assert "Not run: turned off with `--no-coverage`." in md
    assert not any(f["rule"] in ("SBC001", "SBC002", "SBC003", "SBC004", "SBC005", "SBC030") for f in off["findings"])
    # The comparison adds its own findings and changes nothing else: the same minimum-element results either way.
    strip = lambda r: json.dumps([{k: v for k, v in p.items()} for p in r["conformance"]], sort_keys=True)
    assert strip(on) == strip(off) and on["format"] == off["format"] and on["consistency"] == off["consistency"]
    own = ("SBC001", "SBC002", "SBC003", "SBC004", "SBC005", "SBC030")
    assert [f["message"] for f in on["findings"] if f["rule"] not in own] == [f["message"] for f in off["findings"]]
    with pytest.raises(SystemExit) as e:                       # the two switches exclude each other
        cli.main(base + ["--coverage", "--no-coverage"])
    assert e.value.code == 2
    capsys.readouterr()


def test_an_sbom_without_its_source_is_checked_and_the_comparison_reported_as_not_evaluated(tmp_path, capsys):
    sbom = write(tmp_path, "s.cdx.json", cdx())
    rc, res, md = _run(["check", sbom], str(tmp_path / "out"))
    assert rc == 0 and len(res["conformance"]) == 2
    cov = res["coverage"]
    assert cov["status"] == "not_evaluated" and "no source tree was given" in cov["reason"] and cov["rows"] == []
    assert "Not evaluated: no source tree was given" in md and "`--source DIR`" in md
    rc, alone, _ = _run(["check", sbom, "--no-coverage"], str(tmp_path / "off"))
    assert [f["message"] for f in alone["findings"]] == [f["message"] for f in res["findings"]]
    assert alone["conformance"] == res["conformance"]
    capsys.readouterr()


def test_an_sbom_with_its_source_is_compared_without_asking(tmp_path, capsys):
    sbom = write(tmp_path, "s.cdx.json", cdx(components=PY_COMPONENT, dependencies=[]))     # names syft 1.57.1
    rc, res, md = _run(["check", sbom, "--source", _unpacked(tmp_path)], str(tmp_path / "out"))
    assert rc == 0 and res["run"]["pipeline"] == "check-only" and res["run"]["generator"] is None
    cov = res["coverage"]
    assert (cov["status"], cov["tool"], cov["version"], cov["docs"]["version"]) == ("evaluated", "syft", "1.57.1", "1.57.1")
    assert {r["mechanism"] for r in cov["rows"]} == {"cmake_fetchcontent", "zephyr_west", "python_requirements"}
    assert "- Generator: syft 1.57.1" in md and "| CMake FetchContent | `CMakeLists.txt:2` |" in md
    # a version the table has no data for: the report names the documentation that was read instead
    doc = cdx(components=PY_COMPONENT, dependencies=[])
    doc["metadata"]["tools"]["components"][0]["version"] = "1.57.9"
    rc, res, md = _run(["check", write(tmp_path, "t.cdx.json", doc), "--source", _unpacked(tmp_path)],
                       str(tmp_path / "out2"))
    assert res["coverage"]["docs"]["exact_version"] is False and res["coverage"]["docs"]["version"] == "1.57.1"
    assert "The support table has no data for syft 1.57.9; the documentation of syft 1.57.1 was read instead" in md
    assert cli.main(["check", sbom, "--source", str(tmp_path / "nowhere"), "--out-dir", str(tmp_path / "bad"),
                     "--quiet"]) == 2
    capsys.readouterr()


@pytest.mark.parametrize("tools, generator, why", [
    ({"components": [{"type": "application", "name": "examplegen", "version": "2.4.0"}]}, "examplegen 2.4.0",
     "the support table holds no documentation data for examplegen; it covers cdxgen, ort, scancodeio, syft, trivy"),
    ({"components": [{"type": "application", "name": "othergen", "version": "99.0.0"}]}, "othergen 99.0.0",
     "the support table holds no documentation data for othergen; it covers cdxgen, ort, scancodeio, syft, trivy"),
    (None, "not named in the SBOM", "the SBOM names no generator, so there is no documentation to compare with"),
])
def test_a_generator_the_support_table_does_not_cover_is_reported_with_the_reason(tmp_path, capsys, tools, generator, why):
    doc = cdx(components=PY_COMPONENT, dependencies=[])
    if tools is None:
        del doc["metadata"]["tools"]
    else:
        doc["metadata"]["tools"] = tools
    rc, res, md = _run(["check", write(tmp_path, "s.cdx.json", doc), "--source", _unpacked(tmp_path)],
                       str(tmp_path / "out"))
    cov = res["coverage"]
    assert rc == 0 and cov["status"] == "not_compared" and why in cov["reason"] and cov["docs"] is None
    # the mechanisms are still listed with their evidence; nothing is said about the generator
    assert {r["mechanism"]: r["declared"] for r in cov["rows"]} == {
        "cmake_fetchcontent": "unknown-tool", "zephyr_west": "unknown-tool", "python_requirements": "unknown-tool"}
    assert not any(f["rule"] in ("SBC001", "SBC002", "SBC004") for f in res["findings"])
    assert f"- Generator: {generator}" in md and f"- Documentation read: none. Not compared: {why}" in md
    assert "| CMake FetchContent | `CMakeLists.txt:2` | 1 | `unknown-tool` |" in md
    capsys.readouterr()


def test_coverage_depends_on_tool_and_version(tmp_path):
    root = tmp_path / "repo"
    make(root, {"CMakeLists.txt": "project(p)\nFetchContent_Declare(fmt GIT_REPOSITORY https://x/fmt)\n",
                "west.yml": "manifest:\n  projects: []\n"})
    dets = detect_rules.detect(str(root))
    t = SupportTable()
    v = lambda tool, ver: {r["mechanism"]: r["verdict"] for r in coverage.coverage(dets, t, tool, ver)["rows"]}
    assert v("syft", "1.57.1")["cmake_fetchcontent"] == "gap" and v("cdxgen", "12.8.6")["cmake_fetchcontent"] == "gap"
    assert v("cdxgen", "13.8.0")["cmake_fetchcontent"] == "declared" and v("cdxgen", "13.8.0")["zephyr_west"] == "gap"
