"""The versions of each generator that `sbomcheck tools` offers (added with 0.5.8).

data/generator_versions.yaml holds the versions sbomcheck was run with. The table is information for the
user: it does not decide which version a run may use.
"""
import json
import re

import pytest

from sbomcheck import cli, generators
from sbomcheck.generators import GENERATORS, TOOLS
from sbomcheck.sbom_load import SUPPORTED

from test_sbom_and_scan import fake_generator, software_zip


def _key(version):
    return tuple(int(p) for p in version.split("."))


@pytest.mark.parametrize("tool", TOOLS)
def test_every_generator_offers_several_versions_newest_first_and_the_newest_is_the_default(tool):
    versions = generators.known_versions(tool)
    assert len(versions) >= 3, "more than the newest version is offered"
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in versions)
    assert versions == sorted(set(versions), key=_key, reverse=True)
    assert GENERATORS[tool]["default"] == versions[0] == generators.default_version(tool)
    assert "pinned" not in GENERATORS[tool]                      # one definition of the default, not two
    assert [v["version"] for v in GENERATORS[tool]["versions"]] == versions


@pytest.mark.parametrize("tool", TOOLS)
def test_each_version_says_what_it_wrote_in_the_formats_the_checker_reads(tool):
    readable = [f for f, e in GENERATORS[tool]["formats"].items() if e["checker"]]
    for v in GENERATORS[tool]["versions"]:
        assert sorted(k for k in v if k != "version") == sorted(readable)      # cdxgen: no SPDX column
        for fmt in readable:
            family, number = v[fmt].split()
            assert family == {"cyclonedx": "CycloneDX", "spdx": "SPDX"}[fmt] and number in SUPPORTED[family]
        if v["version"] == GENERATORS[tool]["default"]:                        # agrees with the capability table
            assert all(GENERATORS[tool]["formats"][f]["emits"] == v[f] + " JSON" for f in readable)


def test_the_tools_command_lists_the_versions_of_all_five_generators(capsys):
    assert cli.main(["tools"]) == 0
    out = capsys.readouterr().out
    first = out[out.index("generator   default   downloaded versions\n"):out.index("generator   supported versions\n")]
    second = out[out.index("generator   supported versions\n"):out.index("generator   format ")]
    defaults = {ln.split()[0]: ln.split()[1] for ln in first.splitlines()[1:] if ln.strip()}
    rows = dict(ln.split(None, 1) for ln in second.splitlines()[1:] if ln.strip())
    assert set(rows) == set(defaults) == set(TOOLS)
    for tool in TOOLS:                          # the two tables together are the 43 versions, none twice
        assert [defaults[tool]] + rows[tool].split(", ") == generators.known_versions(tool)
    assert sum(1 + len(r.split(", ")) for r in rows.values()) == 43
    assert "on PATH" not in out and "pinned" not in out and "prepared" not in out


def test_the_json_and_markdown_forms_carry_the_versions_too(capsys):
    assert cli.main(["tools", "--json"]) == 0
    table = json.loads(capsys.readouterr().out)["generators"]
    for tool in TOOLS:
        assert [v["version"] for v in table[tool]["versions"]] == generators.known_versions(tool)
    assert table["syft"]["versions"][0].keys() == {"version", "cyclonedx", "spdx"}
    md = cli.tools_markdown()
    assert "## Versions" in md and "| Generator | Version | CycloneDX written | SPDX written |" in md
    for tool in TOOLS:
        default = GENERATORS[tool]["default"]
        assert f"| `{tool}` | {default} (default) | " in md
        assert md.count(f"| `{tool}` | ") >= len(generators.known_versions(tool))


def test_a_version_that_is_not_in_the_table_can_still_be_used(tmp_path, monkeypatch, capsys):
    assert "9.9.9" not in generators.known_versions("syft")
    monkeypatch.setenv("SBOMCHECK_SYFT_BIN", fake_generator(tmp_path, version="9.9.9"))
    out = str(tmp_path / "out")
    assert cli.main(["check", software_zip(tmp_path), "--tool", "syft", "--version", "9.9.9",
                     "--format", "cyclonedx", "--out-dir", out, "--quiet", "--fail-on", "error"]) == 0
    capsys.readouterr()
    assert json.load(open(out + "/report.json", encoding="utf8"))["run"]["generator"]["version"] == "9.9.9"
