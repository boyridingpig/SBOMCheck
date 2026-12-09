"""Regressions found during the local Linux deployment review."""
import json
import os

import pytest

from sbomcheck import cli, generators
from test_sbom_and_scan import cdx


@pytest.mark.parametrize("filename", ["report.json", "status.json"])
@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("alias", ["direct", "input-symlink", "output-hardlink"])
def test_output_collision_never_changes_input_or_prior_results(tmp_path, capsys, filename, valid, alias):
    out = tmp_path / "results"
    out.mkdir()
    data = json.dumps(cdx()).encode() if valid else b"{ invalid SBOM"
    target = out / filename
    target.write_bytes(data)
    source = target
    if alias == "input-symlink":
        source = tmp_path / "input.json"
        source.symlink_to(target)
    elif alias == "output-hardlink":
        source = tmp_path / "input.json"
        os.link(target, source)
    previous = out / "report.md"
    previous.write_text("previous run must survive a rejected output path")
    before = {p.name: p.read_bytes() for p in out.iterdir()}

    assert cli.main(["check", str(source), "--out-dir", str(out), "--quiet"]) == 2
    assert source.read_bytes() == data
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before
    assert "would overwrite input" in capsys.readouterr().err


@pytest.mark.parametrize("allow_download", [False, True])
@pytest.mark.parametrize("cached_state", ["matching", "wrong-version", "broken", "failed-version-command"])
def test_cached_generator_must_report_the_requested_version(tmp_path, monkeypatch, allow_download, cached_state):
    monkeypatch.delenv("SBOMCHECK_SYFT_BIN", raising=False)
    monkeypatch.setenv("SBOMCHECK_TOOLS_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    binary = tmp_path / "cache" / "syft" / "1.57.1" / "syft"
    binary.parent.mkdir(parents=True)
    if cached_state == "broken":
        binary.write_bytes(b"not an executable")
    else:
        version = "1.50.0" if cached_state == "wrong-version" else "1.57.1"
        code = 1 if cached_state == "failed-version-command" else 0
        binary.write_text(f"#!/bin/sh\necho 'syft {version}'\nexit {code}\n")
    binary.chmod(0o755)

    def unexpected_download(*args, **kwargs):
        pytest.fail("A bad cache must be rejected before any download or scan.")

    monkeypatch.setattr(generators, "_download_release", unexpected_download)
    if cached_state == "matching":
        resolved = generators.resolve("syft", "1.57.1", allow_download=allow_download)
        assert resolved["version"] == "1.57.1" and resolved["source"] == "cache"
    else:
        with pytest.raises(generators.GeneratorError, match="cached syft.*expected 1.57.1"):
            generators.resolve("syft", "1.57.1", allow_download=allow_download)
