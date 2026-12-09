"""Failure handling for one-command tool preparation; real downloads are smoke-tested separately."""
import pytest

from sbomcheck import generators
from sbomcheck.tools import bootstrap


def test_node_checksum_failure_never_installs_a_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(bootstrap.platform, "system", lambda: "Linux")
    monkeypatch.setattr(bootstrap.platform, "machine", lambda: "x86_64")
    name = f"node-v{bootstrap.NODE_VERSION}-linux-x64.tar.xz"
    monkeypatch.setattr(generators, "_fetch", lambda url: (
        f"{'0' * 64}  {name}\n".encode() if url.endswith("SHASUMS256.txt") else b"corrupt archive"))
    with pytest.raises(generators.GeneratorError, match="checksum mismatch"):
        bootstrap.ensure_node(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_existing_runtime_with_wrong_version_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(bootstrap.platform, "system", lambda: "Linux")
    monkeypatch.setattr(bootstrap.platform, "machine", lambda: "x86_64")
    target = tmp_path / "node" / f"{bootstrap.NODE_VERSION}-linux-x64"
    target.mkdir(parents=True)
    monkeypatch.setattr(generators, "installed_version", lambda binary: "10.19.0")
    with pytest.raises(generators.GeneratorError, match="does not report"):
        bootstrap.ensure_node(tmp_path)


def test_the_node_runtime_is_only_looked_up_not_fetched_when_asked_so(tmp_path, monkeypatch):
    monkeypatch.setattr(bootstrap.platform, "system", lambda: "Linux")
    monkeypatch.setattr(bootstrap.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(generators, "_fetch", lambda url: pytest.fail("nothing is downloaded with fetch=False"))
    assert bootstrap.ensure_node(tmp_path, fetch=False) is None and list(tmp_path.iterdir()) == []
    monkeypatch.setattr(bootstrap.platform, "system", lambda: "Darwin")     # not fetched for this platform
    assert bootstrap.ensure_node(tmp_path) is None


def test_a_failed_setup_stops_at_the_generator_that_failed(monkeypatch):
    seen = []
    monkeypatch.setattr(generators, "check_runtime", lambda tool, resolved: None)

    def resolve(tool, version):
        seen.append(tool)
        if tool == "trivy":
            raise generators.GeneratorError("test download failure")
        return {"binary": f"/managed/{tool}/{tool}", "version": version, "source": "cache"}

    monkeypatch.setattr(generators, "resolve", resolve)
    with pytest.raises(generators.GeneratorError, match="test download failure"):
        bootstrap.setup()
    assert seen == ["syft", "trivy"]
