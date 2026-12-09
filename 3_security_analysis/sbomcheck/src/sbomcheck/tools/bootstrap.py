"""Download generators ahead of time, with what they run on, for the Linux harness (`run.sh setup`).

syft and trivy are release binaries; cdxgen gets a private Node.js; ORT gets a private Java runtime and
python-inspector; ScanCode.io gets its own virtual environment. One call prepares all five, or the ones
named with --tools, each at its default version (generators.default_version: the newest version sbomcheck
was run with). --version prepares another version of exactly one generator.

Nothing here is needed before a check: `check` fetches the generator version it is to run, and this module
uses the same code to do it (generators.resolve).
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from sbomcheck import generators, intake

NODE_VERSION = "24.22.3"


def ensure_node(cache: Path, fetch: bool = True):
    """The directory of sbomcheck's own Node.js, fetched if it is not there yet. None where there is none:
    on a platform it is not fetched for, or, with fetch=False, when it was not fetched before."""
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine().lower())
    if platform.system() != "Linux" or arch is None:
        return None
    target = cache / "node" / f"{NODE_VERSION}-linux-{arch}"
    binary = target / "bin" / "node"
    if target.exists():
        if generators.installed_version(str(binary)) != NODE_VERSION:
            raise generators.GeneratorError(f"managed Node.js at {target} does not report {NODE_VERSION}")
        return target / "bin"
    if not fetch:
        return None

    name = f"node-v{NODE_VERSION}-linux-{arch}.tar.xz"
    base = f"https://nodejs.org/dist/v{NODE_VERSION}"
    print(f"Preparing Node.js {NODE_VERSION} in {target}", file=sys.stderr, flush=True)
    checksums = generators._fetch(f"{base}/SHASUMS256.txt").decode()
    expected = next((line.split()[0] for line in checksums.splitlines()
                     if len(line.split()) == 2 and line.split()[1].lstrip("*") == name), None)
    blob = generators._fetch(f"{base}/{name}")
    if not expected or hashlib.sha256(blob).hexdigest() != expected.lower():
        raise generators.GeneratorError(f"checksum mismatch for {name}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="node-setup-", dir=target.parent) as tmp:
        archive = Path(tmp) / name
        archive.write_bytes(blob)
        # Existing safe extraction rejects links and paths outside the empty destination.
        unpacked = Path(intake.extract(str(archive), str(Path(tmp) / "unpacked"))["root"])
        node = unpacked / "bin" / "node"
        if not node.is_file():
            raise generators.GeneratorError(f"{name} does not contain bin/node")
        node.chmod(0o755)
        # Recreate only the two expected npm launchers omitted by the safe extractor.
        for command, script in (("npm", "npm-cli.js"), ("npx", "npx-cli.js")):
            entry = unpacked / "lib" / "node_modules" / "npm" / "bin" / script
            if not entry.is_file():
                raise generators.GeneratorError(f"{name} does not contain npm/{script}")
            entry.chmod(0o755)
            (unpacked / "bin" / command).symlink_to(f"../lib/node_modules/npm/bin/{script}")
        if generators.installed_version(str(node)) != NODE_VERSION:
            raise generators.GeneratorError(f"downloaded Node.js does not run or report {NODE_VERSION}")
        unpacked.rename(target)
    return target / "bin"


def plan(wanted=None, version=None) -> dict:
    """Which version of which generator to prepare: {generator: version}.

    Without a version, the default version of every wanted generator (all five when none is named). With a
    version, that version of the one generator that is named. Raises before anything is downloaded when the
    request cannot be met: an unknown generator, or a version with no generator or with several.
    """
    if wanted is not None:
        unknown = [t for t in wanted if t not in generators.TOOLS]
        if unknown:
            raise generators.GeneratorError(f"unknown generator {', '.join(unknown)}; known: "
                                            f"{', '.join(generators.TOOLS)}")
        if len(set(wanted)) != len(wanted):
            raise generators.GeneratorError(f"a generator is named twice: {', '.join(wanted)}")
    if version is None:
        return {tool: generators.default_version(tool) for tool in (wanted or generators.TOOLS)}
    number = version.lstrip("v")
    if not generators.SEMVER.fullmatch(number):
        raise generators.GeneratorError(f"--version {version!r} is not a version such as 1.56.0")
    if not wanted or len(wanted) != 1:
        raise generators.GeneratorError("--version needs exactly one generator, for example "
                                        f"--tools syft --version {number}")
    return {wanted[0]: number}


def setup(wanted=None, version=None) -> dict:
    tools = {}
    for tool, number in plan(wanted, version).items():
        default = number == generators.default_version(tool)
        print(f"Preparing {tool} {number}{' (default version)' if default else ''} ...", flush=True)
        resolved = generators.resolve(tool, number)
        runtime = generators.check_runtime(tool, resolved)
        tools[tool] = {**resolved, "runtime": runtime}
        print(f"Ready: {tool} {resolved['version']}", flush=True)
    return {"tools": tools}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="run.sh setup", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tools", help="comma-separated generators to prepare (default: all of "
                                        + ", ".join(generators.TOOLS) + ")")
    parser.add_argument("--version", help="prepare this version instead of the default one; needs --tools with "
                                          "exactly one generator")
    args = parser.parse_args(argv)
    wanted = [t.strip() for t in args.tools.split(",") if t.strip()] if args.tools is not None else None
    try:
        if wanted is not None and not wanted:
            raise generators.GeneratorError("--tools needs a comma-separated list of generators")
        plan(wanted, args.version)                    # refuse a request that cannot be met before any download
        import fcntl
        cache = Path(generators.cache_dir())
        cache.mkdir(parents=True, exist_ok=True)
        with (cache / ".setup-all.lock").open("w") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            record = setup(wanted, args.version)
    except (generators.GeneratorError, OSError, subprocess.SubprocessError) as error:
        print(f"setup: {error}", file=sys.stderr)
        return 2
    if len(record["tools"]) > 1:
        print("All ready: " + ", ".join(f"{t} {r['version']}" for t, r in record["tools"].items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
