"""Run one SBOM generator, at the version and in the format the user asked for.

GENERATORS below is the capability table: for each generator the input kinds, how it analyses the
source, what it needs to run, and for each output format the exact format version it writes and
whether this checker reads that version. "The generator can write SPDX" and "the checker reads that
SPDX version" are two separate facts and are recorded separately.

All generators are run on source only: a directory or an unpacked archive. No image, firmware,
binary or running system is scanned. Syft, Trivy, cdxgen and ScanCode.io read manifests and
lockfiles and run no package manager. ORT's Analyzer is different by design: it queries the
project's package managers to resolve dependencies and may download package metadata; the table
says so.

Where the generator comes from, in order:
  1. SBOMCHECK_<TOOL>_BIN, an explicit path set by the operator
  2. a copy this tool prepared earlier (cache directory)
  3. the binary on PATH, when its version is the one requested (syft, trivy, cdxgen)
  4. a download of the requested version from the project's official release location, verified
     where a checksum is published

A requested version is never replaced by another one: if it cannot be found or fetched, the run stops.
An SBOM left behind by an earlier run is never read: the generator writes to a new file, which only
takes the final name after the generator has succeeded and the file parses as JSON.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import tarfile
import pathlib
import tempfile
import time
import urllib.error
import urllib.request

import yaml

from . import provision

# The capability table. `emits` is the format version observed in the output of the default version;
# `checker` says whether sbomcheck reads that version; `args` are the parameters that select it.
GENERATORS = {
    "syft": {
        "title": "Syft", "inputs": ("directory", "archive"),
        "analysis": "reads package manifests and lockfiles in the tree; runs no package manager",
        "runtime": "none (one binary)",
        "source": "GitHub release of anchore/syft, verified against the release checksum file",
        "formats": {"cyclonedx": {"emits": "CycloneDX 1.7 JSON", "checker": True, "args": "-o cyclonedx-json=<file>"},
                    "spdx": {"emits": "SPDX 2.3 JSON", "checker": True, "args": "-o spdx-json=<file>"}},
    },
    "trivy": {
        "title": "Trivy", "inputs": ("directory", "archive"),
        "analysis": "reads lockfiles in the tree (trivy fs --offline-scan); runs no package manager",
        "runtime": "none (one binary)",
        "source": "GitHub release of aquasecurity/trivy, verified against the release checksum file",
        "formats": {"cyclonedx": {"emits": "CycloneDX 1.7 JSON", "checker": True, "args": "--format cyclonedx"},
                    "spdx": {"emits": "SPDX 2.3 JSON", "checker": True, "args": "--format spdx-json"}},
    },
    "cdxgen": {
        "title": "cdxgen", "inputs": ("directory", "archive"),
        "analysis": "reads manifests, lockfiles and build files (--no-install-deps --lifecycle pre-build); "
                    "runs no package manager",
        "runtime": "Node.js in the range the cdxgen package declares (13.8.0: >=24); npm to install it",
        "source": "npm registry, installed with --ignore-scripts",
        "formats": {"cyclonedx": {"emits": "CycloneDX 1.7 JSON", "checker": True, "args": "-o <file>"},
                    "spdx": {"emits": "SPDX 3.0.1 JSON-LD", "checker": False,
                             "why": "cdxgen writes SPDX 3.0.1 only; this checker reads SPDX 2.3 and does not "
                                    "read SPDX 3.x as if it were 2.x"}},
    },
    "ort": {
        "title": "OSS Review Toolkit (ORT)", "inputs": ("directory", "archive"),
        "analysis": "ORT Analyzer, then ORT Reporter; no other ORT stage. The Analyzer queries the project's "
                    "package managers to resolve dependencies and may download package metadata and packages; "
                    "nothing is built, and setup.py files are not executed. The Reporter takes license texts "
                    "from ORT's bundled SPDX set only. ORT relates every project to the version-control "
                    "state of the analysed directory; a source without version control is analysed as a copy "
                    "with a placeholder Git context (a remote URL under sbomcheck.invalid, and as revision the "
                    "commit id the input archive records, if any), which the report states",
        "runtime": "Java 25 or newer (a Temurin 25 JRE is fetched); python-inspector for Python projects "
                   "(fetched); for other ecosystems the project's own package manager on PATH (go, npm, cargo, ...)",
        "source": "GitHub release of oss-review-toolkit/ort; the project publishes no checksum, so the default "
                  "version (and 99.0.0) is compared with a SHA-256 recorded in sbomcheck",
        "formats": {"cyclonedx": {"emits": "CycloneDX 1.6 JSON", "checker": True,
                                  "args": "report -f CycloneDX -O CycloneDX=output.file.formats=json"},
                    "spdx": {"emits": "SPDX 2.3 JSON", "checker": True,
                             "args": "report -f SpdxDocument -O SpdxDocument=output.file.formats=json "
                                     "-O SpdxDocument=spdxVersion=SPDX-2.3 (ORT's default is SPDX 2.2, which "
                                     "this checker does not read)"}},
    },
    "scancodeio": {
        "title": "ScanCode.io", "inputs": ("directory", "archive"),
        "analysis": "one-shot `run` command with the pipeline inspect_packages:StaticResolver (set "
                    "SBOMCHECK_SCANCODEIO_PIPELINE=scan_codebase for the full scan, which also scans every file "
                    "for licenses and takes much longer); reads manifests and lockfiles; runs no package manager",
        "runtime": "Python 3.12 to 3.14 for its own virtual environment (one on this machine, else fetched "
                   "with uv); about 1 GB of disk",
        "source": "PyPI package scancodeio, at the exact version",
        "formats": {"cyclonedx": {"emits": "CycloneDX 1.6 JSON", "checker": True, "args": "--format cyclonedx"},
                    "spdx": {"emits": "SPDX 2.3 JSON", "checker": True, "args": "--format spdx"}},
    },
}
TOOLS = tuple(GENERATORS)
FORMATS = ("cyclonedx", "spdx")

# The versions of each generator that sbomcheck was run with, newest first: data/generator_versions.yaml.
# They are what `sbomcheck tools` offers for --version, and the newest of them is the default version of the
# generator: the one `check` and `setup` use when --version is not given. That default is defined here and
# nowhere else. Another published version can still be asked for and is fetched the same way.
VERSIONS_FILE = os.path.join(os.path.dirname(__file__), "data", "generator_versions.yaml")


def _load_versions(path: str = VERSIONS_FILE) -> dict:
    with open(path, encoding="utf8") as fh:
        data = yaml.safe_load(fh)
    return {tool: [dict(v, version=str(v["version"])) for v in data["generators"].get(tool) or []]
            for tool in GENERATORS}


def _version_key(version: str) -> tuple:
    return tuple(int(p) for p in version.split("."))


for _tool, _versions in _load_versions().items():
    _versions.sort(key=lambda v: _version_key(v["version"]), reverse=True)
    GENERATORS[_tool]["default"] = _versions[0]["version"]
    GENERATORS[_tool]["versions"] = _versions


def default_version(tool: str) -> str:
    """The version used when none is asked for: the newest one sbomcheck was run with."""
    return GENERATORS[tool]["default"]



def known_versions(tool: str) -> list:
    """The versions of the generator sbomcheck was run with, newest first. The first is the default version."""
    return [v["version"] for v in GENERATORS[tool]["versions"]]


def downloaded_versions(tool: str) -> list:
    """The versions of the generator in sbomcheck's cache on this machine, newest first."""
    base = os.path.join(cache_dir(), tool)
    names = os.listdir(base) if os.path.isdir(base) else []
    found = [n for n in names if SEMVER.fullmatch(n) and os.path.exists(_cached_binary(tool, n))]
    return sorted(found, key=_version_key, reverse=True)

# Generators that are prepared in the cache and never looked up on PATH.
MANAGED = ("ort", "scancodeio")
SCANCODEIO_PIPELINES = ("inspect_packages:StaticResolver", "inspect_packages", "scan_codebase")
SEMVER = re.compile(r"\d+\.\d+\.\d+")


class GeneratorError(RuntimeError):
    pass


def cache_dir() -> str:
    return os.environ.get("SBOMCHECK_TOOLS_DIR") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"), "sbomcheck", "tools")


def installed_version(binary: str, tool: str | None = None, java_home: str | None = None) -> str | None:
    if tool == "ort":
        return provision.ort_version(binary, java_home)
    if tool == "scancodeio":
        return provision.scancodeio_version(binary)
    return _reported_version(binary)


def _reported_version(binary: str) -> str | None:
    """Version reported by a generator binary, or None when it cannot be run."""
    try:
        out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    for line in (out.stdout + "\n" + out.stderr).splitlines():
        if "node.js" in line.lower():        # cdxgen also prints its runtime's version
            continue
        m = SEMVER.search(line)
        if m:
            return m.group(0)
    return None


# ---------------------------------------------------------------- downloads
def _platform() -> tuple[str, str]:
    system, machine = platform.system().lower(), platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if system not in ("linux", "darwin") or not arch:
        raise GeneratorError(f"automatic download is not available for {system}/{machine}; install the generator "
                             "yourself and point SBOMCHECK_<TOOL>_BIN at it")
    return system, arch


def release_asset(tool: str, version: str) -> tuple[str, str, str]:
    """(archive URL, checksum-file URL, archive file name) for a syft or trivy release."""
    system, arch = _platform()
    if tool == "syft":
        name = f"syft_{version}_{system}_{arch}.tar.gz"
        base = f"https://github.com/anchore/syft/releases/download/v{version}"
        return f"{base}/{name}", f"{base}/syft_{version}_checksums.txt", name
    if tool == "trivy":
        plat = {("linux", "amd64"): "Linux-64bit", ("linux", "arm64"): "Linux-ARM64",
                ("darwin", "amd64"): "macOS-64bit", ("darwin", "arm64"): "macOS-ARM64"}[(system, arch)]
        name = f"trivy_{version}_{plat}.tar.gz"
        base = f"https://github.com/aquasecurity/trivy/releases/download/v{version}"
        return f"{base}/{name}", f"{base}/trivy_{version}_checksums.txt", name
    raise GeneratorError(f"no release archive for {tool}")


def _fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=300) as r:  # noqa: S310 - fixed https release URLs
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise GeneratorError(f"release not found (is the version right?): {url}") from e
        raise GeneratorError(f"download failed: {url}: {e}") from e
    except Exception as e:
        raise GeneratorError(f"download failed: {url}: {e}") from e


def _download_release(tool: str, version: str, target_dir: str) -> str:
    url, sums_url, name = release_asset(tool, version)
    blob = _fetch(url)
    expected = next((line.split()[0] for line in _fetch(sums_url).decode().splitlines()
                     if line.strip().endswith(name)), None)
    actual = hashlib.sha256(blob).hexdigest()
    if not expected or expected.lower() != actual:
        raise GeneratorError(f"checksum mismatch for {name}: expected {expected}, got {actual}")
    os.makedirs(target_dir, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
        tmp.write(blob)
    try:
        with tarfile.open(tmp.name) as tf:
            member = next((m for m in tf if m.isreg() and os.path.basename(m.name) == tool), None)
            if member is None:
                raise GeneratorError(f"{name} does not contain a {tool} binary")
            binary = os.path.join(target_dir, tool)
            with tf.extractfile(member) as src, open(binary, "wb") as out:
                shutil.copyfileobj(src, out)
    finally:
        os.unlink(tmp.name)
    os.chmod(binary, 0o755)
    return binary


def cdxgen_package(version: str) -> str:
    """cdxgen moved to a new npm package name with version 13."""
    return "@cdxgen/cdxgen" if int(version.split(".")[0]) >= 13 else "@cyclonedx/cdxgen"


def _install_cdxgen(version: str, target_dir: str) -> str:
    npm = shutil.which("npm")
    if not npm or not shutil.which("node"):
        raise GeneratorError("cdxgen runs on Node.js and is installed through npm; node and npm must be on PATH")
    os.makedirs(target_dir, exist_ok=True)
    cmd = [npm, "install", "--ignore-scripts", "--omit=optional", "--no-audit", "--no-fund",
           "--prefix", target_dir, f"{cdxgen_package(version)}@{version}"]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    binary = os.path.join(target_dir, "node_modules", ".bin", "cdxgen")
    if res.returncode != 0 or not os.path.exists(binary):
        raise GeneratorError(f"npm could not install cdxgen {version}: {res.stderr.strip()[-400:]}")
    return binary


def node_range_ok(version: str, rng: str) -> bool | None:
    """Does `version` satisfy an npm `engines.node` range? None when the range cannot be read.

    Handles what such ranges use in practice: alternatives joined by ||, comparators joined by spaces,
    the operators >= > <= < = ^ ~, and partial versions such as 24 or 22.12.
    """
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version.strip())
    if not m:
        return None
    v = tuple(int(x) for x in m.groups())
    tok_rx = re.compile(r"(>=|<=|>|<|=|\^|~)?v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$")
    for alt in rng.split("||"):
        alt = re.sub(r"(>=|<=|>|<|=|\^|~)\s+", r"\1", alt.strip())
        if not alt:
            return None
        ok = True
        for tok in alt.split():
            t = tok_rx.match(tok)
            if not t:
                return None
            op, parts = t.group(1) or "", [x for x in t.groups()[1:] if x is not None]
            nums = []
            for x in parts:
                if x in "xX*":
                    break
                nums.append(int(x))
            if not nums:                       # "*" or "x": any version
                continue
            lo = tuple(nums + [0] * (3 - len(nums)))
            bump = list(nums)                  # first version above everything the partial covers
            bump[-1] += 1
            above = tuple(bump + [0] * (3 - len(bump)))
            if op == "^":
                ok &= lo <= v < ((nums[0] + 1, 0, 0) if nums[0] else above)
            elif op == "~":
                ok &= lo <= v < ((nums[0], nums[1] + 1, 0) if len(nums) > 1 else above)
            elif op == ">=":
                ok &= v >= lo
            elif op == ">":
                ok &= v >= above if len(nums) < 3 else v > lo
            elif op == "<":
                ok &= v < lo
            elif op == "<=":
                ok &= v < above if len(nums) < 3 else v <= lo
            else:
                ok &= lo <= v < above if len(nums) < 3 else v == lo
        if ok:
            return True
    return False


def cdxgen_runtime(binary: str) -> dict:
    """Node.js found on PATH and the Node.js range the installed cdxgen package declares."""
    node = shutil.which("node")
    have = None
    if node:
        try:
            out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=60).stdout
            have = (SEMVER.search(out) or [None])[0]
        except (OSError, subprocess.SubprocessError):
            pass
    requires, d = None, os.path.dirname(os.path.realpath(binary))
    for _ in range(4):                         # .../node_modules/@cdxgen/cdxgen/bin/cdxgen.js -> package.json
        manifest = os.path.join(d, "package.json")
        if os.path.isfile(manifest):
            try:
                with open(manifest, encoding="utf8") as fh:
                    meta = json.load(fh)
                if str(meta.get("name", "")).endswith("cdxgen"):
                    requires = (meta.get("engines") or {}).get("node")
                    break
            except (OSError, ValueError):
                pass
        d = os.path.dirname(d)
    satisfied = node_range_ok(have, requires) if have and requires else None
    return {"node": have, "requires_node": requires, "satisfied": satisfied}


def check_runtime(tool: str, resolved: dict, allow_unsupported: bool = False) -> dict | None:
    """Refuse to run cdxgen on a Node.js version its package does not declare support for."""
    if tool == "ort":
        return {"java": resolved.get("java"), "python_inspector": resolved.get("python_inspector"),
                "package_managers_on_path": [t for t in ("go", "npm", "yarn", "pnpm", "cargo", "mvn", "gradle",
                                                         "conan", "composer", "bundle", "dotnet")
                                             if shutil.which(t)],
                "integrity": resolved.get("integrity")}
    if tool == "scancodeio":
        python = os.path.join(os.path.dirname(resolved["binary"]), "python")
        return {"python": provision._python_version(python), "pipeline": scancodeio_pipeline()}
    if tool != "cdxgen":
        return None
    rt = cdxgen_runtime(resolved["binary"])
    tried = resolved.get("node_fetch_error")
    tried = f" sbomcheck's own Node.js could not be fetched either: {tried}" if tried else ""
    if rt["requires_node"] and not rt["node"]:
        raise GeneratorError(f"cdxgen {resolved['version']} needs Node.js {rt['requires_node']}, "
                             f"and no node was found on PATH.{tried}")
    if rt["satisfied"] is False and not allow_unsupported:
        raise GeneratorError(
            f"cdxgen {resolved['version']} declares Node.js {rt['requires_node']}, but node on PATH is "
            f"{rt['node']}. Install a supported Node.js, choose a cdxgen version that supports this one, or "
            f"pass --allow-unsupported-runtime (the mismatch is then recorded in the report).{tried}")
    return rt


def _cached_binary(tool: str, version: str) -> str:
    base = os.path.join(cache_dir(), tool, version)
    if tool == "ort":
        return os.path.join(base, "bin", "ort")
    if tool == "scancodeio":
        return os.path.join(base, "bin", "run")
    return os.path.join(base, "node_modules", ".bin", "cdxgen") if tool == "cdxgen" else os.path.join(base, tool)


def scancodeio_pipeline() -> str:
    name = os.environ.get("SBOMCHECK_SCANCODEIO_PIPELINE") or SCANCODEIO_PIPELINES[0]
    if name not in SCANCODEIO_PIPELINES:
        raise GeneratorError(f"SBOMCHECK_SCANCODEIO_PIPELINE={name!r} is not a source pipeline this adapter "
                             f"runs; choose one of: {', '.join(SCANCODEIO_PIPELINES)}")
    return name


def _resolve_managed(tool: str, version: str | None, allow_download: bool) -> dict:
    """ORT and ScanCode.io: the default version unless another is asked for, with what they need to run."""
    version = version or default_version(tool)
    cache = cache_dir()
    try:
        extra = {}
        if tool == "ort":
            java = provision.ensure_java(cache, 25, allow_download)
            extra["java"] = java
        override = os.environ.get(f"SBOMCHECK_{tool.upper()}_BIN")
        binary = override or _cached_binary(tool, version)
        ready = os.path.exists(binary) and (tool != "scancodeio" or override
                                            or provision.scancodeio_ready(cache, version))
        source = f"SBOMCHECK_{tool.upper()}_BIN" if override else "cache"
        if not ready:
            if override:
                raise GeneratorError(f"SBOMCHECK_{tool.upper()}_BIN={override} does not exist")
            if not allow_download:
                raise GeneratorError(f"{tool} {version} is not installed and downloads are disabled (--no-download); "
                                     f"prepare it with `sbomcheck setup --tool {tool} --version {version}`")
            if tool == "ort":
                extra["integrity"] = provision.install_ort(cache, version)["integrity"]
            else:
                extra["python"] = provision.install_scancodeio(cache, version)["python"]
            source = "download"
        have = installed_version(binary, tool, (extra.get("java") or {}).get("home"))
        if have != version:
            where = f"SBOMCHECK_{tool.upper()}_BIN" if override else f"the copy at {binary}"
            raise GeneratorError(f"{where} reports {tool} {have or 'no usable version'}, expected {version}"
                                 + ("" if override else "; remove it and run setup again"))
        if tool == "ort":
            extra.setdefault("integrity", provision.ort_integrity(binary))
            if allow_download or os.path.exists(os.path.join(cache, "ort-support",
                                                             f"python-inspector-{provision.PYTHON_INSPECTOR}",
                                                             provision.READY)):
                extra["python_inspector"] = provision.install_python_inspector(cache)
        return {"binary": binary, "version": have, "source": source, **extra}
    except provision.ProvisionError as e:
        raise GeneratorError(str(e)) from e


def resolve(tool: str, version: str | None, allow_download: bool = True) -> dict:
    """Find or fetch the generator. Returns {"binary", "version", "source"} and, for ORT and
    ScanCode.io, what was prepared for them to run on."""
    if tool not in TOOLS:
        raise GeneratorError(f"unknown generator {tool!r}; choose one of: {', '.join(TOOLS)}")
    requested = version.lstrip("v") if version else None
    if tool in MANAGED:
        return _resolve_managed(tool, requested, allow_download)

    # A binary the user names is used as it is. Its version must be the one asked for, when one was.
    override = os.environ.get(f"SBOMCHECK_{tool.upper()}_BIN")
    if override:
        have = installed_version(override)
        if have is None:
            raise GeneratorError(f"SBOMCHECK_{tool.upper()}_BIN={override} cannot be run")
        if requested and have != requested:
            raise GeneratorError(f"SBOMCHECK_{tool.upper()}_BIN is {tool} {have}, but version {requested} was requested")
        return {"binary": override, "version": have, "source": "SBOMCHECK_%s_BIN" % tool.upper()}

    # Without --version the default version is the one that runs. A copy in the cache or on PATH is used when
    # it is that version and no other: an older copy at hand does not stand in for it.
    version = requested or default_version(tool)
    which = "the default version" if not requested else "the requested version"
    if tool == "cdxgen":
        _own_node(fetch=False)                 # the Node.js sbomcheck fetched earlier, if any, comes first
    if os.path.exists(_cached_binary(tool, version)):
        binary = _cached_binary(tool, version)
        have = installed_version(binary)
        if have is None and tool == "cdxgen" and allow_download and _own_node(fetch=True):
            have = installed_version(binary)   # the copy was there, a Node.js to run it on was not
        if have != version:
            raise GeneratorError(f"cached {tool} reports {have or 'no usable version'}, expected {version}; "
                                 f"repair or remove the cached binary at {binary}")
        return _with_node(tool, {"binary": binary, "version": have, "source": "cache"}, allow_download)

    on_path, have = shutil.which(tool), None
    if on_path:
        have = installed_version(on_path)
        if have == version:
            return {"binary": on_path, "version": have, "source": "PATH"}

    if not allow_download:
        other = f" ({tool} on PATH is {have}, which is not {which})" if have else ""
        raise GeneratorError(f"{tool} {version} ({which}) is not installed{other} and downloads are disabled "
                             "(--no-download)")
    target = os.path.join(cache_dir(), tool, version)
    if tool == "cdxgen":
        if not (shutil.which("npm") and shutil.which("node")):
            _own_node(fetch=True)
        binary = _install_cdxgen(version, target)
    else:
        binary = _download_release(tool, version, target)
    have = installed_version(binary)
    if have != version:
        raise GeneratorError(f"downloaded {tool} reports version {have}, expected {version}")
    return _with_node(tool, {"binary": binary, "version": version, "source": "download"}, allow_download)


def _own_node(fetch: bool) -> bool:
    """Put the Node.js that sbomcheck keeps for cdxgen first on PATH; with `fetch`, download it if it is not
    there yet. Returns whether it is on PATH now."""
    from .tools import bootstrap               # imports this module
    bin_dir = bootstrap.ensure_node(pathlib.Path(cache_dir()), fetch=fetch)
    if bin_dir is None:
        return False
    parts = os.environ.get("PATH", "").split(os.pathsep)
    if str(bin_dir) not in parts:
        os.environ["PATH"] = os.pathsep.join([str(bin_dir)] + parts)
    return True


def _with_node(tool: str, resolved: dict, allow_download: bool) -> dict:
    """cdxgen: when no Node.js is on PATH, or one outside the range this cdxgen declares, fetch sbomcheck's own.
    A run then needs no setup beforehand. check_runtime still judges what is on PATH afterwards."""
    if tool == "cdxgen" and allow_download:
        rt = cdxgen_runtime(resolved["binary"])
        if rt["node"] is None or rt["satisfied"] is False:
            try:
                _own_node(fetch=True)
            except GeneratorError as e:        # check_runtime reports the Node.js that is there, and this reason
                resolved["node_fetch_error"] = str(e)
    return resolved


# ---------------------------------------------------------------- running
def check_choice(tool: str, fmt: str) -> None:
    """Refuse a generator and format that cannot be combined, before anything is downloaded or run.

    The capability table decides: the generator must be able to write the format, and the checker
    must be able to read the version of the format that generator writes.
    """
    if tool not in TOOLS:
        raise GeneratorError(f"unknown generator {tool!r}; choose one of: {', '.join(TOOLS)}")
    if fmt not in FORMATS:
        raise GeneratorError(f"unknown format {fmt!r}; choose one of: {', '.join(FORMATS)}")
    entry = GENERATORS[tool]["formats"].get(fmt)
    if entry is None:
        raise GeneratorError(f"{tool} does not write {fmt}")
    if not entry["checker"]:
        usable = ", ".join(f for f, e in GENERATORS[tool]["formats"].items() if e["checker"])
        raise GeneratorError(f"{entry['why']}; use --format {usable} with {tool}, or another generator for {fmt}")
    if tool == "scancodeio":
        scancodeio_pipeline()


def build_command(tool: str, binary: str, src_dir: str, out_file: str, fmt: str) -> tuple[list[str], dict]:
    """Command line and extra environment for a pre-build scan."""
    check_choice(tool, fmt)
    if tool == "syft":
        kind = "cyclonedx-json" if fmt == "cyclonedx" else "spdx-json"
        return [binary, "scan", f"dir:{src_dir}", "-q", "-o", f"{kind}={out_file}"], {"SYFT_CHECK_FOR_APP_UPDATE": "false"}
    if tool == "trivy":
        kind = "cyclonedx" if fmt == "cyclonedx" else "spdx-json"
        return [binary, "fs", "--format", kind, "--offline-scan", "--skip-version-check", "--quiet",
                "--output", out_file, src_dir], {}
    if tool == "cdxgen":
        return [binary, "--no-install-deps", "--lifecycle", "pre-build", "-o", out_file, src_dir], {}
    raise GeneratorError(f"{tool} is run in several steps; see build_plan")


def build_plan(tool: str, gen: dict, src_dir: str, out_file: str, fmt: str, work: str,
               source_commit: str | None = None) -> dict:
    """What to run to get an SBOM: {"steps": [...], "env": {...}, "result": path the SBOM appears at}.

    A step is {"cmd": argv, "stdout": file to write standard output to or None, "ok": accepted exit
    codes, "name": what the step is}. Syft, Trivy and cdxgen need one step. ORT needs two: Analyzer,
    then Reporter. ScanCode.io needs one, whose standard output is the SBOM.

    `source_commit` is the commit id the input archive records for itself, if any. ORT uses it when
    the source has no version control (see provision.stage_with_repository_context).
    """
    check_choice(tool, fmt)
    binary = gen["binary"]
    if tool == "ort":
        java_home = gen["java"]["home"]
        path = os.pathsep.join(filter(None, [(gen.get("python_inspector") or {}).get("bin"),
                                             os.path.join(java_home, "bin"), os.environ.get("PATH", "")]))
        env = {"JAVA_HOME": java_home, "PATH": path, "ORT_DATA_DIR": os.path.join(work, "ort-data")}
        context = None
        if provision.version_control_root(src_dir) is None:
            try:
                src_dir, context = provision.stage_with_repository_context(src_dir, work, source_commit)
            except OSError as e:
                raise GeneratorError(f"could not stage the source tree for ORT: {e}") from e
        analysis = os.path.join(work, "ort-analyzer")
        report = os.path.join(work, "ort-report")
        if fmt == "cyclonedx":
            reporter = ["-f", "CycloneDX", "-O", "CycloneDX=output.file.formats=json"]
            produced = os.path.join(report, "bom.cyclonedx.json")
        else:
            reporter = ["-f", "SpdxDocument", "-O", "SpdxDocument=output.file.formats=json",
                        "-O", "SpdxDocument=spdxVersion=SPDX-2.3"]
            produced = os.path.join(report, "bom.spdx.json")
        # The Reporter looks up license texts. Its default providers include a local ScanCode installation,
        # which is not part of this setup; the texts bundled with ORT for SPDX licenses are enough for an SBOM.
        config = {os.path.join(work, "ort-data", "config", "config.yml"):
                  'ort:\n  licenseFactProviders:\n  - type: "SPDX"\n'}
        return {"env": env, "result": produced, "analyzer_result": os.path.join(analysis, "analyzer-result.json"),
                "files": config, "source_context": context,
                "steps": [
                    # exit 2 means "finished, with unresolved issues": the result file is written; the issues
                    # are read from it and reported
                    {"name": "ORT Analyzer", "stdout": None, "ok": (0, 2),
                     "cmd": [binary, "-P", "ort.analyzer.packageManagers.PIP.options.analyzeSetupPyInsecurely=false",
                             "analyze", "-i", src_dir, "-o", analysis, "-f", "JSON"]},
                    {"name": "ORT Reporter", "stdout": None, "ok": (0,),
                     "cmd": [binary, "report", "-i", os.path.join(analysis, "analyzer-result.json"), "-o", report,
                             *reporter]}]}
    if tool == "scancodeio":
        try:
            stage = provision.stage_one_level_down(src_dir, work)
        except OSError as e:
            raise GeneratorError(f"could not stage the source tree for ScanCode.io: {e}") from e
        env = {"SCANCODEIO_WORKSPACE_LOCATION": os.path.join(work, "scancodeio-workspace"),
               "SCANCODEIO_DB_NAME": os.path.join(work, "scancodeio.sqlite3")}
        return {"env": env, "result": out_file, "cwd": work,
                "steps": [{"name": "ScanCode.io run", "stdout": out_file, "ok": (0,),
                           "cmd": [binary, scancodeio_pipeline(), stage, "--format", fmt]}]}
    cmd, env = build_command(tool, binary, src_dir, out_file, fmt)
    return {"env": env, "result": out_file, "steps": [{"name": tool, "stdout": None, "ok": (0,), "cmd": cmd}]}


def _ort_issues(path: str) -> list[dict]:
    """The issues ORT's Analyzer recorded (a package manager missing, a manifest it could not resolve)."""
    try:
        with open(path, encoding="utf8") as fh:
            result = json.load(fh)["analyzer"]["result"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    out = []
    for where, issues in (result.get("issues") or {}).items():
        for i in issues or []:
            text = re.sub(r"\s+", " ", str(i.get("message", ""))).strip()
            out.append({"where": where, "severity": i.get("severity"), "message": text[:400]})
    return out


def _run(cmd: list, env: dict, timeout: float, stdout_file: str | None = None,
         cwd: str | None = None) -> subprocess.CompletedProcess:
    """Run the generator in its own process group, so that a timeout or an interrupt stops its children too."""
    sink = open(stdout_file, "wb") if stdout_file else None
    try:
        proc = subprocess.Popen(cmd, stdout=sink or subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd,
                                start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
            raise
    finally:
        if sink:
            sink.close()
    text = lambda b: (b or b"").decode("utf8", "replace")
    return subprocess.CompletedProcess(cmd, proc.returncode, "" if sink else text(out), text(err))


def _excerpt(text: str, limit: int = 500) -> str:
    """The part of a generator's error output that says what went wrong.

    Usually that is the end. A Java stack trace ends in frames, and the message stands at its top, so
    for a trace the exception line is taken (ORT).
    """
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text or "").strip()
    lines = text.splitlines()
    if lines and lines[-1].lstrip().startswith(("at ", "... ")):
        for line in lines:
            if line.startswith(("Exception in thread", "Caused by:")):
                return line.strip()[:limit]
    return text[-limit:]


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def generate(tool: str, version: str | None, fmt: str, src_dir: str, out_file: str, log_file: str | None = None,
             allow_download: bool = True, timeout: int | None = None, resolved: dict | None = None,
             runtime: dict | None = None, source_commit: str | None = None) -> dict:
    """Produce an SBOM for `src_dir`. Returns a record of exactly what was run.

    The generator writes to a temporary name next to `out_file`. `out_file` exists afterwards only if
    this call succeeded; anything an earlier run left there is removed first.
    """
    gen = resolved or resolve(tool, version, allow_download)
    if timeout is None:
        timeout = int(os.environ.get("SBOMCHECK_GENERATOR_TIMEOUT") or (3600 if tool in MANAGED else 1800))
    out_file = os.path.abspath(out_file)
    partial = os.path.join(os.path.dirname(out_file), ".partial-" + os.path.basename(out_file))
    for stale in (out_file, partial):
        if os.path.lexists(stale):
            os.unlink(stale)
    work = tempfile.mkdtemp(prefix="sbomcheck-gen-")
    started = time.time()
    log_parts: list[str] = []

    def shown(cmd: list) -> list:
        return [c.replace(partial, out_file) for c in cmd]

    def flush() -> None:
        if log_file:
            with open(log_file, "w", encoding="utf8") as fh:
                fh.write("\n".join(log_parts) + "\n")

    try:
        plan = build_plan(tool, gen, os.path.abspath(src_dir), partial, fmt, work, source_commit)
        env = {**os.environ, **plan["env"]}
        if plan.get("source_context"):
            repo = plan["source_context"]["placeholder_repository"]
            log_parts.append("--- source without version control ---\n"
                             f"{tool} was given a copy of the source with a placeholder Git context: "
                             f"remote URL {repo['url']}, revision {repo['revision'] or '(none)'} "
                             f"({repo['revision_source']}). Where the SBOM shows this URL, it names no real "
                             "repository.\n")
        for path, content in (plan.get("files") or {}).items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf8") as fh:
                fh.write(content)
        last = None
        for step in plan["steps"]:
            log_parts.append(f"$ {' '.join(shown(step['cmd']))}"
                             + (f" > {out_file}" if step["stdout"] else "") + "\n")
            left = timeout - (time.time() - started)
            try:
                if left <= 0:
                    raise subprocess.TimeoutExpired(step["cmd"], timeout)
                last = _run(step["cmd"], env, left, step["stdout"], plan.get("cwd"))
            except subprocess.TimeoutExpired as e:
                log_parts.append(f"--- stopped: no result within {timeout} s ---")
                raise GeneratorError(f"{tool} did not finish within {timeout} s ({step['name']})") from e
            except OSError as e:
                log_parts.append(f"--- could not be started: {e} ---")
                raise GeneratorError(f"{tool} could not be started: {e}") from e
            except BaseException:
                log_parts.append("--- interrupted ---")
                raise
            log_parts.append(f"--- exit code ---\n{last.returncode}\n--- stdout ---\n{last.stdout}\n"
                             f"--- stderr ---\n{last.stderr}\n")
            if last.returncode not in step["ok"]:
                tail = _excerpt(last.stderr or last.stdout)
                what = f"exit {last.returncode}" if len(plan["steps"]) == 1 else f"{step['name']}: exit {last.returncode}"
                raise GeneratorError(f"{tool} {gen['version']} failed ({what}); no SBOM was produced. {tail}".rstrip())
        problem = None
        produced = plan["result"]
        if not os.path.isfile(produced) or os.path.getsize(produced) == 0:
            problem = "exit 0, but it wrote no SBOM"
        else:
            try:
                with open(produced, encoding="utf8") as fh:
                    if not isinstance(json.load(fh), dict):
                        problem = "its output is not a JSON object"
            except (OSError, ValueError) as e:
                problem = f"its output is not valid JSON ({e})"
        if problem:
            tail = _excerpt((last.stderr or last.stdout) if last else "")
            raise GeneratorError(f"{tool} {gen['version']} failed ({problem}); no SBOM was produced. {tail}".rstrip())
        issues = _ort_issues(plan["analyzer_result"]) if tool == "ort" else []
        if issues:
            log_parts.append("--- issues recorded by the ORT Analyzer ---\n"
                             + "\n".join(f"{i['severity']} {i['where']}: {i['message']}" for i in issues) + "\n")
        shutil.move(produced, out_file) if produced != partial else os.replace(partial, out_file)
    except BaseException:
        _discard(partial)
        raise
    finally:
        flush()
        shutil.rmtree(work, ignore_errors=True)

    commands = [[os.path.basename(c[0])] + [x.replace(work, "<work>") for x in shown(c)[1:]]
                + ([">", out_file] if st["stdout"] else [])
                for st in plan["steps"] for c in [st["cmd"]]]
    flat = [x for i, c in enumerate(commands) for x in (["&&"] if i else []) + c]
    hashed = gen["binary"] if tool in ("syft", "trivy") else None
    record = {"tool": tool, "version": gen["version"], "format": fmt, "binary_source": gen["source"],
              "binary": gen["binary"], "binary_sha256": _sha256(hashed) if hashed else None,
              "command": flat, "commands": commands,
              "environment": {k: (v.replace(work, "<work>") if k != "PATH" else "<generator runtime>:$PATH")
                              for k, v in plan["env"].items()},
              "analysis": GENERATORS[tool]["analysis"], "emits": GENERATORS[tool]["formats"][fmt]["emits"],
              "exit_code": 0, "issues": issues, "seconds": round(time.time() - started, 1)}
    if runtime:
        record["runtime"] = runtime
    if plan.get("source_context"):
        record["source_context"] = plan["source_context"]
    return record


def _discard(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass
