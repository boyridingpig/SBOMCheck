"""Fetch and prepare the generators that are more than one binary: ORT and ScanCode.io.

ORT (OSS Review Toolkit) is a Java program. It is fetched as the project's release archive and run
on a Java runtime: a Temurin JRE of the pinned version, fetched from Adoptium's GitHub releases and
verified against the published SHA-256. Its Python analyzer calls `python-inspector`, which is
installed, pinned, into a private virtual environment.

ScanCode.io is a Python application. It is installed from PyPI, pinned, into a private virtual
environment and used through its one-shot `run` command, which needs no server, no web interface
and no database service (it uses a temporary SQLite file). This is ScanCode.io, not the ScanCode
Toolkit command line: the two have different commands and outputs.

Nothing here touches the system Python, the system Java or the user's own environments.
"""
from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

# Versions this release of sbomcheck was verified with.
TEMURIN = {"feature": 25, "tag": "jdk-25.0.5+8", "version": "25.0.5", "file_version": "25.0.5_8"}
PYTHON_INSPECTOR = "0.15.2"
UV = "0.11.32"
# SHA-256 of release archives whose project publishes no checksum file. A download of one of these
# versions must match; another version is fetched with its hash recorded and marked as unverified.
KNOWN_SHA256 = {("ort", "99.0.0"): "1cb80a2592f7dfafcec1d77d316fd8e318c248850236fbca54d4ca8146f24d40",
                ("ort", "99.2.0"): "488996cf0f7e7efc48818b55babac50a0151def0631e937b1d2ced0a2ad99562"}
SCANCODEIO_PYTHON = ((3, 12), (3, 14))      # scancodeio 38.x: requires-python >=3.12,<3.15


class ProvisionError(RuntimeError):
    pass


def _arch() -> str:
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "aarch64", "arm64": "aarch64"}.get(platform.machine().lower())
    if platform.system() != "Linux" or arch is None:
        raise ProvisionError("ORT and ScanCode.io are prepared on Linux x86_64 and arm64 only")
    return arch


def download(url: str, dest: str) -> str:
    """Stream `url` into `dest`; return the SHA-256 of what was written."""
    h = hashlib.sha256()
    try:
        with urllib.request.urlopen(url, timeout=600) as r, open(dest, "wb") as out:  # noqa: S310 - https release URLs
            for chunk in iter(lambda: r.read(1 << 20), b""):
                h.update(chunk)
                out.write(chunk)
    except urllib.error.HTTPError as e:
        raise ProvisionError(f"release not found (is the version right?): {url}" if e.code == 404
                             else f"download failed: {url}: {e}") from e
    except Exception as e:
        raise ProvisionError(f"download failed: {url}: {e}") from e
    return h.hexdigest()


def extract_release(archive: str, dest: str) -> None:
    """Unpack a release .tar.gz whose hash was checked, dropping its single top-level directory.

    Regular files, directories and links are kept; a member or link target that would leave `dest`
    is refused, since even a verified archive has no business writing elsewhere.
    """
    real = os.path.realpath(dest)

    def inside(path: str) -> bool:
        return os.path.realpath(path) == real or os.path.realpath(path).startswith(real + os.sep)

    with tarfile.open(archive) as tf:
        for m in tf:
            parts = [p for p in m.name.split("/")[1:] if p not in ("", ".")]
            if m.name.startswith("/") or ".." in m.name.split("/"):
                raise ProvisionError(f"{os.path.basename(archive)} holds a member outside its directory: {m.name}")
            if not parts:
                continue                      # the top-level directory itself
            target = os.path.join(dest, *parts)
            if not inside(os.path.dirname(target)):
                raise ProvisionError(f"{os.path.basename(archive)} holds a member outside its directory: {m.name}")
            if m.isdir():
                os.makedirs(target, exist_ok=True)
            elif m.isreg():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with tf.extractfile(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                os.chmod(target, m.mode & 0o755 | 0o600)
            elif m.issym():
                link = os.path.normpath(os.path.join(os.path.dirname(target), m.linkname))
                if os.path.isabs(m.linkname) or not (link == real or link.startswith(real + os.sep)):
                    raise ProvisionError(f"{os.path.basename(archive)} holds a link out of its directory: {m.name}")
                os.makedirs(os.path.dirname(target), exist_ok=True)
                os.symlink(m.linkname, target)


def _publish(build, target: str) -> None:
    """Run `build(tmp_dir)` and move the result to `target` only when it succeeded."""
    os.makedirs(os.path.dirname(target), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".setup-", dir=os.path.dirname(target))
    try:
        build(tmp)
        if os.path.exists(target):
            shutil.rmtree(target)
        os.rename(tmp, target)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


# ---------------------------------------------------------------- Java
def java_version(java: str) -> str | None:
    try:
        res = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r'version "(\d+(?:\.\d+)*)', res.stderr + res.stdout)
    return m.group(1) if m and res.returncode == 0 else None


def _major(version: str | None) -> int:
    return int(version.split(".")[0]) if version else 0


def ensure_java(cache: str, minimum: int, allow_download: bool = True) -> dict:
    """A Java runtime of at least `minimum`. Returns {"home", "version", "source"}.

    Order: SBOMCHECK_JAVA_HOME; the managed Temurin JRE in the cache; a download of it; and, only when
    downloads are off, the system's Java if it is new enough.
    """
    override = os.environ.get("SBOMCHECK_JAVA_HOME")
    if override:
        have = java_version(os.path.join(override, "bin", "java"))
        if _major(have) < minimum:
            raise ProvisionError(f"SBOMCHECK_JAVA_HOME={override} is Java {have or 'that cannot be run'}; "
                                 f"Java {minimum} or newer is needed")
        return {"home": override, "version": have, "source": "SBOMCHECK_JAVA_HOME"}
    arch = _arch()
    home = os.path.join(cache, "java", f"temurin-{TEMURIN['version']}-jre-{arch}")
    if os.path.isdir(home):
        have = java_version(os.path.join(home, "bin", "java"))
        if have != TEMURIN["version"]:
            raise ProvisionError(f"the managed Java runtime at {home} reports {have or 'no usable version'}, "
                                 f"expected {TEMURIN['version']}; remove that directory and run setup again")
        return {"home": home, "version": have, "source": "cache"}
    if not allow_download:
        for candidate in filter(None, [os.environ.get("JAVA_HOME"),
                                       os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("java"))))
                                       if shutil.which("java") else None]):
            have = java_version(os.path.join(candidate, "bin", "java"))
            if _major(have) >= minimum:
                return {"home": candidate, "version": have, "source": "system"}
        raise ProvisionError(f"no Java {minimum} or newer is available and downloads are disabled (--no-download)")
    name = f"OpenJDK{TEMURIN['feature']}U-jre_{arch}_linux_hotspot_{TEMURIN['file_version']}.tar.gz"
    base = (f"https://github.com/adoptium/temurin{TEMURIN['feature']}-binaries/releases/download/"
            + TEMURIN["tag"].replace("+", "%2B"))

    def build(tmp):
        archive = os.path.join(tmp, name)
        actual = download(f"{base}/{name}", archive)
        sums = os.path.join(tmp, "sha256.txt")
        download(f"{base}/{name}.sha256.txt", sums)
        with open(sums, encoding="utf8") as fh:
            expected = (fh.read().split() or [""])[0].lower()
        if expected != actual:
            raise ProvisionError(f"checksum mismatch for {name}: expected {expected}, got {actual}")
        extract_release(archive, tmp)
        os.unlink(archive)
        os.unlink(sums)
        if java_version(os.path.join(tmp, "bin", "java")) != TEMURIN["version"]:
            raise ProvisionError(f"the downloaded Java runtime does not run or does not report {TEMURIN['version']}")

    print(f"Preparing Java runtime Temurin {TEMURIN['version']} in {home}", file=sys.stderr, flush=True)
    _publish(build, home)
    return {"home": home, "version": TEMURIN["version"], "source": "download"}


# ---------------------------------------------------------------- Python environments
def _python_version(python: str):
    try:
        res = subprocess.run([python, "-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])"],
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout.strip() if res.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+", res.stdout.strip()) else None


def _in_range(version: str | None, rng) -> bool:
    return bool(version) and rng[0] <= tuple(int(x) for x in version.split(".")[:2]) <= rng[1]


def find_python(rng) -> str | None:
    """An interpreter on this machine whose version lies in `rng`, e.g. ((3, 12), (3, 14))."""
    override = os.environ.get("SBOMCHECK_SCANCODEIO_PYTHON")
    names = [override] if override else [sys.executable] + [f"python{a}.{b}" for a, b in
                                                            [(3, m) for m in range(rng[1][1], rng[0][1] - 1, -1)]]
    names += [] if override else [os.path.expanduser("~/anaconda3/bin/python"),
                                   os.path.expanduser("~/miniconda3/bin/python")]
    for name in names:
        path = name if os.path.isabs(name) else shutil.which(name)
        if path and os.path.exists(path) and _in_range(_python_version(path), rng):
            return path
    if override:
        raise ProvisionError(f"SBOMCHECK_SCANCODEIO_PYTHON={override} is not a Python "
                             f"{rng[0][0]}.{rng[0][1]} to {rng[1][0]}.{rng[1][1]}")
    return None


def _pip(python: str, *args, what: str) -> None:
    res = subprocess.run([python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-input",
                          *args], capture_output=True, text=True, timeout=3600)
    if res.returncode != 0:
        raise ProvisionError(f"could not install {what}: {(res.stderr or res.stdout).strip()[-600:]}")


def _uv(cache: str) -> str:
    """uv, used only to fetch a Python interpreter when the machine has none in the needed range."""
    found = shutil.which("uv")
    if found:
        return found
    target = os.path.join(cache, "uv", UV)
    binary = os.path.join(target, "bin", "uv")
    if not os.path.exists(binary):
        print(f"Preparing uv {UV} to fetch a Python interpreter", file=sys.stderr, flush=True)
        _publish(lambda tmp: _pip(sys.executable, "--target", tmp, f"uv=={UV}", what=f"uv {UV}"), target)
    return binary


READY = ".sbomcheck-ready"      # written last; a virtual environment without it is an interrupted setup


def _build_venv(target: str, create, install) -> None:
    """Build a virtual environment in place (its scripts name their own path) and mark it complete."""
    if os.path.exists(target):
        shutil.rmtree(target)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    try:
        create(target)
        install(os.path.join(target, "bin", "python"))
        with open(os.path.join(target, READY), "w", encoding="utf8") as fh:
            fh.write("ok\n")
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise


def install_python_inspector(cache: str) -> dict:
    """python-inspector for ORT's Python analyzer, in its own virtual environment."""
    target = os.path.join(cache, "ort-support", f"python-inspector-{PYTHON_INSPECTOR}")
    if not os.path.exists(os.path.join(target, READY)):
        def create(path):
            res = subprocess.run([sys.executable, "-m", "venv", path], capture_output=True, text=True, timeout=600)
            if res.returncode != 0:
                raise ProvisionError(f"could not create a virtual environment for python-inspector: {res.stderr[-300:]}")

        print(f"Preparing python-inspector {PYTHON_INSPECTOR} in {target}", file=sys.stderr, flush=True)
        # python-inspector imports distutils, which Python 3.12+ only has through setuptools
        _build_venv(target, create, lambda py: _pip(py, f"python-inspector=={PYTHON_INSPECTOR}", "setuptools<81",
                                                    what=f"python-inspector {PYTHON_INSPECTOR}"))
    return {"bin": os.path.join(target, "bin"), "version": PYTHON_INSPECTOR}


# ---------------------------------------------------------------- ORT
def ort_home(cache: str, version: str) -> str:
    return os.path.join(cache, "ort", version)


def install_ort(cache: str, version: str) -> dict:
    """Fetch the ORT release archive. Returns {"binary", "integrity"}."""
    _arch()
    name = f"ort-{version}.tgz"
    url = f"https://github.com/oss-review-toolkit/ort/releases/download/{version}/{name}"
    target = ort_home(cache, version)
    integrity = {}

    def build(tmp):
        archive = os.path.join(tmp, name)
        actual = download(url, archive)
        expected = KNOWN_SHA256.get(("ort", version))
        if expected and expected != actual:
            raise ProvisionError(f"checksum mismatch for {name}: expected {expected}, got {actual}")
        integrity.update(sha256=actual, verified=bool(expected),
                         note="matches the SHA-256 recorded for the verified version" if expected else
                         "the ORT project publishes no checksum file and this version is not one sbomcheck was "
                         "verified with; the SHA-256 is recorded, not compared")
        extract_release(archive, tmp)
        os.unlink(archive)
        if not os.path.isfile(os.path.join(tmp, "bin", "ort")):
            raise ProvisionError(f"{name} does not contain bin/ort")
        os.chmod(os.path.join(tmp, "bin", "ort"), 0o755)
        with open(os.path.join(tmp, ".sbomcheck-integrity"), "w", encoding="utf8") as fh:
            fh.write(f"{actual} {'verified' if expected else 'unverified'}\n")

    print(f"Preparing ORT {version} in {target} (about 250 MB)", file=sys.stderr, flush=True)
    _publish(build, target)
    return {"binary": os.path.join(target, "bin", "ort"), "integrity": integrity}


def ort_integrity(binary: str) -> dict | None:
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(binary))), ".sbomcheck-integrity")
    try:
        with open(path, encoding="utf8") as fh:
            digest, state = fh.read().split()
        return {"sha256": digest, "verified": state == "verified"}
    except (OSError, ValueError):
        return None


def ort_version(binary: str, java_home: str | None) -> str | None:
    env = dict(os.environ)
    if java_home:
        env["JAVA_HOME"] = java_home
    try:
        res = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=180, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    lines = [x.strip() for x in res.stdout.splitlines() if re.fullmatch(r"\d+\.\d+\.\d+\S*", x.strip())]
    return lines[-1] if res.returncode == 0 and lines else None


# ---------------------------------------------------------------- ScanCode.io
def scancodeio_home(cache: str, version: str) -> str:
    return os.path.join(cache, "scancodeio", version)


def scancodeio_version(binary: str) -> str | None:
    python = os.path.join(os.path.dirname(binary), "python")
    try:
        res = subprocess.run([python, "-c", "import importlib.metadata as m; print(m.version('scancodeio'))"],
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout.strip() if res.returncode == 0 and res.stdout.strip() else None


def install_scancodeio(cache: str, version: str) -> dict:
    """ScanCode.io from PyPI into its own virtual environment. Returns {"binary", "python"}."""
    _arch()
    target = scancodeio_home(cache, version)
    python = find_python(SCANCODEIO_PYTHON)
    how = {}

    def create(path):
        if python:
            res = subprocess.run([python, "-m", "venv", path], capture_output=True, text=True, timeout=600)
            if res.returncode != 0:
                raise ProvisionError(f"could not create a virtual environment with {python}: {res.stderr[-300:]}")
            how.update(interpreter=python, fetched_with=None)
        else:           # no Python 3.12-3.14 here: let uv fetch one into the environment
            uv = _uv(cache)
            wanted = f"{SCANCODEIO_PYTHON[1][0]}.{SCANCODEIO_PYTHON[1][1] - 1}"
            res = subprocess.run([uv, "venv", "--seed", "--python", wanted, path], capture_output=True, text=True,
                                 timeout=1800)
            if res.returncode != 0:
                raise ProvisionError("ScanCode.io needs Python 3.12 to 3.14; none was found and uv could not fetch "
                                     f"one: {(res.stderr or res.stdout).strip()[-400:]}")
            how.update(interpreter=f"Python {wanted} fetched by uv", fetched_with=uv)

    def install(py):
        _pip(py, f"scancodeio=={version}", what=f"ScanCode.io {version}")
        if not os.path.isfile(os.path.join(os.path.dirname(py), "run")):
            raise ProvisionError(f"ScanCode.io {version} did not install its `run` command")

    print(f"Preparing ScanCode.io {version} in {target} (about 1 GB, several minutes)", file=sys.stderr, flush=True)
    _build_venv(target, create, install)
    return {"binary": os.path.join(target, "bin", "run"), "python": how}


def scancodeio_ready(cache: str, version: str) -> bool:
    return os.path.exists(os.path.join(scancodeio_home(cache, version), READY))


def _stage(src_dir: str, stage: str) -> str:
    """A copy of the source tree as the only entry of `stage`; returns the copy's path. Files are
    hard-linked where possible, so nothing is stored twice, and the source itself is never written to."""
    name = os.path.basename(os.path.abspath(src_dir)) or "source"

    def link(a, b):
        try:
            os.link(a, b)
        except OSError:
            shutil.copy2(a, b)

    target = os.path.join(stage, name)
    shutil.copytree(src_dir, target, symlinks=True, copy_function=link, ignore_dangling_symlinks=True)
    return target


def stage_one_level_down(src_dir: str, work: str) -> str:
    """A directory that holds the source tree as its only entry.

    ScanCode.io 38.2.0 fails on a package manifest at the top of the scanned directory (it asks for
    the manifest's parent directory, which the top has not).
    """
    stage = os.path.join(work, "scancodeio-input")
    _stage(src_dir, stage)
    return stage


# ---------------------------------------------------------------------------- ORT and version control
VCS_MARKERS = (".git", ".hg", ".svn", ".repo")          # what ORT recognises: Git, Mercurial, Subversion, Git-Repo
PLACEHOLDER_URL = "https://sbomcheck.invalid/source-without-version-control/"


def version_control_root(path: str) -> str | None:
    """The nearest directory at or above `path` that is under version control, or None."""
    cur = os.path.abspath(path)
    while True:
        if any(os.path.lexists(os.path.join(cur, m)) for m in VCS_MARKERS):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


def stage_with_repository_context(src_dir: str, work: str, commit: str | None = None) -> tuple[str, dict]:
    """A copy of a source tree that has no version control, with the least Git context ORT needs.

    ORT 99.0.0 compares the version-control information of every project it finds with that of the
    directory it analyses. In a directory without version control the latter is empty, and a project
    whose own metadata names a repository (a `url` in setup.py, say) then matches nothing: the Analyzer
    stops with "The VcsInfo(...) of project ... cannot be found in Repository(...)". With a working
    tree, ORT takes URL and revision from the tree for both sides, and they match.

    The copy therefore gets a `.git` directory that states only:
      - a remote URL under the reserved, unresolvable domain `.invalid` (RFC 6761), which says in
        words that the source had no version control. sbomcheck does not know where a source came from;
      - as HEAD, the commit id the input archive records for itself (`git archive` writes it), when
        there is one. Otherwise the branch has no commit, and ORT reads an empty revision.
    It holds no objects and no history. Returns (path of the copy, what was stated).
    """
    target = _stage(src_dir, os.path.join(work, "ort-input"))
    name = os.path.basename(target)
    url = PLACEHOLDER_URL + urllib.parse.quote(name, safe="")
    git = os.path.join(target, ".git")
    if os.path.lexists(git):          # cannot happen: the caller found no version control at or above src_dir
        raise ProvisionError(f"{src_dir} holds a .git entry; it was not expected to")
    for sub in ("objects", os.path.join("refs", "heads"), os.path.join("refs", "tags")):
        os.makedirs(os.path.join(git, sub))
    with open(os.path.join(git, "HEAD"), "w", encoding="ascii") as fh:
        fh.write((commit or "ref: refs/heads/main") + "\n")
    with open(os.path.join(git, "config"), "w", encoding="utf8") as fh:
        fh.write("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                 f'[remote "origin"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n')
    return target, {"version_control": "none",
                    "placeholder_repository": {"url": url, "revision": commit or "",
                                               "revision_source": "commit id recorded in the input archive"
                                               if commit else "none: the input records no commit"}}
