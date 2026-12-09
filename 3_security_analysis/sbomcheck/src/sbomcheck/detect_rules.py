"""Rule-based detection of dependency intake mechanisms.

Static only: files are read, nothing is executed, nothing is fetched.
For each mechanism the detector records where it occurs (file, first line,
snippet). It does not parse dependency names or versions.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import asdict, dataclass

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             "_deps", "CMakeFiles", ".idea", ".vscode"}
SKIP_DIR_PATTERNS = ("cmake-build-*",)
VENDOR_NAMES = {"third_party", "thirdparty", "third-party", "3rdparty", "3rd_party", "3rd-party",
                "external", "extern", "externals", "vendor", "vendored"}
TEST_NAMES = {"test", "tests", "testing", "unittest", "unittests", "example", "examples", "sample",
              "samples", "demo", "demos", "doc", "docs", "benchmark", "benchmarks", "fuzz"}
CI_NAMES = {".github", ".gitlab", ".ci", ".circleci", "ci", ".devcontainer"}
C_SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")
MAX_BYTES = 1_000_000


@dataclass
class Detection:
    mechanism: str
    path: str            # repo-relative, forward slashes
    line: int            # first matching line, 0 for whole-file or directory evidence
    snippet: str
    path_class: str      # main | test | ci | vendored
    source: str = "rule"
    validated: bool = True
    hits: int = 1        # matching lines in this file
    detail: str = ""

    def to_dict(self):
        return asdict(self)


def path_class(rel: str) -> str:
    parts = [p.lower() for p in rel.split("/")[:-1]]
    if any(p in VENDOR_NAMES for p in parts):
        return "vendored"
    if any(p in CI_NAMES for p in parts):
        return "ci"
    if any(p in TEST_NAMES or p.startswith(("tests_", "test_")) for p in parts):
        return "test"
    return "main"


def _strip_hash_comment(line: str) -> str:
    """Drop a trailing '#' comment, ignoring '#' inside quotes."""
    out, quote = [], None
    for ch in line:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            break
        out.append(ch)
    return "".join(out)


def _read_lines(path: str):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return []
        with open(path, encoding="utf8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def _is_cmake(base, rel):
    return base == "CMakeLists.txt" or base.endswith(".cmake")


def _is_script(base, rel):
    low = base.lower()
    return (low.endswith((".sh", ".bash", ".mk")) or low in ("makefile", "gnumakefile")
            or low.startswith("dockerfile") or low.endswith(".dockerfile") or low == "containerfile")


SCRIPT_RX = [
    ("vcs-clone", re.compile(r"\bgit\s+clone\b")),
    ("download", re.compile(r"\bwget\s+\S")),
    ("download", re.compile(r"\bcurl\s+[^\n]*https?://")),
    ("os-package", re.compile(r"\bapt(-get)?\s+(-\S+\s+)*install\b")),
    ("os-package", re.compile(r"\b(yum|dnf|zypper)\s+(-\S+\s+)*install\b")),
    ("os-package", re.compile(r"\bapk\s+(--\S+\s+)*add\b")),
]

# (mechanism, file selector, content regex or None, strip '#' comments, flags)
CONTENT_RULES = [
    ("cmake_find_package", _is_cmake, r"\b(find_package|pkg_check_modules|pkg_search_module)\s*\(", True),
    # libraries located by hand: direct find_library/find_path calls (outside Find<Name>.cmake modules,
    # which implement find_package) and include/link paths taken from *_ROOT-style environment variables
    ("cmake_manual_lib", lambda b, r: _is_cmake(b, r) and not (b.startswith("Find") and b.endswith(".cmake")),
     r"(\bfind_(library|path)\s*\(|\$ENV\{[A-Za-z0-9_]*(ROOT|HOME|PREFIX)\})", True),
    ("cmake_fetchcontent", _is_cmake, r"\bFetchContent_Declare\s*\(", True),
    ("cmake_externalproject", _is_cmake, r"\bExternalProject_Add\s*\(", True),
    ("cpm_cmake", _is_cmake, r"\bCPM(Add|Find|Declare)Package\s*\(", True),
    ("meson_dependency", lambda b, r: b == "meson.build", r"\bdependency\s*\(", True),
    ("bazel_module", lambda b, r: b == "MODULE.bazel", r"\bbazel_dep\s*\(", True),
    ("bazel_module", lambda b, r: b in ("WORKSPACE", "WORKSPACE.bazel") or b.endswith(".bzl"),
     r"\b(http_archive|git_repository|new_git_repository)\s*\(", True),
    ("autotools_pkgconfig", lambda b, r: b in ("configure.ac", "configure.in"),
     r"\b(PKG_CHECK_MODULES|AC_CHECK_LIB|AC_SEARCH_LIBS)\s*\(", False),
    ("platformio", lambda b, r: b == "platformio.ini", r"^\s*lib_deps\s*=", False),
    ("git_submodule", lambda b, r: b == ".gitmodules", r"^\s*\[submodule\b", False),
    ("cgo", lambda b, r: b.endswith(".go"), r'^\s*(import\s+)?"C"\s*$', False),
    ("rust_build_native", lambda b, r: b == "build.rs", r"\b(cc::Build|cmake::Config|pkg_config::|bindgen::)", False),
    ("rust_build_native", lambda b, r: b == "Cargo.toml", r"^\s*links\s*=", False),
    ("python_native_ext", lambda b, r: b == "setup.py", r"\b(ext_modules|Extension\s*\()", True),
]
CONTENT_RULES = [(m, sel, re.compile(rx, re.I if m.startswith(("cmake", "cpm")) else 0), strip)
                 for m, sel, rx, strip in CONTENT_RULES]

# (mechanism, file-name predicate) - the file's presence is the evidence
FILE_RULES = [
    ("conan_lock", lambda b, r: b == "conan.lock"),
    ("conanfile_txt", lambda b, r: b == "conanfile.txt"),
    ("conanfile_py", lambda b, r: b == "conanfile.py"),
    ("vcpkg_manifest", lambda b, r: b == "vcpkg.json"),
    ("spack", lambda b, r: b in ("spack.lock", "spack.yaml")),
    ("meson_wrap", lambda b, r: b.endswith(".wrap") and "/subprojects/" in "/" + r),
    ("zephyr_west", lambda b, r: b == "west.yml"),
    ("espidf_component", lambda b, r: b == "idf_component.yml"),
    ("yocto_recipe", lambda b, r: b.endswith((".bb", ".bbappend"))),
    ("python_native_ext", lambda b, r: b.endswith(".pyx")),
    ("python_requirements", lambda b, r: fnmatch.fnmatch(b, "*requirements*.txt")),
    ("python_pyproject", lambda b, r: b == "pyproject.toml"),
    ("python_setup_py", lambda b, r: b == "setup.py"),
    ("python_lock", lambda b, r: b in ("Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock")),
    ("rust_cargo_lock", lambda b, r: b == "Cargo.lock"),
    ("rust_cargo_toml", lambda b, r: b == "Cargo.toml"),
    ("go_mod", lambda b, r: b == "go.mod"),
    ("npm_lock", lambda b, r: b in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")),
    ("npm_package_json", lambda b, r: b == "package.json"),
]


def _walk(root: str):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not any(fnmatch.fnmatch(d, p) for p in SKIP_DIR_PATTERNS))
        yield dirpath, dirnames, sorted(filenames)


def _has_c_source(path: str, depth: int = 3, exclude: frozenset = frozenset()) -> bool:
    """True when `path` holds C/C++ sources outside the directories in `exclude` (git submodule paths)."""
    base_depth = path.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) not in exclude]
        if dirpath.count(os.sep) - base_depth >= depth:
            dirnames[:] = []
        if any(f.lower().endswith(C_SOURCE_EXT) for f in filenames):
            return True
    return False


def _submodule_paths(root: str) -> set[str]:
    out = set()
    for line in _read_lines(os.path.join(root, ".gitmodules")):
        m = re.match(r"^\s*path\s*=\s*(\S+)", line)
        if m:
            out.add(m.group(1).strip("/"))
    return out


# ---------------------------------------------------------------- Cargo: which lockfile applies to a manifest
# `rust_cargo_toml` means "Cargo.toml without lock". The lockfile of a package is the Cargo.lock in the root
# of its workspace, or beside its own manifest when it belongs to no workspace. The manifests are read as
# text (no TOML parser is required on Python 3.9, and Cargo is not run), so this is an approximation of what
# Cargo does: `members` and `exclude` of `[workspace]`, `workspace = "..."` of `[package]`, and path
# dependencies of the root and of members are followed; anything else Cargo may do is not.
_TOML_STRING = re.compile(r"\"([^\"]*)\"|'([^']*)'")


def _cargo_manifest(path: str) -> dict:
    """{workspace: bool, members: [...], exclude: [...], package_workspace: str|None, paths: [...]}"""
    tables, name = {"": []}, ""
    for raw in _read_lines(path):
        line = re.sub(r"\s+#.*$|^#.*$", "", raw).rstrip()
        head = re.match(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*$", line)
        if head:
            name = head.group(1)
            tables.setdefault(name, [])
        else:
            tables[name].append(line)
    ws = "\n".join(tables.get("workspace", []))
    inline = re.search(r"^\s*workspace\s*=\s*\{(.*)\}\s*$", "\n".join(tables[""]), flags=re.M)
    if inline:
        ws = inline.group(1)

    def array(key):
        m = re.search(rf"(?:^|[\s,{{]){key}\s*=\s*\[(.*?)\]", ws, flags=re.S)
        return [a or b for a, b in _TOML_STRING.findall(m.group(1))] if m else []

    own = re.search(r"^\s*workspace\s*=\s*[\"']([^\"']+)[\"']", "\n".join(tables.get("package", [])), flags=re.M)
    body = "\n".join(line for key, lines in tables.items() if key != "workspace" for line in lines)
    return {"workspace": "workspace" in tables or bool(inline), "members": array("members"),
            "exclude": array("exclude"), "package_workspace": own.group(1) if own else None,
            "paths": [a or b for a, b in re.findall(r"\bpath\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", body)]}


def _path_matches(rel_dir: str, pattern: str, prefix: bool = False) -> bool:
    """`rel_dir` against a workspace path or glob, one path component at a time (`*` does not cross `/`)."""
    have = [x for x in rel_dir.split("/") if x and x != "."]
    want = [x for x in pattern.replace("\\", "/").split("/") if x and x != "."]
    if len(have) < len(want) or (len(have) > len(want) and not prefix):
        return False
    return all(fnmatch.fnmatchcase(h, w) for h, w in zip(have, want))


def _cargo_without_lock(root: str, manifests: list[str]) -> dict[str, str]:
    """{manifest path: why} for the Cargo.toml files of `manifests` that no Cargo.lock applies to."""
    cache: dict[str, dict] = {}

    def read(rel_dir):
        if rel_dir not in cache:
            path = os.path.join(root, rel_dir.replace("/", os.sep), "Cargo.toml")
            cache[rel_dir] = _cargo_manifest(path) if os.path.isfile(path) else None
        return cache[rel_dir]

    def norm(*parts):
        rel = os.path.normpath(os.path.join(*[p.replace("\\", "/") for p in parts if p] or ["."])).replace(os.sep, "/")
        return "" if rel == "." else rel

    def members_of(ws_dir):
        """Directories of the path dependencies of the workspace root and of its members, inside the workspace."""
        info = read(ws_dir)
        seen, todo = set(), [ws_dir]
        todo += [d for d in cache_dirs if d != ws_dir and _under(d, ws_dir)
                 and any(_path_matches(norm(os.path.relpath(d or ".", ws_dir or ".")), m) for m in info["members"])]
        while todo:
            d = todo.pop()
            if d in seen:
                continue
            seen.add(d)
            for p in (read(d) or {}).get("paths", []):
                target = norm(d, p)
                if not target.startswith("..") and _under(target, ws_dir) and read(target) is not None:
                    todo.append(target)
        return seen

    def _under(d, parent):
        return parent == "" or d == parent or d.startswith(parent + "/")

    cache_dirs = sorted({os.path.dirname(m) for m in manifests})
    member_sets: dict[str, set] = {}

    def workspace_root(d):
        info = read(d)
        if info["workspace"]:
            return d
        if info["package_workspace"]:
            target = norm(d, info["package_workspace"])
            if not target.startswith("..") and (read(target) or {}).get("workspace"):
                return target
        parent = d
        while parent:                                   # the nearest ancestor that is a workspace root decides
            parent = os.path.dirname(parent)
            cand = read(parent)
            if cand and cand["workspace"]:
                rel = norm(os.path.relpath(d, parent or "."))
                if any(_path_matches(rel, e, prefix=True) for e in cand["exclude"]):
                    return d
                if parent not in member_sets:
                    member_sets[parent] = members_of(parent)
                return parent if d in member_sets[parent] else d
        return d

    out = {}
    for m in manifests:
        d = os.path.dirname(m)
        ws = workspace_root(d)
        if not os.path.isfile(os.path.join(root, ws.replace("/", os.sep), "Cargo.lock")):
            out[m] = ("no Cargo.lock beside it" if ws == d else
                      f"member of the workspace at {ws or '.'}/, which has no Cargo.lock")
    return out


def detect(root: str) -> list[Detection]:
    """Return the dependency intake mechanisms found under `root`."""
    root = os.path.abspath(root)
    found: list[Detection] = []
    submods = _submodule_paths(root)
    submod_abs = frozenset(os.path.join(root, p.replace("/", os.sep)) for p in submods)

    for dirpath, dirnames, filenames in _walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir

        # vendored directories: a conventional name holding C/C++ sources, outside another vendored dir
        for d in dirnames:
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d.lower() in VENDOR_NAMES and path_class(rel + "/x") == "vendored" \
                    and path_class(rel) != "vendored" and rel not in submods:
                full = os.path.join(dirpath, d)
                if _has_c_source(full, exclude=submod_abs):
                    found.append(Detection("vendored_dir", rel + "/", 0, "", path_class(rel),
                                           detail="directory with a conventional third-party name that holds C/C++ sources"))

        for fn in filenames:
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            cls = path_class(rel)

            for mech, pred in FILE_RULES:
                if pred(fn, rel):
                    found.append(Detection(mech, rel, 0, "", cls))

            rules = [(m, rx, strip) for m, sel, rx, strip in CONTENT_RULES if sel(fn, rel)]
            script = _is_script(fn, rel)
            if not rules and not script:
                continue
            lines = _read_lines(full)
            for mech, rx, strip in rules:
                first, hits = None, 0
                for n, raw in enumerate(lines, 1):
                    text = _strip_hash_comment(raw) if strip else raw
                    if rx.search(text):
                        hits += 1
                        first = first or (n, raw.strip()[:200])
                if first:
                    detail = ""
                    if mech == "git_submodule":
                        paths = [p for p in submods] if rel == ".gitmodules" else []
                        inited = [p for p in paths if os.path.isdir(os.path.join(root, p))
                                  and os.listdir(os.path.join(root, p))]
                        if paths:
                            detail = ("checked out" if len(inited) == len(paths)
                                      else "not checked out" if not inited else "partly checked out")
                    found.append(Detection(mech, rel, first[0], first[1], cls, hits=hits, detail=detail))
            if script:
                kinds, first, hits = set(), None, 0
                for n, raw in enumerate(lines, 1):
                    text = _strip_hash_comment(raw)
                    for kind, rx in SCRIPT_RX:
                        if rx.search(text):
                            kinds.add(kind)
                            hits += 1
                            first = first or (n, raw.strip()[:200])
                            break
                if first:
                    found.append(Detection("script_fetch", rel, first[0], first[1], cls, hits=hits,
                                           detail=", ".join(sorted(kinds))))
    # "Cargo.toml without lock": keep the manifests that no Cargo.lock applies to (see above)
    unlocked = _cargo_without_lock(root, [d.path for d in found if d.mechanism == "rust_cargo_toml"])
    kept = []
    for d in found:
        if d.mechanism == "rust_cargo_toml":
            if d.path not in unlocked:
                continue
            d.detail = unlocked[d.path]
        kept.append(d)
    return kept
