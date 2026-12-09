"""Catalog of dependency intake mechanisms.

A mechanism is one way a project brings in third-party code. The checker only
records WHICH mechanisms a repository uses and WHERE; it never lists the
dependencies declared through them.

Fields
  id            stable identifier, shared with data/tool_support.yaml
  label / zh    display names
  ecosystem     cpp | iot | python | rust | go | npm
  kind          file      - a manifest with a fixed file name
                in-file   - a statement inside a build file
                directory - third-party code copied into the tree
                script    - a download or install command in a script
  examples      file names used to match a generator's declared file patterns
  code_in_tree  True  - the dependency source sits in the working tree
                False - it is fetched or installed later, so before build the
                        tree holds no license text or binaries for it
                None  - depends on the project
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Mechanism:
    id: str
    label: str
    zh: str
    ecosystem: str
    kind: str
    examples: tuple = field(default_factory=tuple)
    code_in_tree: bool | None = False


def _m(*a, **k):
    return Mechanism(*a, **k)


CATALOG: tuple[Mechanism, ...] = (
    # ---- C/C++ package managers
    _m("conan_lock", "Conan lockfile", "Conan lock 文件", "cpp", "file", ("conan.lock",)),
    _m("conanfile_txt", "Conan manifest (txt)", "Conan 清单（txt）", "cpp", "file", ("conanfile.txt",)),
    _m("conanfile_py", "Conan manifest (py)", "Conan 清单（py）", "cpp", "file", ("conanfile.py",)),
    _m("vcpkg_manifest", "vcpkg manifest", "vcpkg 清单", "cpp", "file", ("vcpkg.json",)),
    _m("spack", "Spack lockfile", "Spack lock 文件", "cpp", "file", ("spack.lock",)),
    # ---- C/C++ build-system statements
    _m("cmake_find_package", "CMake find_package / pkg-config", "CMake find_package / pkg-config", "cpp", "in-file"),
    _m("cmake_manual_lib", "CMake manually located library (find_library / env path)",
       "CMake 手工定位的库（find_library / 环境变量路径）", "cpp", "in-file"),
    _m("cmake_fetchcontent", "CMake FetchContent", "CMake FetchContent", "cpp", "in-file"),
    _m("cmake_externalproject", "CMake ExternalProject", "CMake ExternalProject", "cpp", "in-file"),
    _m("cpm_cmake", "CPM.cmake", "CPM.cmake", "cpp", "in-file"),
    _m("meson_dependency", "Meson dependency()", "Meson dependency()", "cpp", "in-file"),
    _m("meson_wrap", "Meson wrap", "Meson wrap", "cpp", "file", ("subprojects/*.wrap",)),
    _m("bazel_module", "Bazel modules / WORKSPACE", "Bazel 模块 / WORKSPACE", "cpp", "file", ("MODULE.bazel",)),
    _m("autotools_pkgconfig", "autotools library checks", "autotools 库检查", "cpp", "in-file"),
    # ---- source brought into or next to the tree
    _m("git_submodule", "git submodule", "git submodule", "cpp", "file", (".gitmodules",), code_in_tree=None),
    _m("vendored_dir", "vendored source directory", "vendored 源码目录", "cpp", "directory", code_in_tree=True),
    # ---- IoT build systems
    _m("zephyr_west", "Zephyr west manifest", "Zephyr west 清单", "iot", "file", ("west.yml",)),
    _m("espidf_component", "ESP-IDF component manifest", "ESP-IDF 组件清单", "iot", "file", ("idf_component.yml",)),
    _m("platformio", "PlatformIO lib_deps", "PlatformIO lib_deps", "iot", "in-file"),
    _m("yocto_recipe", "Yocto recipe", "Yocto recipe", "iot", "file", ("*.bb",)),
    # ---- long tail
    _m("script_fetch", "download or install in scripts", "脚本里的下载或安装命令", "cpp", "script"),
    _m("custom_manifest", "project-specific manifest", "项目自定义清单", "cpp", "file"),
    # ---- native code reached through another language
    _m("cgo", "Go cgo", "Go cgo", "cpp", "in-file"),
    _m("rust_build_native", "Rust build script linking native code", "Rust 构建脚本链接原生代码", "cpp", "in-file"),
    _m("python_native_ext", "Python native extension", "Python 原生扩展", "cpp", "in-file"),
    # ---- other ecosystems (thin support)
    _m("python_requirements", "Python requirements file", "Python requirements 文件", "python", "file", ("requirements.txt",)),
    _m("python_pyproject", "Python pyproject.toml", "Python pyproject.toml", "python", "file", ("pyproject.toml",)),
    _m("python_setup_py", "Python setup.py", "Python setup.py", "python", "file", ("setup.py",)),
    _m("python_lock", "Python lockfile", "Python lock 文件", "python", "file",
       ("Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock")),
    _m("rust_cargo_lock", "Cargo.lock", "Cargo.lock", "rust", "file", ("Cargo.lock",)),
    _m("rust_cargo_toml", "Cargo.toml without lock", "仅有 Cargo.toml", "rust", "file", ("Cargo.toml",)),
    _m("go_mod", "go.mod", "go.mod", "go", "file", ("go.mod",)),
    _m("npm_lock", "npm/yarn/pnpm lockfile", "npm/yarn/pnpm lock 文件", "npm", "file",
       ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")),
    _m("npm_package_json", "package.json without lock", "仅有 package.json", "npm", "file", ("package.json",)),
)

BY_ID = {m.id: m for m in CATALOG}

# Which declared values mean "the generator does not cover this before build".
GAP_VALUES = ("not-declared", "no", "needs-build", "not-in-dir-scan")

DECLARED_ZH = {
    "yes": "声明支持",
    "partial": "部分支持",
    "needs-build": "需要构建树",
    "no": "明确不解析",
    "not-declared": "未声明",
    "not-in-dir-scan": "仅镜像扫描",
    "unknown-tool": "无该工具数据",
}


def norm_ecosystem(name: str | None) -> str:
    """Map the ecosystem names used by different tools' docs onto ours."""
    s = (name or "").strip().lower()
    if s in ("c++", "c/c++", "c", "cpp"):
        return "cpp"
    if s.startswith("python"):
        return "python"
    if s.startswith("go"):
        return "go"
    if s.startswith("rust"):
        return "rust"
    if s.startswith("node") or s.startswith("javascript"):
        return "npm"
    return s
