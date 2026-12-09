import os

import pytest

from sbomcheck import detect_rules
from sbomcheck.detect_rules import path_class


def make(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf8") as fh:
            fh.write(text)


def mechs(root, cls="main"):
    return {d.mechanism for d in detect_rules.detect(root) if d.path_class == cls}


# one minimal repository per mechanism: (files, expected mechanism)
CASES = [
    ({"conan.lock": "{}"}, "conan_lock"),
    ({"conanfile.txt": "[requires]\nzlib/1.3\n"}, "conanfile_txt"),
    ({"conanfile.py": "from conan import ConanFile\n"}, "conanfile_py"),
    ({"vcpkg.json": '{"dependencies": ["fmt"]}'}, "vcpkg_manifest"),
    ({"CMakeLists.txt": "find_package(CURL 7.84 REQUIRED)\n"}, "cmake_find_package"),
    ({"CMakeLists.txt": "pkg_check_modules(GLIB REQUIRED glib-2.0)\n"}, "cmake_find_package"),
    ({"CMakeLists.txt": "find_library(IOT_LIB iot PATHS /opt/x/lib)\n"}, "cmake_manual_lib"),
    ({"CMakeLists.txt": "include_directories($ENV{OPENSSL3_ROOT}/include)\n"}, "cmake_manual_lib"),
    ({"cmake/deps.cmake": "FetchContent_Declare(fmt GIT_REPOSITORY https://x/fmt GIT_TAG 10.2.1)\n"}, "cmake_fetchcontent"),
    ({"CMakeLists.txt": "ExternalProject_Add(zlib URL https://x/zlib.tar.gz)\n"}, "cmake_externalproject"),
    ({"CMakeLists.txt": 'CPMAddPackage("gh:fmtlib/fmt#10.2.1")\n'}, "cpm_cmake"),
    ({".gitmodules": '[submodule "nng"]\n\tpath = nng\n\turl = https://x/nng\n'}, "git_submodule"),
    ({"third_party/zlib/zlib.c": "int x;\n"}, "vendored_dir"),
    ({"meson.build": "d = dependency('glib-2.0')\n"}, "meson_dependency"),
    ({"subprojects/zlib.wrap": "[wrap-file]\n"}, "meson_wrap"),
    ({"MODULE.bazel": 'bazel_dep(name = "abseil-cpp", version = "20240116.0")\n'}, "bazel_module"),
    ({"WORKSPACE": 'http_archive(name = "zlib", urls = ["https://x"])\n'}, "bazel_module"),
    ({"configure.ac": "PKG_CHECK_MODULES([GLIB], [glib-2.0])\n"}, "autotools_pkgconfig"),
    ({"west.yml": "manifest:\n  projects: []\n"}, "zephyr_west"),
    ({"main/idf_component.yml": "dependencies:\n  idf: '>=5.0'\n"}, "espidf_component"),
    ({"platformio.ini": "[env:x]\nlib_deps =\n  bblanchon/ArduinoJson\n"}, "platformio"),
    ({"recipes/foo/foo.bb": 'DEPENDS = "openssl"\n'}, "yocto_recipe"),
    ({"scripts/setup.sh": "git clone https://x/lib.git\n"}, "script_fetch"),
    ({"Dockerfile": "RUN apt-get install -y libssl-dev\n"}, "script_fetch"),
    ({"Makefile": "deps:\n\twget https://x/y.tar.gz\n"}, "script_fetch"),
    ({"pkg/x.go": 'package x\n\nimport "C"\n'}, "cgo"),
    ({"build.rs": "fn main() { cc::Build::new().file(\"a.c\").compile(\"a\"); }\n"}, "rust_build_native"),
    ({"setup.py": "setup(ext_modules=[Extension('a', ['a.c'])])\n"}, "python_native_ext"),
    ({"requirements-dev.txt": "pytest\n"}, "python_requirements"),
    ({"go.mod": "module x\n"}, "go_mod"),
    ({"Cargo.lock": "version = 3\n"}, "rust_cargo_lock"),
    ({"package-lock.json": "{}"}, "npm_lock"),
]


@pytest.mark.parametrize("files,expected", CASES, ids=[c[1] + "-" + next(iter(c[0])) for c in CASES])
def test_each_mechanism_is_detected(tmp_path, files, expected):
    make(tmp_path, files)
    assert expected in mechs(str(tmp_path))


def test_commented_out_statements_are_ignored(tmp_path):
    make(tmp_path, {"CMakeLists.txt": "# FetchContent_Declare(fmt)\n  # find_package(X)\nproject(p)\n",
                    "run.sh": "# git clone https://x/y\necho hi\n"})
    assert mechs(str(tmp_path)) == set()


def test_hash_inside_string_is_not_a_comment(tmp_path):
    make(tmp_path, {"CMakeLists.txt": 'CPMAddPackage("gh:fmtlib/fmt#10.2.1")\n'})
    assert "cpm_cmake" in mechs(str(tmp_path))


def test_cmake_commands_are_case_insensitive(tmp_path):
    make(tmp_path, {"CMakeLists.txt": "FIND_PACKAGE (LIBYAML REQUIRED)\n"})
    assert "cmake_find_package" in mechs(str(tmp_path))


def test_find_package_handle_standard_args_is_not_find_package(tmp_path):
    make(tmp_path, {"cmake/FindIOT.cmake": "find_library(IOT_LIBRARY iot)\n"
                                           "find_package_handle_standard_args(IOT DEFAULT_MSG IOT_LIBRARY)\n"})
    assert mechs(str(tmp_path)) == set()   # Find<Name>.cmake implements find_package; not a separate mechanism


def test_path_classes(tmp_path):
    assert path_class("src/CMakeLists.txt") == "main"
    assert path_class("tests/unit/CMakeLists.txt") == "test"
    assert path_class("tests_hw/groups/a/setup.py") == "test"
    assert path_class("docs/requirements.txt") == "test"
    assert path_class(".github/workflows/build.sh") == "ci"
    assert path_class("C/thirdparty/rapidjson/.gitmodules") == "vendored"
    make(tmp_path, {"tests/CMakeLists.txt": "find_package(GTest)\n",
                    "third_party/x/CMakeLists.txt": "find_package(ZLIB)\nint.c", "third_party/x/a.c": "int a;"})
    root = str(tmp_path)
    assert "cmake_find_package" not in mechs(root, "main")
    assert "cmake_find_package" in mechs(root, "test")
    assert "cmake_find_package" in mechs(root, "vendored")
    assert "vendored_dir" in mechs(root, "main")


def test_vendor_named_directory_without_sources_is_not_vendored(tmp_path):
    make(tmp_path, {"docs/extension/external/readme.md": "text", "external/notes.txt": "text"})
    assert "vendored_dir" not in {d.mechanism for d in detect_rules.detect(str(tmp_path))}


def test_submodule_path_is_not_also_reported_as_vendored(tmp_path):
    make(tmp_path, {".gitmodules": '[submodule "e"]\n\tpath = extern\n\turl = https://x/e\n', "extern/a.c": "int a;"})
    found = mechs(str(tmp_path))
    assert "git_submodule" in found and "vendored_dir" not in found


def test_detection_records_location_not_dependencies(tmp_path):
    make(tmp_path, {"CMakeLists.txt": "project(p)\nfind_package(A)\nfind_package(B)\nfind_package(C)\n"})
    (d,) = [x for x in detect_rules.detect(str(tmp_path)) if x.mechanism == "cmake_find_package"]
    assert (d.path, d.line, d.hits) == ("CMakeLists.txt", 2, 3)


def test_vendor_directory_holding_only_submodules_is_not_vendored(tmp_path):
    make(tmp_path, {".gitmodules": '[submodule "j"]\n\tpath = extern/jwt\n\turl = https://x/j\n',
                    "extern/jwt/jwt.c": "int a;"})
    found = mechs(str(tmp_path))
    assert "git_submodule" in found and "vendored_dir" not in found
    make(tmp_path, {"extern/copied/lib.c": "int b;"})
    assert "vendored_dir" in mechs(str(tmp_path))
