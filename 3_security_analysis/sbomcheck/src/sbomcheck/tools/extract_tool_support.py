#!/usr/bin/env python3
"""Extract, per tool version, the dependency files an SBOM generator's OFFICIAL
documentation declares it can parse.

Sources (read from the tool's own repository at the release tag):
  syft   : syft/pkg/cataloger/*/capabilities.yaml   (capability declarations)
  trivy  : docs/guide/coverage/language/*.md        (language coverage docs)
  cdxgen : docs/PROJECT_TYPES.md                    (supported project types)
  ort    : website/docs/tools/analyzer.md           (supported package managers), with the
           definition files each package manager plugin declares (globsForDefinitionFiles in
           plugins/package-managers/*/src/main/kotlin) and the package managers the Analyzer
           enables by default (model/src/main/kotlin/config/AnalyzerConfiguration.kt)
  scancodeio : the pipeline inspect_packages (scanpipe/pipelines/inspect_packages.py), the
           ScanCode Toolkit version pyproject.toml pins, and that version's supported package
           parsers page (docs/source/reference/scancode-supported-packages.rst), limited to the
           application package handlers the pipeline calls

Usage:
  python3 -m sbomcheck.tools.extract_tool_support --cache /tmp/tooldocs \
      --out src/sbomcheck/data/tool_support.yaml \
      syft@v1.54.1 syft@v1.57.1 trivy@v0.76.0 cdxgen@v12.8.6

  # add or replace single versions and leave every other entry of the table as it is:
  python3 -m sbomcheck.tools.extract_tool_support --cache /tmp/tooldocs --merge \
      --out src/sbomcheck/data/tool_support.yaml ort@99.0.0 scancodeio@v38.2.0

Nothing from the cloned repositories is executed; files are only read.
Requires: git, PyYAML.
"""
import argparse, datetime, fnmatch, glob, os, re, subprocess, sys
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from sbomcheck.mechanisms import CATALOG, norm_ecosystem  # noqa: E402

TOOLS = {
    "syft": {
        "repo": "anchore/syft",
        "sparse": ["/syft/pkg/cataloger/*/capabilities.yaml", "/internal/capabilities/README.md", "/README.md"],
        "doc_kind": "per-cataloger capability declarations (capabilities.yaml) in the official repository",
    },
    "trivy": {
        "repo": "aquasecurity/trivy",
        "sparse": ["/docs/guide/*", "/README.md"],
        "doc_kind": "official documentation, language coverage pages",
    },
    "cdxgen": {
        "repo": "cdxgen/cdxgen",
        "sparse": ["/docs/*.md", "/README.md"],
        "doc_kind": "official documentation, supported project types page",
    },
    "ort": {
        "repo": "oss-review-toolkit/ort",
        "sparse": ["/README.md", "/website/docs/**/*.md", "/plugins/package-managers/*/src/main/kotlin/*.kt",
                   "/plugins/package-managers/*/src/main/kotlin/**/*.kt",
                   "/model/src/main/kotlin/config/AnalyzerConfiguration.kt"],
        "doc_kind": "official documentation, Analyzer page (supported package managers), with the definition files "
                    "each package manager plugin declares in the official repository",
        "doc_globs": ["README.md", "website/docs/**/*.md"],
        # names an SBOM gives the tool (CycloneDX metadata.tools, SPDX creators)
        "names": ["ort", "oss review toolkit"],
    },
    "scancodeio": {
        "repo": "aboutcode-org/scancode.io",
        "sparse": ["/README.rst", "/pyproject.toml", "/docs/*.rst", "/scanpipe/pipelines/inspect_packages.py",
                   "/scanpipe/pipes/scancode.py"],
        "doc_kind": "the inspect_packages pipeline of the official repository and the supported package parsers "
                    "page of the ScanCode Toolkit version it pins",
        "doc_globs": ["README.rst", "docs/*.rst"],
        "names": ["scancodeio", "scancode.io"],
    },
}
# Read for ScanCode.io only (the version its pyproject.toml pins); not a generator of its own.
TOOLKIT = {
    "repo": "aboutcode-org/scancode-toolkit",
    "sparse": ["/README.rst", "/src/scancode/api.py", "/src/packagedcode/*.py",
               "/docs/source/reference/scancode-supported-packages.rst"],
}
SCANCODEIO_PIPELINE = "inspect_packages:StaticResolver"      # the pipeline sbomcheck runs (generators.py)


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def ensure_checkout(cache, tool, tag, spec=None):
    spec = spec or TOOLS[tool]
    d = os.path.join(cache, f"{tool}-{tag.lstrip('v')}")
    if not os.path.isdir(os.path.join(d, ".git")):
        git("clone", "-q", "--depth", "1", "--branch", tag, "--filter=blob:none", "--no-checkout",
            f"https://github.com/{spec['repo']}.git", d)
    git("sparse-checkout", "set", "--no-cone", *spec["sparse"], cwd=d)
    git("checkout", "-q", "HEAD", cwd=d)
    return d, git("rev-parse", "HEAD", cwd=d)


# ---------------------------------------------------------------- syft
def _license(caps):
    for c in caps or []:
        if (c.get("name") or c.get("field")) == "license":
            if c.get("conditions"):
                opts = sorted({k for cond in c["conditions"] for k in (cond.get("when") or {})})
                return ("yes" if c.get("default") else "conditional"), "needs option: " + ", ".join(opts)
            return ("yes" if c.get("default") else "no"), ""
    return None, ""


def parse_syft(root):
    entries, sources = [], []
    for f in sorted(glob.glob(os.path.join(root, "syft/pkg/cataloger/*/capabilities.yaml"))):
        rel = os.path.relpath(f, root)
        sources.append(rel)
        with open(f, encoding="utf8") as fh:
            doc = yaml.safe_load(fh) or {}
        for cat in doc.get("catalogers") or []:
            sel = cat.get("selectors") or []
            base = {"ecosystem": cat.get("ecosystem"), "unit": cat.get("name"),
                    "dir_scan_default": "directory" in sel, "source": rel}
            if cat.get("type") == "generic":
                for p in cat.get("parsers") or []:
                    det = p.get("detector") or {}
                    lic, note = _license(p.get("capabilities"))
                    entries.append({**base, "match": det.get("method"), "patterns": det.get("criteria") or [],
                                    "purl_types": p.get("purl_types") or [], "license": lic, "note": note})
            else:
                lic, note = _license(cat.get("capabilities"))
                for det in cat.get("detectors") or [{}]:
                    entries.append({**base, "match": det.get("method"), "patterns": det.get("criteria") or [],
                                    "purl_types": cat.get("purl_types") or [], "license": lic, "note": note})
    return entries, sources, []


# ---------------------------------------------------------------- markdown helpers
def _clean(cell):
    cell = re.sub(r"\[\^\d+\]", "", cell)                 # footnote refs
    cell = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell)   # [text](url)
    cell = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r"\1", cell)  # [text][ref]
    return cell.replace("\\*", "*").strip()


def _tables(path):
    """Yield (header_cells, [row_cells]) for each markdown table; cells are raw strings."""
    with open(path, encoding="utf8") as fh:
        lines = fh.read().splitlines()
    i = 0
    while i < len(lines):
        if lines[i].lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            split = lambda s: [c.strip() for c in s.strip().strip("|").split("|")]
            header, rows, i = split(lines[i]), [], i + 2
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append(split(lines[i])); i += 1
            yield header, rows
        else:
            i += 1


def _footnotes(path):
    with open(path, encoding="utf8") as fh:
        return dict(re.findall(r"^\[\^(\d+)\]:\s*(.+)$", fh.read(), flags=re.M))


def _mark(cell):
    c = _clean(cell)
    if "✓" in cell or "✅" in cell:
        return "conditional" if (re.search(r"\[\^\d+\]|\]\(", cell) or c not in ("✓", "✅")) else "yes"
    return "no" if c in ("-", "") else c


# ---------------------------------------------------------------- trivy
def parse_trivy(root):
    base = os.path.join(root, "docs/guide/coverage/language")
    idx = os.path.join(base, "index.md")
    notes = _footnotes(idx)
    entries, lang = [], None
    for header, rows in _tables(idx):
        h = [_clean(x).lower() for x in header]
        if "file" not in h or "filesystem" not in h:
            continue
        col = {name: h.index(name) for name in ("language", "file", "image", "rootfs", "filesystem", "repository")}
        for r in rows:
            r = r + [""] * (len(h) - len(r))
            lang = _clean(r[col["language"]]) or lang
            raw = r[col["file"]]
            fn = "; ".join(notes[n] for n in re.findall(r"\[\^(\d+)\]", raw) if n in notes)
            pre = any("✅" in r[col[k]] for k in ("filesystem", "repository"))
            entries.append({"ecosystem": lang, "unit": lang, "patterns": [_clean(raw)],
                            "dir_scan_default": pre,
                            "targets": [k for k in ("image", "rootfs", "filesystem", "repository") if "✅" in r[col[k]]],
                            "license": None, "note": fn, "source": "docs/guide/coverage/language/index.md"})
    lic = []
    for f in sorted(glob.glob(os.path.join(base, "*.md"))):
        if f.endswith("index.md"):
            continue
        fnotes = _footnotes(f)
        for header, rows in _tables(f):
            h = [_clean(x).lower() for x in header]
            if "license" in h and "sbom" in h:
                for r in rows:
                    raw = r[h.index("license")]
                    lic.append({"page": os.path.basename(f), "kind": _clean(header[0]), "name": _clean(r[0]),
                                "sbom": _mark(r[h.index("sbom")]), "license": _mark(raw),
                                "note": "; ".join(fnotes[n] for n in re.findall(r"\[\^(\d+)\]", raw) if n in fnotes)})
    srcs = ["docs/guide/coverage/language/" + os.path.basename(f) for f in sorted(glob.glob(os.path.join(base, "*.md")))]
    return entries, srcs, lic


# ---------------------------------------------------------------- cdxgen
def parse_cdxgen(root):
    path = os.path.join(root, "docs/PROJECT_TYPES.md")
    entries = []
    for header, rows in _tables(path):
        h = [_clean(x).lower() for x in header]
        if not h or not h[0].startswith("language"):
            continue
        for r in rows:
            r = r + [""] * (5 - len(r))
            fmt = r[2].replace("\\*", "*")
            pats = re.findall(r"`([^`]+)`", fmt)
            entries.append({"ecosystem": _clean(r[0]), "unit": _clean(r[0]),
                            "project_types": re.findall(r"`([^`]+)`", r[1]),
                            "patterns": pats, "patterns_text": _clean(r[2]),
                            "dir_scan_default": None, "license": None,
                            "note": "evidence: " + _clean(r[3]) if _clean(r[3]) else "",
                            "transitives": _clean(r[4]) or None, "source": "docs/PROJECT_TYPES.md"})
    return entries, ["docs/PROJECT_TYPES.md"], []



# ---------------------------------------------------------------- ort
ORT_ANALYZER = "website/docs/tools/analyzer.md"
ORT_CONFIG = "model/src/main/kotlin/config/AnalyzerConfiguration.kt"
ORT_PM = "plugins/package-managers"
_KT_STRING = r'"(?:[^"\\]|\\.)*"'
_KT_LIST = r"listOf\((?:[^()]|\([^()]*\))*\)"


def _key(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _ort_listed(root):
    """{key: (language group, line, stated limitations)} for the package managers the Analyzer page lists."""
    listed, group, group_line, linked, on = {}, "", 0, True, False
    with open(os.path.join(root, ORT_ANALYZER), encoding="utf8") as fh:
        lines = fh.read().splitlines()
    for n, line in enumerate(lines + ["#"], 1):
        if "following package managers" in line:
            on = True
            continue
        if not on:
            continue
        top = re.match(r"^\* (.+?)\s*$", line)
        if top or line.startswith("#"):
            if group and not linked:              # a group without links is the entry itself ("Unmanaged")
                listed.setdefault(_key(group), (group, group_line, ""))
            if not top:
                break
            group, group_line, linked = top.group(1), n, False
            continue
        lim = re.search(r"\((limitations?: .*)\)\s*$", line.strip())
        for name in re.findall(r"\[([^\]]+)\]\(", line.split("(limitation")[0]):
            linked = True
            listed.setdefault(_key(name), (group, n, _clean(lim.group(1)) if lim else ""))
    return listed


def _ort_find(listed, *names):
    keys = [_key(x) for x in names if x]
    for k in keys:
        if k in listed:
            return listed[k]
    for lk, v in listed.items():     # "Conan 1.x and 2.x" for Conan, "Yarn 1" for Yarn, "Gradle" for Gradle Inspector
        if any(lk.startswith(k) or k.startswith(lk) for k in keys):
            return v
    return None


def _kt_strings(expr, consts, depth=0):
    """String values of a Kotlin list expression: literals, `$NAME` templates and named constants."""
    out = []
    for tok in re.findall(_KT_STRING + r"|//[^\n]*|[A-Za-z_][\w.]*", expr):
        if tok.startswith("//") or tok in ("listOf", "emptyList", "String"):
            continue
        if tok.startswith('"'):
            out.append(re.sub(r"\$\{?([A-Z_][A-Z0-9_]*)\}?",
                              lambda m: (_kt_strings(consts.get(m.group(1), ""), consts, depth + 1) or [m.group(0)])[0],
                              tok[1:-1]))
        elif tok.split(".")[-1] in consts and depth < 4:
            out += _kt_strings(consts[tok.split(".")[-1]], consts, depth + 1)
    return out


def parse_ort(root):
    listed = _ort_listed(root)
    with open(os.path.join(root, ORT_CONFIG), encoding="utf8") as fh:
        cfg = fh.read()
    m = re.search(r"val enabledPackageManagers: List<String> = listOf\(([^)]*)\)", cfg)
    enabled = re.findall(r'"([^"]+)"', m.group(1))
    enabled_at = f"{ORT_CONFIG}:{cfg[:m.start()].count(chr(10)) + 1}"
    files = sorted(glob.glob(os.path.join(root, ORT_PM, "*/src/main/kotlin/**/*.kt"), recursive=True))
    texts, consts = {}, {}
    for f in files:
        with open(f, encoding="utf8") as fh:
            texts[f] = fh.read()
        for name, value in re.findall(r"val\s+([A-Z][A-Z0-9_]+)\s*=\s*(" + _KT_STRING + "|" + _KT_LIST + ")", texts[f]):
            consts.setdefault(name, value)
    entries, sources = [], [ORT_ANALYZER, ORT_CONFIG]
    for f in files:
        text, rel = texts[f], os.path.relpath(f, root)
        m = re.search(r"override val globsForDefinitionFiles\s*=\s*(" + _KT_LIST + r"|[^\n]+)", text)
        if not m:
            continue
        head = text[:m.start()]
        plugin = re.findall(r"@OrtPlugin\((.*?)\)\s*\n\s*(?:\w+\s+)*class\s+(\w+)", head, flags=re.S)
        if not plugin:
            continue
        args, cls = plugin[-1]
        pid = (re.search(r'\bid\s*=\s*"([^"]+)"', args) or [None, cls])[1]
        display = (re.search(r'displayName\s*=\s*"([^"]+)"', args) or [None, cls])[1]
        doc = _ort_find(listed, pid, display)
        sources.append(rel)
        entries.append({"ecosystem": doc[0].replace(" ", "") if doc else "",
                        "unit": f"{display}; analyzer.md:{doc[1]}" if doc else display,
                        "plugin_id": pid, "patterns": _kt_strings(m.group(1), consts),
                        "dir_scan_default": pid.lower() in {e.lower() for e in enabled},
                        "listed_in_docs": f"{ORT_ANALYZER}:{doc[1]}" if doc else None,
                        "limitations": doc[2] if doc else "", "license": None, "note": "",
                        "source": f"{rel}:{head.count(chr(10)) + 1}"})
    extra = {"analyzer": {"enabled_by_default": enabled, "source": enabled_at,
                          "meaning": "dir_scan_default of an entry says whether the Analyzer enables that package "
                                     "manager without further configuration"}}
    return entries, sources, [], extra


# ---------------------------------------------------------------- scancode.io
TK_PAGE = "docs/source/reference/scancode-supported-packages.rst"
TK_COLUMNS = ["Description", "Path Patterns", "Package type", "Supported OS for detection", "Datasource ID",
              "Primary Language", "Documentation URL"]


def _line(path, regex, start=1):
    """Number of the first line at or after `start` that matches, or fail: the evidence chain must hold."""
    with open(path, encoding="utf8") as fh:
        for n, line in enumerate(fh, 1):
            if n >= start and re.search(regex, line):
                return n
    sys.exit(f"{path}: no line matches {regex!r}; the pipeline is no longer built as this extractor assumes")


def _toolkit_application_ids(tk):
    """Datasource ids of the handlers in packagedcode.APPLICATION_PACKAGE_DATAFILE_HANDLERS."""
    with open(os.path.join(tk, "src/packagedcode/__init__.py"), encoding="utf8") as fh:
        init = fh.read()
    ids, unresolved = set(), []
    for block in re.findall(r"APPLICATION_PACKAGE_DATAFILE_HANDLERS \+?= \[(.*?)\]", init, flags=re.S):
        for mod, cls in re.findall(r"^\s*(\w+)\.(\w+),", block, flags=re.M):
            with open(os.path.join(tk, "src/packagedcode", mod + ".py"), encoding="utf8") as fh:
                body = re.search(rf"^class {cls}\(.*?(?=^class |\Z)", fh.read(), flags=re.S | re.M)
            found = body and re.search(r"^\s+datasource_id = ['\"]([^'\"]+)['\"]", body.group(0), flags=re.M)
            if found:
                ids.add(found.group(1))
            else:
                unresolved.append(f"{mod}.{cls}")
    return ids, unresolved


def parse_scancodeio(root):
    cache = os.path.dirname(root)
    pin_line = _line(os.path.join(root, "pyproject.toml"), r'"scancode-toolkit(\[[^\]]*\])?==')
    with open(os.path.join(root, "pyproject.toml"), encoding="utf8") as fh:
        tk_version = re.search(r'"scancode-toolkit(?:\[[^\]]*\])?==([^"]+)"', fh.read()).group(1)
    tk_tag = "v" + tk_version
    tk, tk_commit = ensure_checkout(cache, "scancode-toolkit", tk_tag, TOOLKIT)
    pipe, pipes = "scanpipe/pipelines/inspect_packages.py", "scanpipe/pipes/scancode.py"
    P, S = os.path.join(root, pipe), os.path.join(root, pipes)
    api, init = os.path.join(tk, "src/scancode/api.py"), os.path.join(tk, "src/packagedcode/__init__.py")
    call = _line(P, r"scancode\.scan_for_application_packages\(")
    api_def = _line(api, r"^def get_package_data\(")
    tkref = f"scancode-toolkit@{tk_tag}"
    at = {      # line numbers first: an f-string may not hold a backslash before Python 3.12
        "no_resolve": _line(P, "does not resolve dependencies"), "parsers": _line(P, "available_package_parsers"),
        "compiled": _line(P, r"compiled=self\.scan_binaries", call),
        "static": _line(P, r"@optional_step\(.StaticResolver.\)"),
        "api": _line(S, r"scancode_api\.get_package_data"),
        "application": _line(api, "application=True", api_def), "system": _line(api, "system=False", api_def),
        "handlers": _line(init, "^APPLICATION_PACKAGE_DATAFILE_HANDLERS = "),
    }
    evidence = [
        {"at": f"pyproject.toml:{pin_line}", "shows": f"ScanCode.io pins scancode-toolkit=={tk_version}"},
        {"at": f"{pipe}:{at['no_resolve']}",
         "shows": "the pipeline reads package manifests and lockfiles and does not resolve dependencies"},
        {"at": f"{pipe}:{at['parsers']}",
         "shows": "the pipeline refers to the ScanCode Toolkit list of package parsers for the supported files"},
        {"at": f"{pipe}:{call}", "shows": "its package step calls scanpipe.pipes.scancode.scan_for_application_packages"},
        {"at": f"{pipe}:{at['compiled']}",
         "shows": "compiled binaries are scanned only with the optional step Compiled, which sbomcheck does not select"},
        {"at": f"{pipe}:{at['static']}",
         "shows": "the optional step StaticResolver relates packages from lockfiles and manifests"},
        {"at": f"{pipes}:{at['api']}",
         "shows": "scan_for_application_packages runs the ScanCode Toolkit function scancode.api.get_package_data"},
        {"at": f"{tkref}:src/scancode/api.py:{at['application']}",
         "shows": "get_package_data uses application package handlers by default"},
        {"at": f"{tkref}:src/scancode/api.py:{at['system']}",
         "shows": "and no system package handlers unless asked; ScanCode.io does not ask"},
        {"at": f"{tkref}:src/packagedcode/__init__.py:{at['handlers']}",
         "shows": "the list of application package handlers"},
    ]
    app_ids, unresolved = _toolkit_application_ids(tk)
    rows, cur = [], None
    with open(os.path.join(tk, TK_PAGE), encoding="utf8") as fh:
        for n, line in enumerate(fh, 1):
            if line.startswith("   * - "):
                cur = {"line": n, "cells": [line[7:].strip()]}
                rows.append(cur)
            elif line.startswith("     - ") and cur is not None:
                cur["cells"].append(line[7:].strip())
            elif line.startswith("       ") and line.strip() and cur is not None:
                cur["cells"][-1] += " " + line.strip()          # a cell continued on the next line
    if not rows or rows[0]["cells"] != TK_COLUMNS:
        sys.exit(f"{TK_PAGE}: the table does not have the expected columns")
    entries, skipped = [], 0
    for r in rows[1:]:
        desc, pats, ptype, _os, dsid, lang, _url = (r["cells"] + [""] * 7)[:7]
        dsid = dsid.strip("`")
        if dsid not in app_ids:
            skipped += 1
            continue
        entries.append({"ecosystem": "" if lang == "None" else lang, "unit": dsid, "description": desc,
                        "package_type": ptype.strip("`"), "patterns": re.findall(r"``([^`]+)``", pats),
                        "dir_scan_default": True, "license": None, "note": "",
                        "source": f"{tkref}:{TK_PAGE}:{r['line']}"})
    extra = {"pipeline": SCANCODEIO_PIPELINE,
             "depends_on": {"scancode-toolkit": {"version": tk_version, "tag": tk_tag, "commit": tk_commit,
                                                 "released": git("log", "-1", "--format=%cs", cwd=tk),
                                                 "repository": TOOLKIT["repo"], "pinned_in": f"pyproject.toml:{pin_line}"}},
             "evidence": evidence,
             "handlers": {"rows_on_the_page": len(rows) - 1, "application_rows_used": len(entries),
                          "rows_of_handlers_the_pipeline_does_not_call": skipped,
                          "application_handlers_without_a_datasource_id_of_their_own": unresolved},
             "_doc_files": [os.path.join(tk, TK_PAGE)]}
    DOC_LABELS[os.path.join(tk, TK_PAGE)] = f"{tkref}:{TK_PAGE}"
    sources = ["pyproject.toml", pipe, pipes, f"{tkref}:{TK_PAGE}", f"{tkref}:src/scancode/api.py",
               f"{tkref}:src/packagedcode/__init__.py"]
    return entries, sources, [], extra


# ---------------------------------------------------------------- mechanisms
# For every mechanism in sbomcheck.mechanisms.CATALOG decide what the tool's docs declare.
#   1. curated markers: a human read the page and picked a sentence that states support
#      (needed for mechanisms that are statements inside build files, not file names);
#   2. declared file patterns: exact file-name match, or a wildcard pattern in the same ecosystem;
#   3. otherwise "not-declared"; if a loose keyword still appears in the docs the row is
#      flagged for human review unless it is listed in REVIEWED.
# declared: yes = usable before build; needs-build = needs a configured build tree;
#           partial = declared with a stated limitation; no = docs say it is not parsed;
#           not-in-dir-scan = declared only for image/rootfs scans.
CDXGEN_L27 = "docs/LESSON27.md"
CDXGEN_PT = "docs/PROJECT_TYPES.md"
MARKERS = {
    "syft": {},
    "trivy": {},
    "cdxgen": {
        "conanfile_py":          [(CDXGEN_L27, r"`conanfile\.py` is not parsed", "no", "docs: export a conan.lock first")],
        "cmake_find_package":    [(CDXGEN_L27, r"`find_package` requirements", "partial", "names and version requirements; resolved versions need CMakeCache.txt"),
                                  (CDXGEN_PT, r"^\| C\+\+ .*CMakeLists\.txt.*Best effort", "partial", "best effort, without version numbers")],
        "cmake_fetchcontent":    [(CDXGEN_L27, r"`FetchContent_Declare`", "yes", "read from CMake files without a build tree"),
                                  (CDXGEN_L27, r"populate-gitclone\.cmake", "needs-build", "read from the generated gitclone script in the build tree")],
        "cmake_externalproject": [(CDXGEN_L27, r"`ExternalProject_Add`", "yes", "read from CMake files without a build tree")],
        "cpm_cmake":             [(CDXGEN_L27, r"`CPMAddPackage`", "yes", "read from CMake files without a build tree")],
        "git_submodule":         [(CDXGEN_L27, r"\*\*Git submodules\*\*", "yes", "uninitialised submodules are flagged; version degrades to the commit SHA")],
        "vendored_dir":          [(CDXGEN_L27, r"cdx:vendored=true", "partial", "only directories with their own license file that differs from the project's")],
        "meson_dependency":      [(CDXGEN_L27, r"`dependency\('foo'", "yes", ""),
                                  (CDXGEN_PT, r"^\| C\+\+ .*meson\.build", "partial", "listed as a package format; no detail given")],
        "meson_wrap":            [(CDXGEN_L27, r"subprojects/\*\.wrap", "yes", "")],
        "bazel_module":          [(CDXGEN_PT, r"^\| Bazel \(bzlmod\)", "partial", "listed under the java project type")],
        "cgo":                   [("docs/CUSTOM_PROPERTIES.md", r"cdx:golem:nativeArtifactKinds", "partial",
                                   "flags that cgo or native artifacts are present; does not declare identifying the native libraries")],
        "rust_build_native":     [("docs/CUSTOM_PROPERTIES.md", r"cdx:cargo:hasNativeBuild", "partial",
                                   "flags that a native build script is present; does not declare identifying the native libraries")],
    },
    # ORT's Analyzer runs package managers on definition files. A lockfile is not a definition file, and
    # several package managers stop without one unless ort.analyzer.allowDynamicVersions is set; both facts
    # are in the plugin sources, so these rows are curated and cite the line that states them.
    "ort": {
        "bazel_module":      [(ORT_ANALYZER, r"\[Bazel\]\(.*\(limitations", "partial",
                               "listed with limitations (open tasks); the definition files are MODULE and MODULE.bazel "
                               "(plugins/package-managers/bazel/src/main/kotlin/Bazel.kt), WORKSPACE is not among them")],
        "conan_lock":        [(ORT_PM + "/conan/src/main/kotlin/Conan.kt", r"The name of the lockfile, which is used for analysis", "partial",
                               "read only when the Conan option lockfileName names it; the definition files are conanfile*.txt and conanfile*.py")],
        "conanfile_txt":     [(ORT_PM + "/conan/src/main/kotlin/Conan.kt", r"globsForDefinitionFiles = listOf\(\"conanfile\*\.txt\"", "partial",
                               "definition file of the Conan package manager (listed in website/docs/tools/analyzer.md); without a lockfile named "
                               "by the option lockfileName the analysis stops unless ort.analyzer.allowDynamicVersions is set")],
        "conanfile_py":      [(ORT_PM + "/conan/src/main/kotlin/Conan.kt", r"globsForDefinitionFiles = listOf\(\"conanfile\*\.txt\", \"conanfile\*\.py\"", "partial",
                               "definition file of the Conan package manager (listed in website/docs/tools/analyzer.md); without a lockfile named "
                               "by the option lockfileName the analysis stops unless ort.analyzer.allowDynamicVersions is set")],
        # pyproject.toml is not a definition file of any ORT package manager. The Poetry package manager, whose
        # definition file is poetry.lock, reads the pyproject.toml in the same directory; nothing else does.
        "python_pyproject":  [(ORT_PM + "/python/src/main/kotlin/Poetry.kt", r"globsForDefinitionFiles = listOf\(\"poetry\.lock\"\)", "partial",
                               "read only together with a poetry.lock in the same directory: poetry.lock is the definition file of the Poetry "
                               "package manager (listed in website/docs/tools/analyzer.md), and the pyproject.toml beside it is read for the names "
                               "of dependency groups and for the Python version constraint. ORT at this tag (commit {commit}) does not declare that it "
                               "finds a project from a pyproject.toml alone or takes the dependencies from it",
                               {"shows": "the definition file of the Poetry package manager is poetry.lock",
                                "also": [(ORT_PM + "/python/src/main/kotlin/Poetry.kt", r"parseScopeNamesFromPyproject\(definitionFile\.resolveSibling\(PYPROJECT_FILENAME\)\)",
                                          "it reads the pyproject.toml beside poetry.lock for dependency group names"),
                                         (ORT_PM + "/python/src/main/kotlin/Poetry.kt", r"val pyprojectFile = workingDir / PYPROJECT_FILENAME",
                                          "and for the Python version constraint")]})],
        "python_setup_py":   [(ORT_PM + "/python/src/main/kotlin/Pip.kt", r"globsForDefinitionFiles = listOf\(.*\"setup\.py\"", "yes",
                               "definition file of the PIP package manager (listed in website/docs/tools/analyzer.md); the PIP option "
                               "analyzeSetupPyInsecurely (default true) decides whether python-inspector executes the file")],
        "rust_cargo_lock":   [(ORT_PM + "/cargo/src/main/kotlin/Cargo.kt", r"Cargo\.lock is located next to Cargo\.toml", "yes",
                               "read together with the definition file Cargo.toml of the Cargo package manager (listed in website/docs/tools/analyzer.md)")],
        "rust_cargo_toml":   [(ORT_PM + "/cargo/src/main/kotlin/Cargo.kt", r"requireLockfileForStableVersions\(", "partial",
                               "Cargo.toml is the definition file; without a Cargo.lock the analysis stops unless ort.analyzer.allowDynamicVersions is set")],
        "npm_lock":          [(ORT_PM + "/node/src/main/kotlin/NodePackageManagerType.kt", r"lockfileName = \"package-lock\.json\"", "yes",
                               "package-lock.json, yarn.lock and pnpm-lock.yaml select NPM, Yarn or PNPM for the definition file package.json "
                               "(all listed in website/docs/tools/analyzer.md)")],
        "npm_package_json":  [("website/docs/getting-started/tutorial.md", r"No lockfile found", "partial",
                               "package.json is the definition file; without a lockfile the analysis stops unless ort.analyzer.allowDynamicVersions is set")],
    },
    "scancodeio": {},
}
KEYWORDS = {  # loose keywords used only to flag "not-declared" rows for human review
    "cmake_find_package": r"find_package", "cmake_fetchcontent": r"FetchContent", "cmake_externalproject": r"ExternalProject",
    "cpm_cmake": r"CPMAddPackage|CPM\.cmake", "git_submodule": r"\.gitmodules|git submodule", "vendored_dir": r"vendored",
    "meson_dependency": r"meson\.build", "meson_wrap": r"\.wrap\b", "bazel_module": r"MODULE\.bazel|bzlmod",
    "spack": r"spack", "autotools_pkgconfig": r"PKG_CHECK_MODULES|configure\.ac", "zephyr_west": r"west\.yml",
    "espidf_component": r"idf_component", "platformio": r"platformio", "yocto_recipe": r"bitbake|yocto",
    "conanfile_py": r"conanfile\.py", "cgo": r"\bcgo\b", "rust_build_native": r"build\.rs",
    "cmake_manual_lib": r"find_library",
}
# Keyword mentions a human has read and judged unrelated to parsing that mechanism.
REVIEWED = {
    ("trivy", "conanfile_py"): "conanfile.py is read from the Conan cache for licenses only",
    ("trivy", "git_submodule"): "appears only inside a CVE title in sample output",
    ("cdxgen", "vendored_dir"): "refers to Go vendored modules",
}
REVIEWED.update({
    ("ort", "git_submodule"): "the command that fetches ORT's own submodules when it is built from source",
    ("scancodeio", "autotools_pkgconfig"): "the page lists configure and configure.ac as the datafile of an autotools "
                                           "package; the handler names the package after its directory and reads no "
                                           "library checks (scancode-toolkit src/packagedcode/build.py)",
})
DOC_LABELS = {}     # absolute path of a documentation file outside the tool's own checkout -> how it is cited
# Trivy states license support per package manager, not per file.
TRIVY_LICENSE = {
    "conan_lock": [("c.md", "Conan")], "python_requirements": [("python.md", "pip")],
    "python_lock": [("python.md", "Pipenv"), ("python.md", "Poetry"), ("python.md", "uv")],
    "rust_cargo_lock": [("rust.md", "Cargo")], "go_mod": [("golang.md", "Modules")],
    "npm_lock": [("nodejs.md", "npm"), ("nodejs.md", "Yarn"), ("nodejs.md", "pnpm")],
}


def _grep(path, regex):
    try:
        with open(path, encoding="utf8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if re.search(regex, line):
                    return n
    except FileNotFoundError:
        pass
    return None


def _match_entries(mech, example, entries):
    ex = os.path.basename(example).lower()
    out = []
    for e in entries:
        for pat in e.get("patterns") or []:
            pb = os.path.basename(str(pat)).lower()
            if pb == ex or (any(c in pb for c in "*?[") and len(pb.strip("*?.")) >= 3
                            and norm_ecosystem(e.get("ecosystem")) == mech.ecosystem and fnmatch.fnmatch(ex, pb)):
                out.append(e)
                break
    return out


def _merge(values):
    vals = {v for v in values if v}
    return None if not vals else vals.pop() if len(vals) == 1 else "mixed"


def mechanisms(tool, root, entries, doc_files, license_rows):
    out = []
    for m in CATALOG:
        row = {"id": m.id, "declared": "not-declared", "basis": "", "note": "", "license": None, "license_note": ""}
        for doc, rx, val, note, *more in MARKERS.get(tool, {}).get(m.id, []):
            n = _grep(os.path.join(root, doc), rx)
            if n and more:
                # A declaration that rests on several lines: each is cited with what it shows, and the
                # commit they were read at is written into basis and note. All of them must be found.
                commit = git("rev-parse", "HEAD", cwd=root)[:12]
                cites = [f"{doc}:{n} ({more[0]['shows']})"]
                for doc2, rx2, shows in more[0]["also"]:
                    n2 = _grep(os.path.join(root, doc2), rx2)
                    if not n2:
                        cites = None
                        break
                    cites.append(f"{doc2}:{n2} ({shows})")
                if cites:
                    row.update(declared=val, basis="; ".join(cites) + f" @ commit {commit}",
                               note=note.replace("{commit}", commit))
                    break
            elif n:
                row.update(declared=val, basis=f"{doc}:{n}", note=note)
                break
        if row["declared"] == "not-declared" and m.examples:
            hit, miss, used = [], [], []
            for ex in m.examples:
                es = _match_entries(m, ex, entries)
                live = [e for e in es if e.get("dir_scan_default") is not False]
                (hit if live else miss).append(ex)
                used += live or es
            if hit:
                row["declared"] = "yes" if not miss else "partial"
                if miss:
                    row["note"] = "declared: " + ", ".join(hit) + "; not declared: " + ", ".join(miss)
            elif used:
                row["declared"] = "not-in-dir-scan"
                row["note"] = "declared only for image or rootfs scans"
            if used:
                row["basis"] = "; ".join(sorted({f"{e['source']} ({e['unit']})" for e in used}))[:600]
                row["license"] = _merge(e.get("license") for e in used)
                row["license_note"] = "; ".join(sorted({e.get("note") or "" for e in used if e.get("note")}))[:200]
        if tool == "trivy" and row["declared"] in ("yes", "partial") and m.id in TRIVY_LICENSE:
            rows = [r for page, name in TRIVY_LICENSE[m.id] for r in license_rows
                    if r["page"] == page and r["name"] == name]
            row["license"] = _merge(r["license"] for r in rows)
            row["license_note"] = "; ".join(sorted({r["note"] for r in rows if r["note"]}))[:200]
        if row["declared"] == "not-declared" and m.id in KEYWORDS:
            hits = [DOC_LABELS.get(f) or os.path.relpath(f, root) for f in doc_files if _grep(f, KEYWORDS[m.id])]
            if hits:
                why = REVIEWED.get((tool, m.id))
                row["note"] = ("mentioned in: " + ", ".join(hits[:4]) +
                               (f" (reviewed, unrelated: {why})" if why else " (REVIEW NEEDED)"))
        out.append(row)
    return out

PARSERS = {"syft": parse_syft, "trivy": parse_trivy, "cdxgen": parse_cdxgen, "ort": parse_ort,
           "scancodeio": parse_scancodeio}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True, help="directory for sparse clones")
    ap.add_argument("--out", required=True)
    ap.add_argument("--merge", action="store_true",
                    help="keep the table in --out and add or replace only the versions named here")
    ap.add_argument("specs", nargs="+", help="tool@tag, e.g. syft@v1.57.1")
    a = ap.parse_args()
    os.makedirs(a.cache, exist_ok=True)
    today = datetime.date.today().isoformat()
    if a.merge and os.path.exists(a.out):
        with open(a.out, encoding="utf8") as fh:
            out = yaml.safe_load(fh)          # the entries not named here are written back as they were read
    else:
        out = {"schema_version": 1, "generated_on": today,
               "meaning": "Files each tool version DECLARES it parses, per its official docs. "
                          "A declaration is not proof that extraction works on a given project.",
               "tools": {}}
    for spec in a.specs:
        tool, tag = spec.split("@", 1)
        if tool not in TOOLS:
            sys.exit(f"unknown tool: {tool}")
        root, commit = ensure_checkout(a.cache, tool, tag)
        entries, sources, lic, *rest = PARSERS[tool](root)
        extra = dict(rest[0]) if rest else {}
        head = {"repo": TOOLS[tool]["repo"], "doc_kind": TOOLS[tool]["doc_kind"]}
        if TOOLS[tool].get("names"):
            head["names"] = TOOLS[tool]["names"]
        t = out["tools"].setdefault(tool, {**head, "versions": {}})
        doc_files = [f for pat in TOOLS[tool].get("doc_globs", ("**/*.md", "**/capabilities.yaml"))
                     for f in glob.glob(os.path.join(root, pat), recursive=True)] + extra.pop("_doc_files", [])
        v = {"tag": tag, "commit": commit, "released": git("log", "-1", "--format=%cs", cwd=root),
             **({"extracted_on": today} if a.merge else {}), **extra,
             "sources": sources, "mechanisms": mechanisms(tool, root, entries, doc_files, lic), "entries": entries}
        if lic:
            v["license_declared"] = lic
        t["versions"][tag.lstrip("v")] = v
        print(f"{spec}: {len(entries)} entries from {len(sources)} doc files @ {commit[:12]}", file=sys.stderr)
    with open(a.out, "w", encoding="utf8") as fh:
        yaml.safe_dump(out, fh, sort_keys=False, allow_unicode=True, width=160)


if __name__ == "__main__":
    main()
