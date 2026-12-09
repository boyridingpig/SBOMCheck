"""Load the generator support table and answer: does tool X at version Y
declare support for mechanism M?

The table (data/tool_support.yaml) is extracted from each tool's official
documentation at a release tag by tools/extract_tool_support.py. A declaration
is what the tool's docs say; it is not proof of behaviour on a given project.
"""
from __future__ import annotations

import os
import re

import yaml

DEFAULT_TABLE = os.path.join(os.path.dirname(__file__), "data", "tool_support.yaml")


def _vkey(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


class SupportTable:
    def __init__(self, path: str | None = None):
        self.path = path or DEFAULT_TABLE
        with open(self.path, encoding="utf8") as fh:
            self.data = yaml.safe_load(fh)

    def tools(self) -> dict:
        return {t: sorted(d["versions"], key=_vkey) for t, d in self.data["tools"].items()}

    def key(self, tool: str | None) -> str | None:
        """The table's key for a generator: its id, or one of the names an SBOM gives it (`names`)."""
        name = (tool or "").strip().lower()
        if name in self.data["tools"]:
            return name
        for k, t in self.data["tools"].items():
            if name and name in t.get("names", ()):
                return k
        return None

    def resolve(self, tool: str, version: str | None):
        """Return (version_used, exact, version_record) or (None, False, None).

        When the exact version is not in the table, the closest lower version is
        used and `exact` is False, so the report can say which docs were read.
        """
        t = self.data["tools"].get(self.key(tool))
        if not t:
            return None, False, None
        versions = sorted(t["versions"], key=_vkey)
        if version and version.lstrip("v") in t["versions"]:
            v = version.lstrip("v")
            return v, True, t["versions"][v]
        if version:
            lower = [v for v in versions if _vkey(v) <= _vkey(version)]
            v = lower[-1] if lower else versions[0]
        else:
            v = versions[-1]
        return v, False, t["versions"][v]

    def lookup(self, tool: str, version: str | None, mechanism: str) -> dict:
        v, exact, rec = self.resolve(tool, version)
        if rec is None:
            return {"declared": "unknown-tool", "basis": "", "note": "", "license": None,
                    "docs_version": None, "exact_version": False}
        row = next((m for m in rec.get("mechanisms", []) if m["id"] == mechanism), None)
        if row is None:
            row = {"declared": "not-declared", "basis": "", "note": "", "license": None}
        return {"declared": row["declared"], "basis": row.get("basis", ""), "note": row.get("note", ""),
                "license": row.get("license"), "license_note": row.get("license_note", ""),
                "docs_version": v, "exact_version": exact, "docs_commit": rec.get("commit", "")[:12],
                "docs_tag": rec.get("tag")}

    def alternatives(self, mechanism: str) -> list[str]:
        """Tools whose docs declare the mechanism usable before build, with the first such version in the table."""
        out = []
        for tool, t in self.data["tools"].items():
            ok = [v for v in sorted(t["versions"], key=_vkey)
                  if any(m["id"] == mechanism and m["declared"] in ("yes", "partial")
                         for m in t["versions"][v].get("mechanisms", []))]
            if ok:
                out.append(f"{tool} {ok[0]}+" if ok[-1] == sorted(t["versions"], key=_vkey)[-1] else f"{tool} {ok[0]}")
        return out

def parse_tool_spec(spec: str) -> tuple[str, str | None]:
    """'syft@1.57.1' -> ('syft', '1.57.1'); 'trivy' -> ('trivy', None)."""
    tool, _, version = spec.partition("@")
    return tool.strip().lower(), (version.strip().lstrip("v") or None)
