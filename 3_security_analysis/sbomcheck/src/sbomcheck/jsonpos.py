"""Where a JSON Pointer points in the text of a document: pointer -> 1-based line number."""
from __future__ import annotations

import bisect
import json
import re

_WS = re.compile(r"[ \t\r\n]*")
_SCALAR = re.compile(r"[^,\]\}\s]+")


def lines(text: str) -> dict[str, int]:
    """Line of the first character of every value in `text`, keyed by the value's JSON Pointer.

    The text must be valid JSON; a document that json.loads accepted is. An empty dict is returned
    for anything else rather than an exception, since line numbers only decorate a finding.
    """
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    out: dict[str, int] = {}

    def skip(i: int) -> int:
        return _WS.match(text, i).end()

    def value(i: int, ptr: str) -> int:
        i = skip(i)
        out[ptr] = bisect.bisect_right(starts, i)
        ch = text[i]
        if ch == "{":
            i = skip(i + 1)
            if text[i] == "}":
                return i + 1
            while True:
                key, i = json.decoder.scanstring(text, skip(i) + 1)
                i = value(skip(i) + 1, ptr + "/" + key.replace("~", "~0").replace("/", "~1"))
                i = skip(i)
                if text[i] != ",":
                    return i + 1
                i += 1
        if ch == "[":
            i = skip(i + 1)
            if text[i] == "]":
                return i + 1
            n = 0
            while True:
                i = skip(value(i, f"{ptr}/{n}"))
                if text[i] != ",":
                    return i + 1
                i, n = i + 1, n + 1
        if ch == '"':
            return json.decoder.scanstring(text, i + 1)[1]
        return _SCALAR.match(text, i).end()

    try:
        value(0, "")
    except (IndexError, ValueError, AttributeError, RecursionError):
        return {}
    return out
