#!/usr/bin/env python3
"""The rtpmap clock is the second field, not the text after the last slash.

opus/48000/2 was read as clock rate 2 in detect, process, and the session
object (PR #14). Use rtpmap_clock_rate() or parse_rtpmap_encoding() from
engine/rtpmap.hpp. Do not stoi the substring after rfind('/').
"""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = {".cpp", ".h", ".hpp", ".c", ".mm", ".js"}


def fail(message):
    print(message, file=sys.stderr)
    return 1


def strip_comments(text, suffix):
    if suffix == ".js":
        out = []
        i = 0
        while i < len(text):
            if text.startswith("//", i):
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
                continue
            if text.startswith("/*", i):
                end = text.find("*/", i + 2)
                i = len(text) if end < 0 else end + 2
                continue
            out.append(text[i])
            i += 1
        return "".join(out)
    out = []
    i = 0
    while i < len(text):
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_rtpmap_clock.py [repo-root]", file=sys.stderr)
        return 2
    hits = []
    for folder in ("engine", "web"):
        base = root / folder
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in SUFFIXES:
                continue
            text = strip_comments(path.read_text(encoding="utf-8", errors="replace"), path.suffix)
            if "rfind('/')" in text or 'rfind("/")' in text:
                hits.append(str(path.relative_to(root)))
    if hits:
        return fail(
            "RTP clock is the second rtpmap field. Use rtpmap_clock_rate() or "
            "parse_rtpmap_encoding() from engine/rtpmap.hpp. Do not stoi the text after "
            "the last slash (that made opus/48000/2 a 2 Hz clock; PR #14). Found rfind('/') in "
            + ", ".join(sorted(hits))
        )
    header = root / "engine" / "rtpmap.hpp"
    if not header.is_file() or "parse_rtpmap_encoding" not in header.read_text(encoding="utf-8", errors="replace"):
        return fail("engine/rtpmap.hpp must define parse_rtpmap_encoding()")
    print("rtpmap clock field ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
