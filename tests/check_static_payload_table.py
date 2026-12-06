#!/usr/bin/env python3
"""One RFC 3551 static payload table.

detect, process, and the macOS pcap parser must use engine/static_payload.hpp.
A second {"0", "PCMU/8000"} table is how a CN packet beside PCMU aborted
rtp_process before PR #10. Use lookup_static_payload_codec() / static_payload_codecs().
"""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CALLERS = (
    "engine/detect.cpp",
    "engine/process.cpp",
    "engine/stream_stats.cpp",
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def has_payload_pair(text):
    compact = "".join(text.split())
    return '{"0","PCMU/8000"}' in compact or "{'0','PCMU/8000'}" in compact


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_static_payload_table.py [repo-root]", file=sys.stderr)
        return 2
    table = root / "engine" / "static_payload.hpp"
    if not table.is_file() or not has_payload_pair(table.read_text(encoding="utf-8", errors="replace")):
        return fail("engine/static_payload.hpp must be the only {\"0\", \"PCMU/8000\"} table")
    extras = []
    for path in (root / "engine").rglob("*"):
        if not path.is_file() or path.suffix not in {".cpp", ".h", ".hpp", ".c", ".mm"}:
            continue
        if path.resolve() == table.resolve():
            continue
        if has_payload_pair(path.read_text(encoding="utf-8", errors="replace")):
            extras.append(str(path.relative_to(root)))
    if extras:
        return fail(
            "static payload types belong in engine/static_payload.hpp "
            "(lookup_static_payload_codec). Duplicate table in " + ", ".join(sorted(extras))
        )
    for relative in CALLERS:
        text = (root / relative).read_text(encoding="utf-8", errors="replace")
        if "lookup_static_payload_codec" not in text:
            return fail(relative + " must call lookup_static_payload_codec() from engine/static_payload.hpp")
    parser = (root / "engine" / "pcap_parser.cpp").read_text(encoding="utf-8", errors="replace")
    if "static_payload_codecs" not in parser:
        return fail("engine/pcap_parser.cpp must fill static payload types from static_payload_codecs()")
    print("static payload table ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
