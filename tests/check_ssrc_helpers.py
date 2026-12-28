#!/usr/bin/env python3
"""Shared SSRC canonical lookup and capture scan guard.

Prevents two regressions from PR #3 from growing back:
1. Repeating the 6-argument `ssrc_chain_canonical(...)` lookup in
   engine/SessionObj.cpp or engine/stream_stats.cpp instead of calling
   `ssrc_chain_canonical_for_packet(...)` or the 2-argument
   `ssrc_chain_canonical(chains, observation)`.
2. Duplicating the pre-pass capture scan (SIP/SDP, STUN/DTLS filtering, and
   `SsrcObservation` recording) between engine/process.cpp and
   engine/stream_stats.cpp instead of using `CaptureScanner` in
   engine/capture_scan.hpp.
"""

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HELPER = Path("engine/capture_scan.hpp")


def fail(message):
    print(message, file=sys.stderr)
    return 1


def call_arg_counts(text, func_name):
    """Return `(line_number, arg_count)` for every call to `func_name(...)`."""
    results = []
    pattern = re.compile(r"\b" + re.escape(func_name) + r"\s*\(")
    for match in pattern.finditer(text):
        start = match.end()
        depth = 1
        commas = 0
        index = start
        while index < len(text) and depth > 0:
            ch = text[index]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 1:
                commas += 1
            index += 1
        if depth == 0:
            inner = text[start:index - 1].strip()
            count = 0 if not inner else commas + 1
            line_no = text.count("\n", 0, match.start()) + 1
            results.append((line_no, count))
    return results


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_ssrc_helpers.py [repo-root]", file=sys.stderr)
        return 2

    hits = []
    helper_path = root / HELPER
    if not helper_path.is_file():
        return fail("missing %s (shared capture scan and SSRC lookup helper)" % HELPER)
    helper_text = helper_path.read_text(encoding="utf-8", errors="replace")
    if "class CaptureScanner" not in helper_text:
        hits.append("%s must define class CaptureScanner" % HELPER)
    if "ssrc_chain_canonical_for_packet(" not in helper_text:
        hits.append("%s must define ssrc_chain_canonical_for_packet()" % HELPER)

    for relative in ("engine/SessionObj.cpp", "engine/stream_stats.cpp"):
        path = root / relative
        if not path.is_file():
            hits.append("missing %s" % relative)
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "ssrc_chain_canonical_for_packet(" not in text:
            hits.append(
                "%s must call ssrc_chain_canonical_for_packet() from %s" % (relative, HELPER)
            )
        for line_no, count in call_arg_counts(text, "ssrc_chain_canonical"):
            if count > 2:
                hits.append(
                    "%s:%d: %d-argument ssrc_chain_canonical() call. "
                    "Use ssrc_chain_canonical_for_packet() or ssrc_chain_canonical(chains, obs)."
                    % (relative, line_no, count)
                )

    for relative in ("engine/process.cpp", "engine/stream_stats.cpp"):
        path = root / relative
        if not path.is_file():
            hits.append("missing %s" % relative)
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "CaptureScanner" not in text:
            hits.append("%s must use CaptureScanner from %s" % (relative, HELPER))
        for number, line in enumerate(text.splitlines(), 1):
            if "SsrcObservation{" in line or "ssrc_observations.push_back" in line:
                hits.append(
                    "%s:%d: duplicate SsrcObservation recording. Use CaptureScanner in %s."
                    % (relative, number, HELPER)
                )
            if re.search(r"\b(?:bool\s+is_stun|bool\s+is_dtls|udp_payload)\s*\(", line):
                hits.append(
                    "%s:%d: duplicate capture-scan helper (%s). Use %s."
                    % (relative, number, line.strip(), HELPER)
                )

    if hits:
        return fail("\n".join(hits))
    print("ssrc helpers ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
