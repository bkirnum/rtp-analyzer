#!/usr/bin/env python3
"""RFC 4733 / DTMF single-source-of-truth and hygiene guard.

Prevents four regressions from PR #9 from growing back:
1. Dead DTMF macros/tables (`RFC3833_EBIT`, `RFC3833_VOLUME`, `RFC3833_DURATION`,
   `dtmf_frequency_map`, `dtmf_event_name_map`) in engine/.
2. Leftover `TBD` markers in touched engine paths and stale marker-bit restart
   comments in engine/SessionObj.cpp.
3. Duplicate RFC 2833/4733 event-name tables outside engine/audio_utils.cpp.
4. Duplicate DTMF state-machine tracking outside telephone_event_tracker in
   engine/audio_utils.{h,cpp}.
"""

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CODE_SUFFIXES = {".cpp", ".h", ".hpp", ".c", ".mm"}

BANNED_DEAD_DTMF = (
    "RFC3833_EBIT",
    "RFC3833_VOLUME",
    "RFC3833_DURATION",
    "dtmf_frequency_map",
    "dtmf_event_name_map",
)

NO_TBD_PATHS = (
    "engine/audio_utils.h",
    "engine/audio_utils.cpp",
    "engine/capture_scan.hpp",
    "engine/process.cpp",
    "engine/ssrc_chain.hpp",
    "engine/stream_stats.hpp",
    "engine/stream_stats.cpp",
)

EVENT_TABLE_MARKERS = (
    (r"\brfc2833_event_info\b", "rfc2833_event_info"),
    (re.escape('" DTMF 0"'), '" DTMF 0"'),
    (re.escape('"Fax ANS            "'), '"Fax ANS            "'),
    (re.escape('"New milliwatt tone (1004 Hz)"'), '"New milliwatt tone (1004 Hz)"'),
)

BANNED_STATE_FIELDS = (
    "rfc2833_duration_prev_",
    "rfc2833_active_",
    "rfc2833_timestamp_",
    "rfc2833_event_active_",
    "tone_duration_prev",
    "tone_active",
    "tone_timestamp",
    "tone_event",
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def strip_if_zero_blocks(text):
    """Blank out `#if 0` ... `#endif` blocks while preserving line numbers."""
    out = []
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if depth == 0:
            if re.match(r"#\s*if\s+0\b", stripped):
                depth = 1
                out.append("")
            else:
                out.append(line)
        else:
            if re.match(r"#\s*if\b", stripped):
                depth += 1
            elif re.match(r"#\s*endif\b", stripped):
                depth -= 1
            out.append("")
    return "\n".join(out)


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_telephone_event.py [repo-root]", file=sys.stderr)
        return 2

    hits = []
    engine_dir = root / "engine"
    if not engine_dir.is_dir():
        return fail("missing engine/ directory under %s" % root)

    # 1. Compiler flag guard in engine/CMakeLists.txt.
    cmake_path = engine_dir / "CMakeLists.txt"
    if cmake_path.is_file():
        cmake_text = cmake_path.read_text(encoding="utf-8", errors="replace")
        if "-Werror=unused-const-variable" not in cmake_text:
            hits.append(
                "engine/CMakeLists.txt must keep -Werror=unused-const-variable so unused const tables fail the build."
            )

    # 2. Verify single source of truth in engine/audio_utils.{h,cpp}.
    audio_h = engine_dir / "audio_utils.h"
    audio_cpp = engine_dir / "audio_utils.cpp"
    if not audio_h.is_file() or not audio_cpp.is_file():
        hits.append("missing engine/audio_utils.h or engine/audio_utils.cpp")
    else:
        h_text = audio_h.read_text(encoding="utf-8", errors="replace")
        cpp_text = audio_cpp.read_text(encoding="utf-8", errors="replace")
        if "class telephone_event_tracker" not in h_text:
            hits.append("engine/audio_utils.h must declare class telephone_event_tracker")
        if "telephone_event_tracker::update(" not in cpp_text:
            hits.append("engine/audio_utils.cpp must implement telephone_event_tracker::update()")
        if "const char* telephone_event_name(" not in cpp_text or "void telephone_event_label(" not in cpp_text:
            hits.append("engine/audio_utils.cpp must define telephone_event_name() and telephone_event_label()")

    # 3. Scan engine/ sources for dead DTMF code and duplicate event-name tables.
    for path in sorted(engine_dir.rglob("*")):
        if not path.is_file() or path.suffix not in CODE_SUFFIXES:
            continue
        relative = path.relative_to(root).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        active = strip_if_zero_blocks(raw)
        for number, line in enumerate(raw.splitlines(), 1):
            for symbol in BANNED_DEAD_DTMF:
                if symbol in line:
                    hits.append(
                        "%s:%d: dead DTMF symbol %s. Use parse_telephone_event / dtmf_frequencies / dtmf_digit_name."
                        % (relative, number, symbol)
                    )
        if relative != "engine/audio_utils.cpp":
            for number, line in enumerate(active.splitlines(), 1):
                for pattern, marker in EVENT_TABLE_MARKERS:
                    if re.search(pattern, line):
                        hits.append(
                            "%s:%d: duplicate RFC 2833/4733 event-name table (%s). "
                            "Use telephone_event_label() from engine/audio_utils.cpp."
                            % (relative, number, marker)
                        )

    # 4. Leftover TBD markers in touched engine paths + stale comment in SessionObj.cpp.
    tbd_re = re.compile(r"\bTBD\b")
    for relative in NO_TBD_PATHS:
        path = root / relative
        if not path.is_file():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if tbd_re.search(line):
                hits.append(
                    "%s:%d: leftover TBD marker in touched engine file (%s)."
                    % (relative, number, line.strip())
                )

    session_cpp = engine_dir / "SessionObj.cpp"
    if session_cpp.is_file():
        session_raw = session_cpp.read_text(encoding="utf-8", errors="replace")
        session_active = strip_if_zero_blocks(session_raw)
        for number, line in enumerate(session_active.splitlines(), 1):
            if re.search(r"/\*\s*TBD\s*\*/", line):
                hits.append(
                    "engine/SessionObj.cpp:%d: leftover inline /*TBD*/ marker (%s)."
                    % (number, line.strip())
                )
            if "starts on the marker bit" in line.lower():
                hits.append(
                    "engine/SessionObj.cpp:%d: stale comment claiming a DTMF event starts on the marker bit."
                    % number
                )

    # 5. Both native and browser paths must use telephone_event_label() and telephone_event_tracker.
    for relative in ("engine/SessionObj.cpp", "engine/stream_stats.cpp"):
        path = root / relative
        if not path.is_file():
            hits.append("missing %s" % relative)
            continue
        active = strip_if_zero_blocks(path.read_text(encoding="utf-8", errors="replace"))
        if "telephone_event_label(" not in active:
            hits.append("%s must call telephone_event_label() from engine/audio_utils.h" % relative)
        if ".update(" not in active or ".reset(" not in active:
            hits.append("%s must drive telephone_event_tracker via .update() and .reset()" % relative)
        for number, line in enumerate(active.splitlines(), 1):
            for field in BANNED_STATE_FIELDS:
                if re.search(r"\b" + re.escape(field) + r"\b", line):
                    hits.append(
                        "%s:%d: open-coded DTMF state field %s. Use telephone_event_tracker in engine/audio_utils.h."
                        % (relative, number, field)
                    )

    session_h = engine_dir / "SessionObj.h"
    if session_h.is_file():
        h_active = strip_if_zero_blocks(session_h.read_text(encoding="utf-8", errors="replace"))
        if "telephone_event_tracker" not in h_active:
            hits.append("engine/SessionObj.h must store telephone_event_tracker on media_stream")
        for number, line in enumerate(h_active.splitlines(), 1):
            for field in BANNED_STATE_FIELDS:
                if re.search(r"\b" + re.escape(field) + r"\b", line):
                    hits.append(
                        "engine/SessionObj.h:%d: open-coded DTMF state field %s. Use telephone_event_tracker."
                        % (number, field)
                    )

    if hits:
        return fail("\n".join(hits))
    print("telephone event ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
