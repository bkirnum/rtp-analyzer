#!/usr/bin/env python3
"""Play-out and comparison tolerances live in engine/timing.hpp.

kDefaultPlayoutWindowMs is the 200 ms default (kDefaultPlayoutWindowS is that
value in seconds). kLatenessToleranceS is the 1e-6 lateness epsilon.
kTimeTieToleranceS is the 1e-12 tie epsilon. A second 0.2, --playout-ms 200,
1e-6, or 1e-12 is how the CLI, the process request, and mitigation drifted.
Use those names.
"""

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HEADER = Path("engine/timing.hpp")
DOCS = Path("docs/csv-and-charts.md")
CHARTS = Path("web/charts.js")
CODE_SUFFIXES = {".cpp", ".h", ".hpp", ".c", ".mm"}


def fail(message):
    print(message, file=sys.stderr)
    return 1


def header_values(text):
    ms = re.search(r"kDefaultPlayoutWindowMs\s*=\s*(\d+)\s*;", text)
    lateness = re.search(r"kLatenessToleranceS\s*=\s*1e-6\s*;", text)
    tie = re.search(r"kTimeTieToleranceS\s*=\s*1e-12\s*;", text)
    seconds = re.search(
        r"kDefaultPlayoutWindowS\s*=\s*kDefaultPlayoutWindowMs\s*/\s*1000\.0\s*;",
        text,
    )
    if not (ms and lateness and tie and seconds):
        return None
    return int(ms.group(1))


def seconds_literal(ms):
    text = ("%.3f" % (ms / 1000.0)).rstrip("0").rstrip(".")
    return text


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_timing_constants.py [repo-root]", file=sys.stderr)
        return 2
    hits = []
    header_path = root / HEADER
    header_text = header_path.read_text(encoding="utf-8", errors="replace") if header_path.is_file() else ""
    ms = header_values(header_text) if header_text else None
    if ms is None:
        hits.append(
            "engine/timing.hpp must define kDefaultPlayoutWindowMs, "
            "kDefaultPlayoutWindowS = kDefaultPlayoutWindowMs / 1000.0, "
            "kLatenessToleranceS = 1e-6, and kTimeTieToleranceS = 1e-12"
        )
        ms = 200
    for folder in ("engine", "tools"):
        base = root / folder
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in CODE_SUFFIXES:
                continue
            if path.relative_to(root).as_posix() == HEADER.as_posix():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), 1):
                relative = path.relative_to(root).as_posix()
                if "1e-6" in line:
                    hits.append(
                        f"{relative}:{number}: lateness tolerance is kLatenessToleranceS "
                        "in engine/timing.hpp, not 1e-6"
                    )
                if "1e-12" in line:
                    hits.append(
                        f"{relative}:{number}: tie tolerance is kTimeTieToleranceS "
                        "in engine/timing.hpp, not 1e-12"
                    )
                if re.search(r"playout_window_s\s*=\s*0\.2\b", line) or re.search(r"playout_ms\s*=\s*200\b", line):
                    hits.append(
                        f"{relative}:{number}: playout default is kDefaultPlayoutWindowS / "
                        "kDefaultPlayoutWindowMs in engine/timing.hpp, not 0.2 or 200"
                    )
                if "playout-ms 200" in line:
                    hits.append(
                        f"{relative}:{number}: print kDefaultPlayoutWindowMs from engine/timing.hpp "
                        "instead of --playout-ms 200"
                    )
    charts = root / CHARTS
    if charts.is_file():
        expected = "const kDefaultPlayoutWindowS = %s" % seconds_literal(ms)
        text = charts.read_text(encoding="utf-8", errors="replace")
        if expected not in text:
            hits.append(
                "web/charts.js must set %s from engine/timing.hpp kDefaultPlayoutWindowMs" % expected
            )
        for number, line in enumerate(text.splitlines(), 1):
            if re.search(r"\b0\.2\b", line) and expected not in line:
                hits.append(
                    f"web/charts.js:{number}: playout fallback is kDefaultPlayoutWindowS "
                    "from engine/timing.hpp, not 0.2"
                )
    docs = root / DOCS
    if docs.is_file():
        for number, line in enumerate(docs.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            states_default = "default 200" in line or ("200 ms" in line and "playout" in line)
            if states_default and "kDefaultPlayoutWindowMs" not in line:
                hits.append(
                    f"docs/csv-and-charts.md:{number}: name kDefaultPlayoutWindowMs from "
                    "engine/timing.hpp instead of restating the 200 ms playout default"
                )
    if hits:
        return fail("\n".join(hits))
    print("timing constants ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
