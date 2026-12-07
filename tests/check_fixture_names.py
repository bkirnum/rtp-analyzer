#!/usr/bin/env python3
"""Live fixture names match the synthetic call.

tests/check_linphone_small.py and the linphone-out directory were leftovers
from the capture replaced by tests/data/synthetic_call.pcap. The fix is
tests/check_synthetic_call.py and the temp dir synthetic-call-out.
scripts/scrub-history.sh still names the removed path; this check does not read it.
"""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
NEEDLE = "linphone"
SELF = "tests/check_fixture_names.py"
SCAN_ROOTS = ("tests", "docs", "web", ".github")
SCAN_FILES = ("README.md", "engine/CMakeLists.txt")
TEXT_SUFFIXES = {
    ".py", ".md", ".yml", ".yaml", ".txt", ".js", ".html", ".css",
    ".hpp", ".h", ".cpp", ".c", ".mm", ".sh", ".cmake",
}


def fail(message):
    print(message, file=sys.stderr)
    return 1


def consider(path, root, hits):
    relative = path.relative_to(root).as_posix()
    if relative == SELF:
        return
    if NEEDLE in path.name.lower():
        hits.append(f"{relative} (filename): rename to check_synthetic_call.py")
    if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"CMakeLists.txt", "README.md"}:
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    for number, line in enumerate(text.splitlines(), 1):
        if NEEDLE in line.lower():
            hits.append(
                f"{relative}:{number}: replace {line.strip()!r} with the synthetic fixture name "
                "(check_synthetic_call.py or synthetic-call-out)"
            )


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_fixture_names.py [repo-root]", file=sys.stderr)
        return 2
    hits = []
    for folder in SCAN_ROOTS:
        base = root / folder
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if path.is_file() and "node_modules" not in path.parts and path.suffix != ".pcap":
                consider(path, root, hits)
    for relative in SCAN_FILES:
        path = root / relative
        if path.is_file():
            consider(path, root, hits)
    if hits:
        return fail(
            "Name the synthetic fixture, not the old capture. "
            "Use tests/check_synthetic_call.py and the temp dir synthetic-call-out.\n"
            + "\n".join(hits)
        )
    print("fixture names ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
