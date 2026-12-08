#!/usr/bin/env python3
"""A recovery attempt is recorded by record_attempt().

FlexFEC, RTX, RED, ULPFEC, and LBRR each filled Attempt.basis, Attempt.delay,
and Attempt.late. That is record_attempt() in engine/mitigation.cpp. Do not
open-code those fields again.
"""

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("engine/mitigation.cpp")


def fail(message):
    print(message, file=sys.stderr)
    return 1


def function_body(text, name):
    signature = text.find(name + "(")
    if signature < 0:
        return None
    brace = text.find("{", signature)
    if brace < 0:
        return None
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return brace, index
    return None


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_attempt_recording.py [repo-root]", file=sys.stderr)
        return 2
    path = root / SOURCE
    if not path.is_file():
        return fail("missing engine/mitigation.cpp")
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = []
    if "Attempt record_attempt(" not in text:
        hits.append(
            "engine/mitigation.cpp must define record_attempt(). "
            "It sets basis, delay, and late from the NACK or the loss time."
        )
    span = function_body(text, "record_attempt")
    lines = text.splitlines()
    offsets = []
    cursor = 0
    for line in lines:
        offsets.append(cursor)
        cursor += len(line) + 1
    for number, line in enumerate(lines, 1):
        start = offsets[number - 1]
        if span and span[0] <= start <= span[1]:
            continue
        stripped = line.strip()
        if stripped.startswith("Attempt attempt;"):
            hits.append(
                "engine/mitigation.cpp:%d: record a recovery with record_attempt(), "
                "not a local Attempt." % number
            )
        if stripped.startswith("attempt.basis") or stripped.startswith("attempt.delay") or stripped.startswith("attempt.late ="):
            hits.append(
                "engine/mitigation.cpp:%d: basis, delay, and late belong in record_attempt()." % number
            )
    if hits:
        return fail("\n".join(hits))
    print("attempt recording ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
