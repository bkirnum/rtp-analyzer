#!/usr/bin/env python3
"""The earliest NACK for a sequence is first_nack_time().

engine/mitigation.cpp used to scan stream.nacks once per recovery path.
One of those scans compared seq == copy.osn instead of same_raw().
Call first_nack_time(), or loss_reference() when the delay basis is needed.
Do not open-code another stream.nacks loop.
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
        print("usage: check_nack_loop.py [repo-root]", file=sys.stderr)
        return 2
    path = root / SOURCE
    if not path.is_file():
        return fail("missing engine/mitigation.cpp")
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = []
    if "bool first_nack_time(" not in text or "loss_reference(" not in text:
        hits.append(
            "engine/mitigation.cpp must define first_nack_time() and loss_reference(). "
            "loss_reference() is the delay basis; first_nack_time() is the only stream.nacks scan."
        )
    span = function_body(text, "first_nack_time")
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
        if stripped.startswith("for") and "stream.nacks" in stripped:
            hits.append(
                "engine/mitigation.cpp:%d: earliest NACK time is first_nack_time(). "
                "Do not open-code a stream.nacks loop." % number
            )
        if "seq == copy.osn" in stripped or "copy.osn ==" in stripped:
            hits.append(
                "engine/mitigation.cpp:%d: compare a NACK sequence with same_raw() inside "
                "first_nack_time(), not seq == copy.osn." % number
            )
    if hits:
        return fail("\n".join(hits))
    print("nack loop ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
