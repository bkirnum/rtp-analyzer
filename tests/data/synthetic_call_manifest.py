#!/usr/bin/env python3
"""Load tests/data/synthetic_call.json. Printing it writes the capture path."""

import json
import sys
from pathlib import Path


MANIFEST = Path(__file__).with_name("synthetic_call.json")


def load():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def main() -> int:
    if len(sys.argv) != 1:
        print("usage: synthetic_call_manifest.py", file=sys.stderr)
        return 2
    print(load()["path"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
