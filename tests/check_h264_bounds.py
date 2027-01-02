#!/usr/bin/env python3
"""Process the synthetic H.264 captures. A short or malformed NAL must not crash."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests" / "data" / "synthetic_call.json"
SCENARIOS = ("h264_nal", "h264_truncated", "h264_mtap")


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main():
    if len(sys.argv) != 2:
        return fail("usage: check_h264_bounds.py <rtp_process>")
    rtp_process = Path(sys.argv[1])
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    sys.path.insert(0, str(ROOT / "tests" / "data"))
    import generate_scenario

    for name in SCENARIOS:
        entry = manifest["scenarios"][name]
        scenario = SCENARIOS_DIR(name)
        generated = generate_scenario.generate(scenario)
        keys = list(entry["keys"].values())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = root / entry["path"]
            capture.write_bytes(generated["pcap"])
            selection = root / "select.json"
            selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
            out = root / "out"
            result = subprocess.run(
                [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
                check=False, capture_output=True, text=True,
            )
            if result.returncode != 0:
                return fail("%s rtp_process failed: %s" % (name, result.stderr or result.stdout))
    print("h264 bounds ok")
    return 0


def SCENARIOS_DIR(name):
    return ROOT / "tests" / "data" / "scenarios" / (name + ".json")


if __name__ == "__main__":
    sys.exit(main())
