#!/usr/bin/env python3
"""WASM processing of the Linphone PCMU streams matches native rtp_process."""

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path


PCMU_KEYS = [
    "udp|203.0.113.10:49154|203.0.113.8:7078|0x6036f9da",
    "udp|203.0.113.8:7078|203.0.113.10:49154|0x000040c3",
]


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: check_wasm_process.py <rtp_process> <rtp_detect.js> <linphone_small.pcap>", file=sys.stderr)
        return 2
    tool, wasm_js, capture = sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        selection = root / "pcmu.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in PCMU_KEYS]}))
        out = root / "native"
        out.mkdir()
        native = subprocess.run(
            [tool, "--select", str(selection), capture, "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            return fail(native.stderr)
        wasm = subprocess.run(
            ["node", "tests/wasm_process.js", wasm_js, capture, str(selection)],
            check=False, capture_output=True, text=True,
        )
        if wasm.returncode != 0:
            return fail(wasm.stderr or wasm.stdout)
        document = json.loads(wasm.stdout)
        if document.get("error"):
            return fail(document["error"])
        streams = document["streams"]
        if len(streams) != 2:
            return fail("expected 2 wasm streams, got %s" % len(streams))
        by_name = {item["csv_name"]: item for item in streams}
        csvs = sorted(path for path in out.iterdir() if path.suffix == ".csv")
        pcms = sorted(path for path in out.iterdir() if path.name.endswith(".i16lin.pcm"))
        if len(csvs) != 2 or len(pcms) != 2:
            return fail("native outputs: " + " ".join(path.name for path in out.iterdir()))
        for csv in csvs:
            item = by_name.get(csv.name)
            if item is None:
                return fail("wasm did not write " + csv.name)
            if item["csv"] != csv.read_text():
                return fail("csv differs: " + csv.name)
            if item["packets"] < 90:
                return fail(csv.name + " packet count " + str(item["packets"]))
        for pcm in pcms:
            item = next((entry for entry in streams if entry["media_name"] == pcm.name), None)
            if item is None:
                return fail("wasm did not write " + pcm.name)
            if base64.b64decode(item["media_base64"]) != pcm.read_bytes():
                return fail("pcm differs: " + pcm.name)
            if not item["payload_base64"]:
                return fail("missing raw payload for " + pcm.name)
    print("wasm process matches native")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
