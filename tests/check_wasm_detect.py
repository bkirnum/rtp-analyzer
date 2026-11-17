#!/usr/bin/env python3
"""The built-in pcap reader and the WASM detect build match native libpcap."""

import json
import subprocess
import sys


def rows(document):
    return [
        (item["key"], item["packet_count"], item["codec"], item["kind"])
        for item in document["candidates"]
        if item["kind"] == "rtp"
    ]


def run(args):
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        raise SystemExit(1)
    return json.loads(result.stdout)


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: check_wasm_detect.py <rtp_detect> <rtp_detect.js> <linphone_small.pcap>", file=sys.stderr)
        return 2
    native_tool, wasm_js, capture = sys.argv[1:]
    native = run([native_tool, capture, "--json"])
    memory = run([native_tool, capture, "--memory", "--json"])
    if rows(native) != rows(memory) or native["packets_read"] != memory["packets_read"]:
        print("built-in pcap reader does not match libpcap", file=sys.stderr)
        return 1
    wasm = run(["node", "tests/wasm_detect.js", wasm_js, capture])
    if rows(native) != rows(wasm):
        print("wasm", rows(wasm), file=sys.stderr)
        print("native", rows(native), file=sys.stderr)
        return 1
    if len(rows(native)) != 4:
        print("expected 4 rtp streams", file=sys.stderr)
        return 1
    print("wasm detect matches native")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
