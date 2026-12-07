#!/usr/bin/env python3
"""WASM processing of the synthetic call's PCMU streams matches native rtp_process."""

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path


PCMU_KEYS = [
    "udp|192.0.2.10:18000|198.51.100.20:18002|0x01020304",
    "udp|198.51.100.20:18002|192.0.2.10:18000|0x05060708",
]


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: check_wasm_process.py <rtp_process> <rtp_detect.js> <synthetic_call.pcap>", file=sys.stderr)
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
        csvs = sorted(path for path in out.iterdir() if path.suffix == ".csv" and path.name != "mitigation.csv")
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
            native_pcm = pcm.read_bytes()
            if base64.b64decode(item["media_base64"]) != native_pcm:
                return fail("pcm differs: " + pcm.name)
            if item.get("decode_status") != "ok":
                return fail("pcmu decode status " + str(item.get("decode_status")) + " " + str(item.get("decode_message")))
            wav = base64.b64decode(item["wav_base64"])
            if wav[:4] != b"RIFF" or wav[8:12] != b"WAVE" or wav[36:40] != b"data":
                return fail("wav header is not PCM: " + pcm.name)
            data_size = int.from_bytes(wav[40:44], "little")
            if wav[44:44 + data_size] != native_pcm:
                return fail("wav samples differ from native pcm: " + pcm.name)
            if not item["payload_base64"]:
                return fail("missing raw payload for " + pcm.name)
        video_key = "udp|192.0.2.10:19000|198.51.100.20:19002|0x11111111"
        video_select = root / "h264.json"
        video_select.write_text(json.dumps({"streams": [{"key": video_key}]}))
        video = subprocess.run(
            ["node", "tests/wasm_process.js", wasm_js, capture, str(video_select)],
            check=False, capture_output=True, text=True,
        )
        if video.returncode != 0:
            return fail(video.stderr or video.stdout)
        video_doc = json.loads(video.stdout)
        if video_doc.get("error") or len(video_doc["streams"]) != 1:
            return fail("video process failed: " + str(video_doc.get("error")))
        h264 = video_doc["streams"][0]
        if h264["packets"] < 50 or not h264["csv"] or not h264["payload_base64"]:
            return fail("video stream is missing stats or payload")
        if h264.get("decode_status") or h264.get("wav_base64"):
            return fail("video stream was decoded")
    print("wasm process matches native")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
