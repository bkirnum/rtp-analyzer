#!/usr/bin/env python3
"""Run rtp_detect on the synthetic call and check the candidate list.

The capture path, keys, and ports come from tests/data/synthetic_call.json.
tests/data/make_synthetic_call.py reads that manifest. Addresses are RFC 5737
documentation ranges.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tests" / "data" / "make_synthetic_call.py"


def load_generator():
    spec = importlib.util.spec_from_file_location("make_synthetic_call", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = load_generator()

EXPECTED = [
    {
        "key": GEN.AUDIO_ALICE_TO_BOB,
        "src_ip": GEN.ALICE,
        "src_port": GEN.AUDIO_ALICE,
        "dst_ip": GEN.BOB,
        "dst_port": GEN.AUDIO_BOB,
        "ssrc": "0x%08x" % GEN.SSRC_AUDIO_ALICE,
        "packet_count": GEN.AUDIO_PACKETS,
        "codec": "PCMU/8000",
        "pt": 0,
    },
    {
        "key": GEN.AUDIO_BOB_TO_ALICE,
        "src_ip": GEN.BOB,
        "src_port": GEN.AUDIO_BOB,
        "dst_ip": GEN.ALICE,
        "dst_port": GEN.AUDIO_ALICE,
        "ssrc": "0x%08x" % GEN.SSRC_AUDIO_BOB,
        "packet_count": GEN.AUDIO_PACKETS,
        "codec": "PCMU/8000",
        "pt": 0,
    },
    {
        "key": GEN.VIDEO_ALICE_TO_BOB,
        "src_ip": GEN.ALICE,
        "src_port": GEN.VIDEO_ALICE,
        "dst_ip": GEN.BOB,
        "dst_port": GEN.VIDEO_BOB,
        "ssrc": "0x%08x" % GEN.SSRC_VIDEO_ALICE,
        "packet_count": GEN.VIDEO_PACKETS,
        "codec": "H264/90000",
        "pt": 102,
    },
    {
        "key": GEN.VIDEO_BOB_TO_ALICE,
        "src_ip": GEN.BOB,
        "src_port": GEN.VIDEO_BOB,
        "dst_ip": GEN.ALICE,
        "dst_port": GEN.VIDEO_ALICE,
        "ssrc": "0x%08x" % GEN.SSRC_VIDEO_BOB,
        "packet_count": GEN.VIDEO_PACKETS,
        "codec": "H264/90000",
        "pt": 102,
    },
]


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_synthetic_call.py <rtp_detect> <capture>", file=sys.stderr)
        return 2
    tool, capture = sys.argv[1:]
    committed = Path(capture).read_bytes()
    if committed != GEN.build_pcap():
        print("committed capture does not match make_synthetic_call.py", file=sys.stderr)
        return 1
    table = subprocess.run([tool, capture], check=False, capture_output=True, text=True)
    if table.returncode != 0:
        print(table.stderr, file=sys.stderr)
        return 1
    if "PCMU/8000" not in table.stdout or "H264/90000" not in table.stdout:
        print(table.stdout, file=sys.stderr)
        return 1

    result = subprocess.run([tool, capture, "--json"], check=False, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        return 1
    doc = json.loads(result.stdout)
    if doc["error"]:
        print(doc["error"], file=sys.stderr)
        return 1
    counts = {
        "packets_read": 2 + 3 + 2 * GEN.AUDIO_PACKETS + 2 * GEN.VIDEO_PACKETS,
        "sip_packets": 2,
        "rtp_packets": 2 * GEN.AUDIO_PACKETS + 2 * GEN.VIDEO_PACKETS,
        "rtcp_packets": 3,
        "stun_packets": 0,
        "dtls_packets": 0,
    }
    for field, value in counts.items():
        if doc[field] != value:
            print(f"{field}: got {doc[field]} want {value}", file=sys.stderr)
            return 1
    if len(doc["candidates"]) != len(EXPECTED):
        print("unexpected candidate count", len(doc["candidates"]), file=sys.stderr)
        return 1
    by_key = {row["key"]: row for row in doc["candidates"]}
    for expected in EXPECTED:
        row = by_key.get(expected["key"])
        if row is None:
            print("missing", expected["key"], file=sys.stderr)
            return 1
        for field in ("src_ip", "src_port", "dst_ip", "dst_port", "ssrc", "packet_count", "codec"):
            if row[field] != expected[field]:
                print(f"{expected['key']} {field}: got {row[field]!r} want {expected[field]!r}", file=sys.stderr)
                return 1
        if row["kind"] != "rtp" or row["codec_source"] != "sdp":
            print("unexpected kind or codec source", row["kind"], row["codec_source"], file=sys.stderr)
            return 1
        if row["suspicious"] or not row["selected_by_default"] or row["flags"]:
            print("expected a clean stream", expected["key"], row["flags"], file=sys.stderr)
            return 1
        pts = [item["pt"] for item in row["payload_types"]]
        if pts != [expected["pt"]]:
            print("unexpected payload types", expected["key"], pts, file=sys.stderr)
            return 1
        if row["packets_lost_estimate"] != 0:
            print("unexpected loss", expected["key"], row["packets_lost_estimate"], file=sys.stderr)
            return 1
    print("synthetic call ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
