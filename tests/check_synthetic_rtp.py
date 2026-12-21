#!/usr/bin/env python3
"""Build a tiny RTP pcap and check detection of one clean PCMU stream."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_helpers import ipv4_udp, pcap_from_frames, rtp_packet


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_synthetic_rtp.py <rtp_detect>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    frames = [
        ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 4002, rtp_packet(0, 1000 + i, 160 * i, 0x01020304, bytes(160)))
        for i in range(10)
    ]
    blob = pcap_from_frames(frames)
    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        handle.write(blob)
        handle.flush()
        result = subprocess.run([tool, handle.name, "--json"], check=False, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        return 1
    doc = json.loads(result.stdout)
    rtp_rows = [row for row in doc["candidates"] if row["kind"] == "rtp"]
    if len(rtp_rows) != 1:
        print("expected one rtp candidate", doc["candidates"], file=sys.stderr)
        return 1
    row = rtp_rows[0]
    expected = {
        "key": "udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304",
        "ssrc": "0x01020304",
        "packet_count": 10,
        "codec": "PCMU/8000",
        "codec_source": "static_pt",
        "seq_first": 1000,
        "seq_last": 1009,
        "packets_lost_estimate": 0,
        "suspicious": False,
        "selected_by_default": True,
        "clock_rate": 8000,
    }
    for field, value in expected.items():
        if row[field] != value:
            print(f"{field}: got {row[field]!r} want {value!r}", file=sys.stderr)
            return 1
    if row["jitter_seconds"] is None or row["jitter_seconds"] > 0.001:
        print("jitter was not near zero", row["jitter_seconds"], file=sys.stderr)
        return 1
    print("synthetic rtp ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
