#!/usr/bin/env python3
"""Run rtp_detect on the Linphone lab capture and check the candidate list."""

import json
import subprocess
import sys

EXPECTED = [
    {
        "key": "udp|203.0.113.10:49154|203.0.113.8:7078|0x6036f9da",
        "src_ip": "203.0.113.10",
        "src_port": 49154,
        "dst_ip": "203.0.113.8",
        "dst_port": 7078,
        "ssrc": "0x6036f9da",
        "packet_count": 95,
        "codec": "PCMU/8000",
        "pt": 0,
    },
    {
        "key": "udp|203.0.113.8:7078|203.0.113.10:49154|0x000040c3",
        "src_ip": "203.0.113.8",
        "src_port": 7078,
        "dst_ip": "203.0.113.10",
        "dst_port": 49154,
        "ssrc": "0x000040c3",
        "packet_count": 96,
        "codec": "PCMU/8000",
        "pt": 0,
    },
    {
        "key": "udp|203.0.113.10:57346|203.0.113.8:9078|0xfebe88f3",
        "src_ip": "203.0.113.10",
        "src_port": 57346,
        "dst_ip": "203.0.113.8",
        "dst_port": 9078,
        "ssrc": "0xfebe88f3",
        "packet_count": 89,
        "codec": "H264/90000",
        "pt": 102,
    },
    {
        "key": "udp|203.0.113.8:9078|203.0.113.10:57346|0x00000222",
        "src_ip": "203.0.113.8",
        "src_port": 9078,
        "dst_ip": "203.0.113.10",
        "dst_port": 57346,
        "ssrc": "0x00000222",
        "packet_count": 111,
        "codec": "H264/90000",
        "pt": 102,
    },
]


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_linphone_small.py <rtp_detect> <linphone_small.pcap>", file=sys.stderr)
        return 2
    tool, capture = sys.argv[1:]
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
        "packets_read": 776,
        "sip_packets": 2,
        "rtp_packets": 391,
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
    print("linphone_small ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
