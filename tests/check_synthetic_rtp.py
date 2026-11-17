#!/usr/bin/env python3
"""Build a tiny RTP pcap and check detection of one clean PCMU stream."""

import json
import socket
import struct
import subprocess
import sys
import tempfile


def pcap_packet(ts, frame):
    usec = int((ts - int(ts)) * 1_000_000)
    return struct.pack("<IIII", int(ts), usec, len(frame), len(frame)) + frame


def ipv4_udp(src, dst, sport, dport, payload):
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_len,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    checksum = 0
    words = struct.unpack(">10H", header)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        ip_len,
        1,
        0,
        64,
        17,
        checksum,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    eth = bytes.fromhex("001122334455aabbccddeeff0800")
    return eth + header + udp


def rtp(seq, timestamp, ssrc=0x01020304, pt=0):
    return struct.pack(">BBHII", 0x80, pt, seq, timestamp, ssrc) + bytes(160)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_synthetic_rtp.py <rtp_detect>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    packets = []
    for i in range(10):
        frame = ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 4002, rtp(1000 + i, 160 * i))
        packets.append(pcap_packet(1_700_000_000 + i * 0.02, frame))
    blob = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)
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
