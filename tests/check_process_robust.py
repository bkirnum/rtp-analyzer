#!/usr/bin/env python3
"""Synthetic captures: unsupported codecs and static payload types must not crash."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def fail(message):
    print(message, file=sys.stderr)
    return 1


def pcap_packet(ts, frame):
    usec = int(round((ts - int(ts)) * 1_000_000))
    return struct.pack("<IIII", int(ts), usec, len(frame), len(frame)) + frame


def ipv4_udp(src, dst, sport, dport, payload):
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, 1, 0, 64, 17, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    words = struct.unpack(">10H", header)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, 1, 0, 64, 17, checksum,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return bytes.fromhex("001122334455aabbccddeeff0800") + header + udp


def rtp(pt, seq, timestamp, ssrc=0x01020304, payload=b"\x11" * 20):
    return struct.pack(">BBHII", 0x80, pt, seq, timestamp, ssrc) + payload


def pcap(frames):
    packets = [pcap_packet(1_700_000_000 + i * 0.02, frame) for i, frame in enumerate(frames)]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def run(tool, selection, blob, out):
    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        handle.write(blob)
        handle.flush()
        return subprocess.run(
            [tool, "--select", str(selection), handle.name, "-o", str(out)],
            check=False, capture_output=True, text=True,
        )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_process_robust.py <rtp_process>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evs_key = "udp|10.0.0.1:4000|10.0.0.2:5004|0x01020304"
        pcmu_key = "udp|10.0.0.1:4000|10.0.0.2:5006|0x0a0b0c0d"
        frames = []
        for i in range(4):
            frames.append(ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 5004, rtp(96, 1000 + i, 320 * i, 0x01020304, b"\x04" * 20)))
        for i in range(4):
            frames.append(ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 5006, rtp(0, 2000 + i, 160 * i, 0x0A0B0C0D, bytes(160))))
        # One comfort-noise packet on the PCMU stream.
        frames.append(ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 5006, rtp(13, 2004, 640, 0x0A0B0C0D, bytes([40]))))
        selection = root / "both.json"
        selection.write_text(json.dumps({"streams": [
            {"key": evs_key, "codec": "EVS/16000"},
            {"key": pcmu_key},
        ]}))
        out = root / "both"
        result = run(tool, selection, pcap(frames), out)
        if result.returncode != 0:
            return fail(result.stderr or result.stdout)
        text = result.stdout
        if "decoding not supported yet" not in text or "unsupported" not in text:
            return fail("EVS was not reported unsupported:\n" + text)
        if f"stream {pcmu_key} ok" not in text:
            return fail("PCMU stream did not stay ok:\n" + text)
        names = [path.name for path in out.iterdir()]
        if not any("EVS-16000" in name and name.endswith(".csv") for name in names):
            return fail("EVS csv did not use the 16000 Hz clock: " + " ".join(names))
        payload = [path for path in out.iterdir() if path.name.endswith(".rtp-payload") and "EVS-16000" in path.name]
        if len(payload) != 1 or payload[0].stat().st_size <= 0:
            return fail("EVS raw payload missing: " + " ".join(names))
        pcmu_csv = [path for path in out.iterdir() if "PCMU" in path.name and path.suffix == ".csv"]
        if len(pcmu_csv) != 1:
            return fail("PCMU csv missing: " + " ".join(names))
        pcmu_lines = [line for line in pcmu_csv[0].read_text(errors="replace").splitlines() if line]
        if len(pcmu_lines) < 6:
            return fail("CN packet was not counted in the PCMU csv")

        h263_key = "udp|10.1.0.1:6000|10.1.0.2:6002|0x00000022"
        h263_frames = [
            ipv4_udp("10.1.0.1", "10.1.0.2", 6000, 6002, rtp(34, 1 + i, 3600 * i, 0x00000022, b"\x00" * 16))
            for i in range(3)
        ]
        h263_select = root / "h263.json"
        h263_select.write_text(json.dumps({"streams": [{"key": h263_key}]}))
        h263_out = root / "h263"
        h263 = run(tool, h263_select, pcap(h263_frames), h263_out)
        if h263.returncode != 0:
            return fail(h263.stderr or h263.stdout)
        if f"stream {h263_key} ok" not in h263.stdout:
            return fail("static H.263 was not ok:\n" + h263.stdout)
        raw = [path for path in h263_out.iterdir() if path.suffix != ".csv" and path.stat().st_size > 0]
        csvs = [path for path in h263_out.iterdir() if path.suffix == ".csv" and path.stat().st_size > 0]
        if not raw or not csvs:
            return fail("H.263 outputs: " + " ".join(path.name for path in h263_out.iterdir()))

    print("process robust ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
