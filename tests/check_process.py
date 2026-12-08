#!/usr/bin/env python3
"""Process selected streams from the synthetic call and a tiny PCMU pcap."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def load_fixture():
    manifest = Path(__file__).resolve().parent / "data" / "synthetic_call.json"
    return json.loads(manifest.read_text(encoding="utf-8"))


FIXTURE = load_fixture()
PCMU_KEYS = [
    FIXTURE["keys"]["audio_alice_to_bob"],
    FIXTURE["keys"]["audio_bob_to_alice"],
]
AUDIO_PORTS = tuple(str(port) for port in FIXTURE["ports"]["audio"])
VIDEO_PORTS = tuple(str(port) for port in FIXTURE["ports"]["video"])


def run(tool, args):
    return subprocess.run([tool, *args], check=False, capture_output=True, text=True)


def write_json(directory, name, streams):
    path = directory / name
    path.write_text(json.dumps({"streams": streams}))
    return path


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


def rtp(seq, timestamp, pt=0):
    return struct.pack(">BBHII", 0x80, pt, seq, timestamp, 0x01020304) + bytes(160)


def synthetic_pcap(path, pt=0):
    packets = []
    for i in range(10):
        frame = ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 4002, rtp(1000 + i, 160 * i, pt))
        packets.append(pcap_packet(1_700_000_000 + i * 0.02, frame))
    blob = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)
    path.write_bytes(blob)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_process.py <rtp_process> <capture>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    capture = Path(sys.argv[2])

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        selection = write_json(root, "pcmu.json", [{"key": key} for key in PCMU_KEYS])
        out = root / "synthetic-call-out"
        result = run(tool, ["--select", str(selection), str(capture), "-o", str(out)])
        if result.returncode != 0:
            return fail(result.stderr)
        files = sorted(p.name for p in out.iterdir())
        joined = "\n".join(files)
        for port in AUDIO_PORTS:
            if port not in joined:
                return fail("missing port " + port + " in " + joined)
        for port in VIDEO_PORTS:
            if port in joined:
                return fail("video port " + port + " was processed\n" + joined)
        csvs = [out / name for name in files if name.endswith(".csv") and name != "mitigation.csv"]
        media = [out / name for name in files if name.endswith(".pcm") or ".PCMU" in name]
        if len(csvs) != 2:
            return fail("expected 2 csv files, got " + joined)
        if len(media) < 2:
            return fail("expected media files, got " + joined)
        for csv in csvs:
            lines = [line for line in csv.read_text(errors="replace").splitlines() if line]
            if len(lines) < 90:
                return fail(f"{csv.name} has {len(lines)} lines")
        for medium in media:
            if medium.stat().st_size <= 0:
                return fail(medium.name + " is empty")

        unknown = write_json(root, "unknown.json", [{"key": "udp|1.2.3.4:1|5.6.7.8:2|0x00000001", "codec": "PCMU/8000"}])
        bad = run(tool, ["--select", str(unknown), str(capture), "-o", str(root / "bad-unknown")])
        if bad.returncode == 0 or "unknown stream key" not in bad.stderr:
            return fail("unknown key did not fail: " + bad.stderr + bad.stdout)

        synth = root / "synth.pcap"
        synthetic_pcap(synth)
        dynamic = root / "dynamic.pcap"
        synthetic_pcap(dynamic, 96)
        synth_key = "udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304"
        no_codec = write_json(root, "no-codec.json", [{"key": synth_key}])
        missing_codec = run(tool, ["--select", str(no_codec), str(dynamic), "-o", str(root / "bad-codec")])
        if "no codec" not in (missing_codec.stderr + missing_codec.stdout):
            return fail("missing codec did not fail: " + missing_codec.stderr + missing_codec.stdout)

        override = write_json(root, "override.json", [{"key": synth_key, "codec": "PCMU/8000"}])
        synth_out = root / "synth-out"
        processed = run(tool, ["--select", str(override), str(synth), "-o", str(synth_out)])
        if processed.returncode != 0:
            return fail(processed.stderr)
        synth_files = [p.name for p in synth_out.iterdir()]
        if not any(name.endswith(".csv") for name in synth_files):
            return fail("override produced no csv: " + " ".join(synth_files))
        if not any("PCMU" in name for name in synth_files):
            return fail("override did not use PCMU: " + " ".join(synth_files))
        if any(port in name for name in synth_files for port in VIDEO_PORTS):
            return fail("tiny synthetic output has the call's video ports")

    print("process selected ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
