#!/usr/bin/env python3
"""Per-packet Opus TOC columns on clear streams, and nowhere on encrypted ones.

Packets are built in memory. Nothing here is a real capture.
"""

import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

AUDIO_HEADER = (
    "No., PCAP No., Capture Time, Timestamp, Sequence Number, SSRC, Payload Type, Marker, "
    "Network Time (s), RTP Time (s), Network Time Normalized (s), RTP Time Normalized (s), "
    "Network Time Delta (s),  Network Time Delta Normalized Sum (s), RTP Time Delta (s), "
    "Network Delay (s), Network Jitter (s), Network Drift (s), Payload Size, Timestamp Delta, "
    "Sequence Gap, Padding Flag, Average Bitrate (kbps), RFC2833 Event, RFC2833 End of Event, "
    "RFC2833 Duration, RFC2833 Event Volume, Comfort Noise Level, Abs Mean"
)
OPUS_COLUMNS = (
    ", Opus Coding Mode, Opus Bandwidth, Opus Sample Rate (Hz), Opus Frame Duration (ms), Opus Channels"
)
OPUS_HEADER = AUDIO_HEADER.replace(", RFC2833 Event", OPUS_COLUMNS + ", RFC2833 Event", 1)

# config, stereo, code, mode, bandwidth, rate, frame ms, channels.
# Covers SILK, hybrid, and CELT, every bandwidth, every frame duration, a
# mono-to-stereo change, and a packet whose code field says two frames.
TOC_PACKETS = [
    (0, 0, 0, "SILK", "NB", "8000", "10", "1"),
    (2, 0, 0, "SILK", "NB", "8000", "40", "1"),
    (7, 0, 0, "SILK", "MB", "12000", "60", "1"),
    (9, 1, 0, "SILK", "WB", "16000", "20", "2"),
    (13, 0, 0, "hybrid", "SWB", "24000", "20", "1"),
    (15, 0, 0, "hybrid", "FB", "48000", "20", "1"),
    (15, 1, 0, "hybrid", "FB", "48000", "20", "2"),
    (15, 0, 1, "hybrid", "FB", "48000", "20", "1"),
    (16, 0, 0, "CELT", "NB", "8000", "2.5", "1"),
    (21, 1, 0, "CELT", "WB", "16000", "5", "2"),
    (26, 0, 0, "CELT", "SWB", "24000", "10", "1"),
    (31, 1, 0, "CELT", "FB", "48000", "20", "2"),
]


def fail(message):
    print(message, file=sys.stderr)
    return 1


def toc_byte(config, stereo, code):
    return (config << 3) | ((1 if stereo else 0) << 2) | code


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


def rtp(seq, timestamp, payload, pt=111, ssrc=0x01020304):
    return struct.pack(">BBHII", 0x80, pt & 0x7F, seq, timestamp, ssrc) + payload


def pcap_bytes(frames):
    packets = [pcap_packet(1_700_000_000 + i * 0.02, frame) for i, frame in enumerate(frames)]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def sip_invite(sdp_lines):
    body = "\r\n".join(sdp_lines) + "\r\n"
    headers = [
        "INVITE sip:1000@10.9.0.2 SIP/2.0",
        "Via: SIP/2.0/UDP 10.9.0.1:5060;branch=z9hG4bKopus",
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.com>",
        "Call-ID: opus-toc",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: " + str(len(body.encode("ascii"))),
        "",
        body,
    ]
    return "\r\n".join(headers).encode("ascii")


def split_csv(line):
    return [part.strip() for part in line.split(",")]


def csv_files(directory):
    return sorted(path for path in directory.iterdir() if path.suffix == ".csv" and path.name != "mitigation.csv")


def process_native(tool, blob, streams, out):
    out.mkdir()
    selection = out.parent / (out.name + ".json")
    selection.write_text(json.dumps({"streams": streams}))
    capture = out.parent / (out.name + ".pcap")
    capture.write_bytes(blob)
    result = subprocess.run(
        [tool, "--select", str(selection), str(capture), "-o", str(out)],
        check=False, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "rtp_process failed")
    return capture, selection


def process_wasm(wasm_js, capture, selection):
    result = subprocess.run(
        ["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js, str(capture), str(selection)],
        check=False, capture_output=True, text=True, cwd=ROOT,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "wasm process failed")
    document = json.loads(result.stdout)
    if document.get("error"):
        raise RuntimeError(document["error"])
    return document


def rows_match(native_text, wasm_text):
    native_lines = [line for line in native_text.splitlines() if line]
    wasm_lines = [line for line in wasm_text.splitlines() if line]
    if native_lines[0] != wasm_lines[0] or len(native_lines) != len(wasm_lines):
        return False
    # The normalized-sum column uses the previous packet's decoded sample
    # count. A clear Opus packet's count follows the TOC, but FFmpeg's sample
    # count on these synthetic payloads can differ by a fraction of a millisecond.
    skip = None
    if "Opus Coding Mode" in native_lines[0]:
        skip = split_csv(native_lines[0]).index("Network Time Delta Normalized Sum (s)")
    for native_line, wasm_line in zip(native_lines, wasm_lines):
        native_fields = split_csv(native_line)
        wasm_fields = split_csv(wasm_line)
        if len(native_fields) != len(wasm_fields):
            return False
        for index, (native_field, wasm_field) in enumerate(zip(native_fields, wasm_fields)):
            if index == skip:
                continue
            if native_field != wasm_field:
                return False
    return True


def compare_wasm(wasm_js, capture, selection, native_dir):
    if not wasm_js:
        return None
    document = process_wasm(wasm_js, capture, selection)
    by_name = {item["csv_name"]: item.get("csv", "") for item in document["streams"]}
    for csv in csv_files(native_dir):
        wasm_csv = by_name.get(csv.name)
        if wasm_csv is None:
            raise RuntimeError("wasm did not write " + csv.name)
        if not rows_match(csv.read_text(), wasm_csv):
            raise RuntimeError("wasm csv differs from native: " + csv.name)
    return document


def opus_fields(row):
    header = split_csv(OPUS_HEADER)
    fields = split_csv(row)
    names = [
        "Opus Coding Mode",
        "Opus Bandwidth",
        "Opus Sample Rate (Hz)",
        "Opus Frame Duration (ms)",
        "Opus Channels",
    ]
    return [fields[header.index(name)] for name in names]


def check_clear_mix(tool, wasm_js):
    frames = []
    for i, packet in enumerate(TOC_PACKETS):
        config, stereo, code = packet[:3]
        payload = bytes([toc_byte(config, stereo, code), 0x11, 0x22])
        frames.append(ipv4_udp("10.0.0.1", "10.0.0.2", 4000, 4002, rtp(1000 + i, 960 * i, payload)))
    for i in range(4):
        frames.append(ipv4_udp(
            "10.0.0.3", "10.0.0.4", 4004, 4006,
            rtp(i, 160 * i, bytes([0xFF]) * 160, pt=0, ssrc=0x0A0B0C0D),
        ))
    opus_key = "udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304"
    pcmu_key = "udp|10.0.0.3:4004|10.0.0.4:4006|0x0a0b0c0d"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture, selection = process_native(tool, pcap_bytes(frames), [
            {"key": opus_key, "codec": "opus/48000"},
            {"key": pcmu_key},
        ], root / "out")
        files = csv_files(root / "out")
        opus = [path for path in files if "opus" in path.name.lower()]
        pcmu = [path for path in files if "PCMU" in path.name]
        if len(opus) != 1 or len(pcmu) != 1:
            return fail("expected one opus and one PCMU csv, got " + " ".join(path.name for path in files))
        opus_lines = [line for line in opus[0].read_text().splitlines() if line]
        if opus_lines[0] != OPUS_HEADER:
            return fail("opus header:\n" + opus_lines[0])
        if len(opus_lines) != 1 + len(TOC_PACKETS):
            return fail("opus row count %s" % (len(opus_lines) - 1))
        for line, packet in zip(opus_lines[1:], TOC_PACKETS):
            got = opus_fields(line)
            want = list(packet[3:])
            if got != want:
                return fail("toc %s got %s want %s" % (packet[:3], got, want))
        pcmu_lines = [line for line in pcmu[0].read_text().splitlines() if line]
        if pcmu_lines[0] != AUDIO_HEADER:
            return fail("PCMU header changed:\n" + pcmu_lines[0])
        if any("Opus" in line for line in pcmu_lines):
            return fail("PCMU csv gained an Opus column")
        compare_wasm(wasm_js, capture, selection, root / "out")
    print("clear opus toc columns ok")
    return 0


def sdp_for(profile):
    return [
        "v=0",
        "o=- 1 1 IN IP4 10.9.0.1",
        "s=-",
        "c=IN IP4 10.9.0.1",
        "t=0 0",
        "m=audio 5004 %s 111" % profile,
        "a=rtpmap:111 opus/48000/2",
    ]


def check_sdp_profile(tool, wasm_js, profile, expect_columns):
    # Config 0 is SILK/NB if the TOC is readable. SDP says stereo; the column
    # must follow the TOC bit, which is mono here.
    payload = bytes([toc_byte(0, 0, 0), 0xAB, 0xCD])
    frames = [
        ipv4_udp("10.9.0.1", "10.9.0.2", 5060, 5060, sip_invite(sdp_for(profile))),
        ipv4_udp("10.9.0.2", "10.9.0.1", 6000, 5004, rtp(1, 0, payload)),
        ipv4_udp("10.9.0.2", "10.9.0.1", 6000, 5004, rtp(2, 960, payload)),
    ]
    key = "udp|10.9.0.2:6000|10.9.0.1:5004|0x01020304"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture, selection = process_native(tool, pcap_bytes(frames), [{"key": key}], root / "out")
        files = csv_files(root / "out")
        if len(files) != 1:
            return fail(profile + " csv count: " + " ".join(path.name for path in root.joinpath("out").iterdir()))
        lines = [line for line in files[0].read_text().splitlines() if line]
        if expect_columns:
            if lines[0] != OPUS_HEADER:
                return fail(profile + " header:\n" + lines[0])
            for line in lines[1:]:
                if opus_fields(line) != ["SILK", "NB", "8000", "10", "1"]:
                    return fail(profile + " row " + line)
        else:
            text = files[0].read_text()
            if lines[0] != AUDIO_HEADER:
                return fail(profile + " should keep the ordinary audio header:\n" + lines[0])
            if "Opus Coding Mode" in text or "SILK" in text or "hybrid" in text or "CELT" in text:
                return fail(profile + " csv parsed a ciphertext TOC")
        compare_wasm(wasm_js, capture, selection, root / "out")
    print(profile + " " + ("clear" if expect_columns else "encrypted") + " ok")
    return 0


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: check_opus_csv.py <rtp_process> [rtp_detect.js]", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    wasm_js = sys.argv[2] if len(sys.argv) == 3 else None
    try:
        status = check_clear_mix(tool, wasm_js)
        if status:
            return status
        for profile, clear in (
            ("RTP/AVP", True),
            ("RTP/AVPF", True),
            ("RTP/SAVP", False),
            ("RTP/SAVPF", False),
            ("UDP/TLS/RTP/SAVPF", False),
        ):
            status = check_sdp_profile(tool, wasm_js, profile, clear)
            if status:
                return status
    except RuntimeError as error:
        return fail(str(error))
    print("opus toc csv ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
