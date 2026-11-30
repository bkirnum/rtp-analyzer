#!/usr/bin/env python3
"""Synthetic rtpmap clock rates. No real captures.

RFC 4566: <encoding name>/<clock rate>[/<encoding parameters>]
clock_rate is the second field. opus/48000/2 is 48000, not 2.
"""

import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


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


def rtp(pt, seq, timestamp, ssrc):
    return struct.pack(">BBHII", 0x80, pt & 0x7F, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc) + bytes(4)


def sip(sdp):
    body = "\r\n".join(sdp)
    headers = [
        "INVITE sip:1000@10.0.0.2 SIP/2.0",
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKclock",
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.com>",
        "Call-ID: clock-rate",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: " + str(len(body.encode("ascii"))),
        "",
        body,
    ]
    return "\r\n".join(headers).encode("ascii")


# dst port, payload type, timestamp step, ssrc, expected detect row.
CASES = [
    (4002, 96, 960, 0x11111111, "opus/48000", "sdp", 48000, "2"),
    (4004, 97, 960, 0x22222222, "opus/48000", "sdp", 48000, ""),
    (4006, 0, 160, 0x33333333, "PCMU/8000", "sdp", 8000, ""),
    (4008, 0, 160, 0x44444444, "PCMU/8000", "sdp", 8000, "1"),
    (4012, 102, 3000, 0x55555555, "H264/90000", "sdp", 90000, ""),
    (4014, 111, 160, 0x66666666, "", "unknown", 0, ""),
]


def sdp_lines():
    return [
        "v=0",
        "o=- 1 1 IN IP4 10.0.0.1",
        "s=-",
        "c=IN IP4 10.0.0.1",
        "t=0 0",
        "m=audio 4002 RTP/AVP 96",
        "a=rtpmap:96 opus/48000/2",
        "m=audio 4004 RTP/AVP 97",
        "a=rtpmap:97 opus/48000",
        "m=audio 4006 RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000",
        "m=audio 4008 RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000/1",
        "m=video 4012 RTP/AVP 102",
        "a=rtpmap:102 H264/90000",
        "m=audio 4014 RTP/AVP 111",
    ]


def pcap_bytes():
    frames = [ipv4_udp("10.0.0.1", "10.0.0.2", 5060, 5060, sip(sdp_lines()))]
    for port, pt, step, ssrc, *_rest in CASES:
        for index in range(4):
            frames.append(ipv4_udp("10.0.0.1", "10.0.0.2", 5000, port, rtp(pt, 1000 + index, step * index, ssrc)))
    packets = [pcap_packet(1_700_000_000 + index * 0.02, frame) for index, frame in enumerate(frames)]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def run_json(args):
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "command failed")
    return json.loads(result.stdout)


def rtp_by_port(document):
    found = {}
    for row in document["candidates"]:
        if row.get("kind") != "rtp":
            continue
        found[row["dst_port"]] = row
    return found


def check_detect(tool, blob):
    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        handle.write(blob)
        handle.flush()
        document = run_json([tool, handle.name, "--json"])
    if document.get("error"):
        return fail(document["error"])
    rows = rtp_by_port(document)
    for port, _pt, _step, _ssrc, codec, source, clock, parameters in CASES:
        row = rows.get(port)
        if row is None:
            return fail("missing detect row for port %s" % port)
        if row.get("codec") != codec or row.get("codec_source") != source:
            return fail("port %s codec %s/%s want %s/%s" % (port, row.get("codec"), row.get("codec_source"), codec, source))
        if row.get("clock_rate") != clock:
            return fail("port %s clock_rate %s want %s" % (port, row.get("clock_rate"), clock))
        if row.get("encoding_parameters") != parameters:
            return fail("port %s encoding_parameters %r want %r" % (port, row.get("encoding_parameters"), parameters))
    print("detect clock rates ok")
    return 0


def selection_for(rows):
    streams = []
    for port, _pt, _step, _ssrc, codec, source, _clock, _parameters in CASES:
        item = {"key": rows[port]["key"]}
        if source == "unknown":
            item["codec"] = "opus/48000/2"
        streams.append(item)
    return {"streams": streams}


def check_process(command, blob, rows):
    selection = selection_for(rows)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "clock.pcap"
        chosen = root / "selection.json"
        capture.write_bytes(blob)
        chosen.write_text(json.dumps(selection))
        document = run_json(command + [str(capture), str(chosen)])
    if document.get("error"):
        return fail(document["error"])
    by_key = {item["key"]: item for item in document["streams"]}
    for port, _pt, _step, _ssrc, codec, source, clock, parameters in CASES:
        key = rows[port]["key"]
        stream = by_key.get(key)
        if stream is None:
            return fail("missing process stream " + key)
        if source == "unknown":
            codec = "opus/48000"
            clock = 48000
            parameters = "2"
        if stream.get("codec") != codec:
            return fail("process port %s codec %s want %s" % (port, stream.get("codec"), codec))
        if stream.get("clock_rate") != clock:
            return fail("process port %s clock_rate %s want %s" % (port, stream.get("clock_rate"), clock))
        if stream.get("encoding_parameters") != parameters:
            return fail("process port %s encoding_parameters %r want %r" % (port, stream.get("encoding_parameters"), parameters))
    print("process clock rates ok")
    return 0


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print("usage: check_clock_rate.py <rtp_detect> <stream_json> [rtp_detect.js]", file=sys.stderr)
        return 2
    detect_tool = sys.argv[1]
    stream_json = sys.argv[2]
    wasm_js = sys.argv[3] if len(sys.argv) == 4 else ""
    blob = pcap_bytes()
    status = check_detect(detect_tool, blob)
    if status:
        return status
    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        handle.write(blob)
        handle.flush()
        document = run_json([detect_tool, handle.name, "--json"])
    rows = rtp_by_port(document)
    status = check_process([stream_json], blob, rows)
    if status:
        return status
    if wasm_js:
        status = check_process(["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js], blob, rows)
        if status:
            return status
        print("wasm process clock rates ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
