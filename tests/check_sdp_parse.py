#!/usr/bin/env python3
"""SDP text built in memory. rtp_detect must not throw, and LF rtpmap lines must parse."""

import json
import socket
import struct
import subprocess
import sys
import tempfile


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


def rtp(pt, seq=1, timestamp=0):
    return struct.pack(">BBHII", 0x80, pt, seq, timestamp, 0x01020304) + bytes(4)


def sip(sdp, newline):
    body = newline.join(sdp) if isinstance(sdp, list) else sdp
    headers = [
        "INVITE sip:1000@10.0.0.2 SIP/2.0",
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1",
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.com>",
        "Call-ID: sdp-parse",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: " + str(len(body.encode("ascii"))),
        "",
        body,
    ]
    return newline.join(headers).encode("ascii")


def pcap(frames):
    packets = [pcap_packet(1_700_000_000 + i * 0.02, frame) for i, frame in enumerate(frames)]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def detect(tool, blob):
    with tempfile.NamedTemporaryFile(suffix=".pcap") as handle:
        handle.write(blob)
        handle.flush()
        result = subprocess.run([tool, handle.name, "--json"], check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "rtp_detect failed")
    return json.loads(result.stdout)


def codecs_for(document, dst_port):
    found = {}
    for row in document["candidates"]:
        if row.get("kind") != "rtp" or row.get("dst_port") != dst_port:
            continue
        for item in row["payload_types"]:
            found[item["pt"]] = (item.get("codec"), item.get("codec_source"))
    return found


def expect(tool, name, frames, checks):
    try:
        document = detect(tool, pcap(frames))
    except RuntimeError as error:
        return fail(name + ": " + str(error))
    for port, expected in checks.items():
        got = codecs_for(document, port)
        for pt, codec in expected.items():
            if got.get(pt) != (codec, "sdp"):
                return fail(f"{name}: port {port} pt {pt} got {got.get(pt)} want {(codec, 'sdp')} all {got}")
    print(name + " ok")
    return 0


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_sdp_parse.py <rtp_detect>", file=sys.stderr)
        return 2
    tool = sys.argv[1]

    def sip_frame(body, newline):
        return ipv4_udp("10.0.0.1", "10.0.0.2", 5060, 5060, sip(body, newline))

    def media(port, pt):
        return ipv4_udp("10.0.0.2", "10.0.0.1", 4000, port, rtp(pt))

    lf_audio = [
        "v=0",
        "o=- 1 1 IN IP4 10.0.0.1",
        "s=-",
        "c=IN IP4 10.0.0.1",
        "t=0 0",
        "m=audio 7078 RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000",
    ]
    status = expect(tool, "lf-only", [sip_frame(lf_audio, "\n"), media(7078, 0)], {7078: {0: "PCMU/8000"}})
    if status:
        return status

    channels = [
        "v=0",
        "c=IN IP4 10.0.0.1",
        "m=audio 7078 RTP/AVP 96",
        "a=rtpmap:96 opus/48000/2",
    ]
    status = expect(tool, "rtpmap-channels", [sip_frame(channels, "\r\n"), media(7078, 96)], {7078: {96: "opus/48000"}})
    if status:
        return status

    # The last attribute is 10 bytes and has no line ending. That used to throw
    # substr(pos 12) because the parser always skipped two bytes after a line.
    truncated = "\n".join([
        "v=0",
        "m=audio 7078 RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000",
        "a=rtpmap:",
        "a=sendrecv",
    ])
    status = expect(tool, "truncated-line", [sip_frame(truncated, "\n"), media(7078, 0)], {7078: {0: "PCMU/8000"}})
    if status:
        return status

    conference = [
        "v=0",
        "o=- 1 1 IN IP4 10.0.0.1",
        "s=conference",
        "c=IN IP4 10.0.0.1",
        "t=0 0",
        "m=audio 7078 RTP/AVP 0 101",
        "a=rtpmap:0 PCMU/8000",
        "a=rtpmap:101 telephone-event/8000",
        "a=fmtp:101 0-11",
        "m=video 9078 RTP/AVP 102 34 99",
        "a=rtpmap:102 H264/90000",
        "a=fmtp:102 profile-level-id=428014",
        "a=rtpmap:34 H263/90000",
        "a=rtpmap:99 MP4V-ES/90000",
        "m=video 9080 RTP/AVP 103",
        "a=rtpmap:103 H264/90000",
    ]
    status = expect(
        tool,
        "multi-codec",
        [sip_frame(conference, "\n"), media(7078, 0), media(7078, 101), media(9078, 102), media(9078, 34), media(9078, 99), media(9080, 103)],
        {
            7078: {0: "PCMU/8000", 101: "telephone-event/8000"},
            9078: {102: "H264/90000", 34: "H263/90000", 99: "MP4V-ES/90000"},
            9080: {103: "H264/90000"},
        },
    )
    if status:
        return status

    # No media lines at all. Detection of a later RTP packet must still finish.
    broken = ["v=0", "a=sendrecv"]
    try:
        document = detect(tool, pcap([sip_frame(broken, "\n"), media(7078, 0)]))
    except RuntimeError as error:
        return fail("malformed: " + str(error))
    if document.get("error"):
        return fail("malformed set an error: " + document["error"])
    static = codecs_for(document, 7078).get(0)
    if static != ("PCMU/8000", "static_pt"):
        return fail("malformed SDP suppressed later RTP: " + str(static))
    print("malformed-sdp ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
