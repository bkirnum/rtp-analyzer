#!/usr/bin/env python3
"""Build the capture named by tests/data/synthetic_call.json.

A stand-in for the old lab capture: two SIP messages with SDP, two PCMU
directions, two H.264 directions, and three RTCP receiver reports. Addresses
are RFC 5737 documentation ranges. Names are example.com and example.invalid.
Nothing here is from a real call.

Regenerate the committed capture with:

    python3 tests/data/make_synthetic_call.py
"""

import json
import socket
import struct
from pathlib import Path


def parse_key(value):
    kind, source, dest, ssrc = value.split("|")
    if kind != "udp":
        raise SystemExit("manifest key must be udp")
    src_ip, src_port = source.rsplit(":", 1)
    dst_ip, dst_port = dest.rsplit(":", 1)
    return src_ip, int(src_port), dst_ip, int(dst_port), int(ssrc, 16)


MANIFEST = json.loads(Path(__file__).with_name("synthetic_call.json").read_text(encoding="utf-8"))
KEYS = MANIFEST["keys"]
AUDIO_ALICE_TO_BOB = KEYS["audio_alice_to_bob"]
AUDIO_BOB_TO_ALICE = KEYS["audio_bob_to_alice"]
VIDEO_ALICE_TO_BOB = KEYS["video_alice_to_bob"]
VIDEO_BOB_TO_ALICE = KEYS["video_bob_to_alice"]
ALICE, AUDIO_ALICE, BOB, AUDIO_BOB, SSRC_AUDIO_ALICE = parse_key(AUDIO_ALICE_TO_BOB)
bob_ip, bob_audio, alice_ip, alice_audio, SSRC_AUDIO_BOB = parse_key(AUDIO_BOB_TO_ALICE)
_, VIDEO_ALICE, _, VIDEO_BOB, SSRC_VIDEO_ALICE = parse_key(VIDEO_ALICE_TO_BOB)
_, video_bob_port, _, video_alice_port, SSRC_VIDEO_BOB = parse_key(VIDEO_BOB_TO_ALICE)
if (bob_ip, bob_audio, alice_ip, alice_audio) != (BOB, AUDIO_BOB, ALICE, AUDIO_ALICE):
    raise SystemExit("audio keys disagree with tests/data/synthetic_call.json")
if (video_bob_port, video_alice_port) != (VIDEO_BOB, VIDEO_ALICE):
    raise SystemExit("video keys disagree with tests/data/synthetic_call.json")
if MANIFEST["ports"]["audio"] != [AUDIO_ALICE, AUDIO_BOB] or MANIFEST["ports"]["video"] != [VIDEO_ALICE, VIDEO_BOB]:
    raise SystemExit("ports disagree with the keys in tests/data/synthetic_call.json")
AUDIO_PACKETS = 96
VIDEO_PACKETS = 80
PCMU_PT = 0
H264_PT = 102


def pcap_packet(ts_us, frame):
    sec = ts_us // 1_000_000
    usec = ts_us % 1_000_000
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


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
    eth = bytes.fromhex("001122334455aabbccddeeff0800")
    return eth + header + udp


def rtp(pt, seq, timestamp, ssrc, payload):
    header = struct.pack(">BBHII", 0x80, pt & 0x7F, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
    return header + payload


def rtcp_rr(ssrc):
    # One empty receiver report: 8 bytes, length field 1.
    return struct.pack(">BBHI", 0x80, 201, 1, ssrc)


def sip(start_line, source_ip, audio_port, video_port):
    body = "\r\n".join([
        "v=0",
        "o=- 1 1 IN IP4 " + source_ip,
        "s=synthetic",
        "c=IN IP4 " + source_ip,
        "t=0 0",
        "m=audio %d RTP/AVP 0" % audio_port,
        "a=rtpmap:0 PCMU/8000",
        "m=video %d RTP/AVP 102" % video_port,
        "a=rtpmap:102 H264/90000",
        "",
    ])
    headers = [
        start_line,
        "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bKsynthetic" % source_ip,
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.invalid>;tag=2",
        "Call-ID: synthetic-call@example.com",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: %d" % len(body.encode("ascii")),
        "",
        body,
    ]
    return "\r\n".join(headers).encode("ascii")


def build_packets():
    epoch_us = 1_700_000_000 * 1_000_000
    items = []
    items.append((epoch_us, ipv4_udp(
        ALICE, BOB, 5060, 5060,
        sip("INVITE sip:bob@example.invalid SIP/2.0", ALICE, AUDIO_ALICE, VIDEO_ALICE),
    )))
    items.append((epoch_us + 1_000, ipv4_udp(
        BOB, ALICE, 5060, 5060,
        sip("SIP/2.0 200 OK", BOB, AUDIO_BOB, VIDEO_BOB),
    )))
    pcmu = b"\xff" * 160
    h264 = b"\x00" * 40
    start = epoch_us + 20_000
    for index in range(AUDIO_PACKETS):
        when = start + index * 20_000
        items.append((when, ipv4_udp(
            ALICE, BOB, AUDIO_ALICE, AUDIO_BOB,
            rtp(PCMU_PT, index, index * 160, SSRC_AUDIO_ALICE, pcmu),
        )))
        items.append((when + 5_000, ipv4_udp(
            BOB, ALICE, AUDIO_BOB, AUDIO_ALICE,
            rtp(PCMU_PT, index, index * 160, SSRC_AUDIO_BOB, pcmu),
        )))
    for index in range(VIDEO_PACKETS):
        when = start + index * 40_000
        items.append((when + 1_000, ipv4_udp(
            ALICE, BOB, VIDEO_ALICE, VIDEO_BOB,
            rtp(H264_PT, index, index * 3_600, SSRC_VIDEO_ALICE, h264),
        )))
        items.append((when + 3_000, ipv4_udp(
            BOB, ALICE, VIDEO_BOB, VIDEO_ALICE,
            rtp(H264_PT, index, index * 3_600, SSRC_VIDEO_BOB, h264),
        )))
    # Three receiver reports, on the odd ports next to the media ports.
    reports = [
        (start + 100_000, ALICE, AUDIO_ALICE + 1, BOB, AUDIO_BOB + 1, SSRC_AUDIO_ALICE),
        (start + 200_000, BOB, AUDIO_BOB + 1, ALICE, AUDIO_ALICE + 1, SSRC_AUDIO_BOB),
        (start + 300_000, ALICE, VIDEO_ALICE + 1, BOB, VIDEO_BOB + 1, SSRC_VIDEO_ALICE),
    ]
    for when, src, sport, dst, dport, ssrc in reports:
        items.append((when, ipv4_udp(src, dst, sport, dport, rtcp_rr(ssrc))))
    items.sort(key=lambda item: item[0])
    return items


def build_pcap():
    packets = [pcap_packet(ts, frame) for ts, frame in build_packets()]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def assert_documentation_only(blob):
    import re
    strings = [match.decode("ascii") for match in re.findall(rb"[\x20-\x7e]{4,}", blob)]
    text = "\n".join(strings)
    if "Cookie" in text or "Set-Cookie" in text:
        raise SystemExit("synthetic capture contains a cookie header")
    allowed_suffixes = ("@example.com", "@example.invalid")
    for email in re.findall(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text):
        if not email.endswith(allowed_suffixes):
            raise SystemExit("unexpected email in synthetic capture")
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        if not (ip.startswith("192.0.2.") or ip.startswith("198.51.100.") or ip.startswith("203.0.113.")):
            raise SystemExit("unexpected address in synthetic capture text")


def main():
    blob = build_pcap()
    assert_documentation_only(blob)
    destination = Path(__file__).resolve().parents[2] / MANIFEST["path"]
    destination.write_bytes(blob)
    print("wrote %s (%d bytes)" % (destination, len(blob)))


if __name__ == "__main__":
    main()
