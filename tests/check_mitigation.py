#!/usr/bin/env python3
"""Synthetic loss-mitigation captures. Never a real packet capture.

Usage:
  check_mitigation.py <stream_json> <rtp_process> [rtp_detect.js]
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
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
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
    return bytes.fromhex("001122334455aabbccddeeff0800") + header + udp


def rtp(pt, seq, timestamp, ssrc, payload):
    return struct.pack(">BBHII", 0x80, pt & 0x7F, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc) + payload


def sip(sdp):
    body = "\r\n".join(sdp)
    headers = [
        "INVITE sip:1000@10.1.0.2 SIP/2.0",
        "Via: SIP/2.0/UDP 10.1.0.1:5060;branch=z9hG4bKmitigation",
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.com>",
        "Call-ID: loss-mitigation",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: " + str(len(body.encode("ascii"))),
        "",
        body,
    ]
    return "\r\n".join(headers).encode("ascii")


def pcap(items):
    packets = [pcap_packet(ts, frame) for ts, frame in items]
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(packets)


def rtcp_nack(sender, media, pairs):
    body = struct.pack(">II", sender, media)
    for pid, blp in pairs:
        body += struct.pack(">HH", pid & 0xFFFF, blp & 0xFFFF)
    header = struct.pack(">BBH", 0x81, 205, len(body) // 4)
    return header + body


def red_payload(block_pt, primary, redundant=None, offset=0):
    if redundant is None:
        return bytes([block_pt & 0x7F]) + primary
    length = len(redundant)
    header = bytes([
        0x80 | (block_pt & 0x7F),
        (offset >> 6) & 0xFF,
        ((offset & 0x3F) << 2) | ((length >> 8) & 0x03),
        length & 0xFF,
        block_pt & 0x7F,
    ])
    return header + redundant + primary


def ulpfec_payload(sn_base, bit_indexes):
    mask = 0
    for bit in bit_indexes:
        mask |= 1 << (15 - bit)
    return struct.pack(">BBHIHHH", 0x00, 0x00, sn_base & 0xFFFF, 0, 0, 0, mask)


def key_for(src, sport, dst, dport, ssrc):
    return "udp|%s:%d|%s:%d|0x%08x" % (src, sport, dst, dport, ssrc)


def process_native(tool, blob, streams):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "capture.pcap"
        selection = root / "selection.json"
        capture.write_bytes(blob)
        selection.write_text(json.dumps({"streams": streams}))
        result = subprocess.run(
            [tool, str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "stream_json failed")
        return json.loads(result.stdout)


def process_wasm(wasm_js, blob, streams):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "capture.pcap"
        selection = root / "selection.json"
        capture.write_bytes(blob)
        selection.write_text(json.dumps({"streams": streams}))
        result = subprocess.run(
            ["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js, str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "wasm process failed")
        return json.loads(result.stdout)


def report_of(document, stream_key):
    if document.get("error"):
        raise RuntimeError(document["error"])
    for stream in document.get("streams", []):
        if stream.get("key") == stream_key:
            report = stream.get("mitigation")
            if not report:
                raise RuntimeError("missing mitigation on " + stream_key)
            return stream, report
    raise RuntimeError("missing stream " + stream_key)


def near(value, expected, tolerance=0.002):
    return abs(float(value) - expected) <= tolerance


def check_counts(name, report, expected):
    for field, value in expected.items():
        if report.get(field) != value:
            return fail(f"{name}: {field}={report.get(field)} want {value}")
    return 0


def rtx_capture(fid):
    media = 10
    repair = 11
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=audio 5002 RTP/AVPF 0 96",
        "a=rtpmap:0 PCMU/8000",
        "a=rtcp-fb:0 nack",
        "a=rtpmap:96 rtx/8000",
        "a=fmtp:96 apt=0",
    ]
    if fid:
        sdp.append("a=ssrc-group:FID 10 11")
    payload = b"\xff" * 160
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    media_pkts = [(10, 0, 0.000), (11, 160, 0.020), (12, 320, 0.040), (15, 800, 0.060)]
    for seq, timestamp, offset in media_pkts:
        items.append((t0 + offset, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5002, rtp(0, seq, timestamp, media, payload))))
    items.append((t0 + 0.070, ipv4_udp("10.1.0.2", "10.1.0.1", 5003, 40000, rtcp_nack(99, media, [(13, 0x0001)]))))
    items.append((t0 + 0.110, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5002, rtp(96, 1, 480, repair, struct.pack(">H", 13) + payload))))
    if fid:
        items.append((t0 + 0.370, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5002, rtp(96, 2, 640, repair, struct.pack(">H", 14) + payload))))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", 5002, media)


def red_capture():
    ssrc = 0x20
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=audio 5004 RTP/AVP 111 112",
        "a=rtpmap:111 red/48000/2",
        "a=rtpmap:112 opus/48000/2",
        "a=fmtp:112 useinbandfec=1",
    ]
    primary = b"\x01\x02\x03\x04"
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    plan = [
        (1, 0, 0.000, None, 0),
        (2, 960, 0.020, None, 0),
        (3, 1920, 0.040, None, 0),
        (5, 3840, 0.080, primary, 960),
        (7, 5760, 0.120, primary, 1920),
    ]
    for seq, timestamp, offset, redundant, red_offset in plan:
        payload = red_payload(112, primary, redundant, red_offset)
        items.append((t0 + offset, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5004, rtp(111, seq, timestamp, ssrc, payload))))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", 5004, ssrc)


def fec_capture():
    media = 0x30
    flex = 0x31
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=video 5006 RTP/AVPF 96 98 99",
        "a=rtpmap:96 VP8/90000",
        "a=rtcp-fb:96 nack",
        "a=rtpmap:98 ulpfec/90000",
        "a=rtpmap:99 flexfec-03/90000",
    ]
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    for seq, timestamp, offset in ((1000, 0, 0.000), (1001, 3000, 0.020), (1002, 6000, 0.040), (1004, 12000, 0.060)):
        items.append((t0 + offset, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5006, rtp(96, seq, timestamp, media, b"\x10\x00\x00\x00"))))
    items.append((t0 + 0.080, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, 5006,
        rtp(98, 1005, 15000, media, ulpfec_payload(1000, [0, 1, 2, 3, 4])),
    )))
    items.append((t0 + 0.100, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, 5006,
        rtp(99, 1, 0, flex, b"\x00" * 20),
    )))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", 5006, media)


def bits_to_bytes(bits):
    if len(bits) % 8:
        raise RuntimeError("bit length " + str(len(bits)))
    out = bytearray()
    for index in range(0, len(bits), 8):
        value = 0
        for bit in bits[index:index + 8]:
            value = (value << 1) | (1 if bit else 0)
        out.append(value)
    return bytes(out)


def rfc_mask(offsets):
    need = max(offsets) if offsets else 0
    if need >= 110:
        raise RuntimeError("rfc mask too long")
    length = 15 if need < 15 else 46 if need < 46 else 110
    bits = [0] * length
    for offset in offsets:
        bits[offset] = 1
    blocks = 1 if length == 15 else 2 if length == 46 else 3
    chunk = [1 if blocks > 1 else 0] + bits[0:15]
    out = bytearray(bits_to_bytes(chunk))
    if blocks > 1:
        out += bits_to_bytes([1 if blocks > 2 else 0] + bits[15:46])
    if blocks > 2:
        out += bits_to_bytes(bits[46:110])
    return bytes(out)


def draft_mask(offsets):
    need = max(offsets) if offsets else 0
    if need >= 109:
        raise RuntimeError("draft mask too long")
    length = 15 if need < 15 else 46 if need < 46 else 109
    bits = [0] * length
    for offset in offsets:
        bits[offset] = 1
    blocks = 1 if length == 15 else 2 if length == 46 else 3
    chunk = [1 if blocks == 1 else 0] + bits[0:15]
    out = bytearray(bits_to_bytes(chunk))
    if blocks > 1:
        out += bits_to_bytes([1 if blocks == 2 else 0] + bits[15:46])
    if blocks > 2:
        out += bits_to_bytes([1] + bits[46:109])
    return bytes(out)


def rtp_csrc(pt, seq, timestamp, ssrc, csrcs, payload):
    header = struct.pack(">BBHII", 0x80 | (len(csrcs) & 0x0F), pt & 0x7F, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
    for csrc in csrcs:
        header += struct.pack(">I", csrc)
    return header + payload


def rfc_flex_mask(sn_base, offsets):
    return struct.pack(">BBHIH", 0x00, 0x00, 0, 0, sn_base & 0xFFFF) + rfc_mask(offsets)


def rfc_flex_ld(sn_base, columns, rows):
    return struct.pack(">BBHIHBB", 0x40, 0x00, 0, 0, sn_base & 0xFFFF, columns & 0xFF, rows & 0xFF)


def rfc_flex_retx(seq, media_ssrc):
    return struct.pack(">BBHII", 0x80, 0x00, seq & 0xFFFF, 0, media_ssrc)


def draft_flex_ld(groups):
    head = struct.pack(">BBHIB", 0x40, 0x00, 0, 0, len(groups)) + b"\x00\x00\x00"
    body = b""
    for ssrc, sn_base, columns, rows in groups:
        body += struct.pack(">IHBB", ssrc, sn_base & 0xFFFF, columns & 0xFF, rows & 0xFF)
    return head + body


def draft_flex_mask(groups):
    head = struct.pack(">BBHIB", 0x00, 0x00, 0, 0, len(groups)) + b"\x00\x00\x00"
    body = b""
    for ssrc, sn_base, offsets in groups:
        body += struct.pack(">IH", ssrc, sn_base & 0xFFFF) + draft_mask(offsets)
    return head + body


def flex_sdp(port, lines, groups, payloads="96 99"):
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=video %d RTP/AVPF %s" % (port, payloads),
        "a=rtpmap:96 VP8/90000",
        "a=rtcp-fb:96 nack",
    ]
    sdp.extend(lines)
    for media, repair in groups:
        sdp.append("a=ssrc-group:FEC-FR %d %d" % (media, repair))
    return sdp


def add_media(items, t0, port, ssrc, rows):
    for seq, timestamp, offset in rows:
        items.append((t0 + offset, ipv4_udp(
            "10.1.0.1", "10.1.0.2", 40000, port, rtp(96, seq, timestamp, ssrc, b"\x10\x00\x00\x00"),
        )))


def add_flex(items, t0, port, repair, offset, packet):
    items.append((t0 + offset, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, port, packet)))


def flex_single_capture():
    port, media, repair = 5010, 48, 49
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (12, 6000, 0.040), (14, 12000, 0.060)])
    items.append((t0 + 0.070, ipv4_udp("10.1.0.2", "10.1.0.1", 5003, 40000, rtcp_nack(99, media, [(13, 0)]))))
    add_flex(items, t0, port, repair, 0.100, rtp_csrc(99, 1, 0, repair, [media], rfc_flex_mask(10, [0, 1, 2, 3, 4])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_k_capture():
    port, media, repair = 5012, 60, 61
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=2000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    present = [seq for seq in range(300, 318) if seq != 316]
    add_media(items, t0, port, media, [(seq, index * 3000, index * 0.020) for index, seq in enumerate(present)])
    add_flex(items, t0, port, repair, 0.340, rtp_csrc(99, 1, 0, repair, [media], rfc_flex_mask(300, [0, 16])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_draft_k_capture():
    port, media, repair = 5014, 62, 63
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec-03/90000", "a=fmtp:99 repair-window=2000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    present = [seq for seq in range(300, 318) if seq != 316]
    add_media(items, t0, port, media, [(seq, index * 3000, index * 0.020) for index, seq in enumerate(present)])
    add_flex(items, t0, port, repair, 0.340, rtp(99, 1, 0, repair, draft_flex_mask([(media, 300, [0, 16])])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_multi_capture(block_b):
    port, media_a, media_b, repair = 5016, 80, 81, 82
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec-03/90000", "a=fmtp:99 repair-window=1000000"], [(media_a, repair), (media_b, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media_a, [(10, 0, 0.000), (11, 3000, 0.020), (12, 6000, 0.040), (14, 12000, 0.060)])
    if block_b:
        add_media(items, t0, port, media_b, [(1, 0, 0.000), (3, 6000, 0.040)])
    else:
        add_media(items, t0, port, media_b, [(1, 0, 0.000), (2, 3000, 0.020), (3, 6000, 0.040)])
    payload = draft_flex_mask([(media_a, 10, [0, 1, 2, 3, 4]), (media_b, 1, [0, 1, 2])])
    add_flex(items, t0, port, repair, 0.100, rtp(99, 1, 0, repair, payload))
    return (
        pcap(items),
        key_for("10.1.0.1", 40000, "10.1.0.2", port, media_a),
        key_for("10.1.0.1", 40000, "10.1.0.2", port, media_b),
    )


def flex_draft_row_capture():
    port, media, repair = 5030, 100, 101
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec-03/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (12, 6000, 0.040), (14, 12000, 0.060)])
    add_flex(items, t0, port, repair, 0.080, rtp(99, 1, 0, repair, draft_flex_ld([(media, 10, 5, 0)])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_long_capture(encoding):
    port, media, repair = (5026, 96, 97) if encoding == "rfc" else (5028, 98, 99)
    name = "flexfec/90000" if encoding == "rfc" else "flexfec-03/90000"
    sdp = flex_sdp(port, ["a=rtpmap:99 " + name, "a=fmtp:99 repair-window=2000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(400, 0, 0.000), (451, 3000, 0.020)])
    if encoding == "rfc":
        packet = rtp_csrc(99, 1, 0, repair, [media], rfc_flex_mask(400, [0, 50]))
    else:
        packet = rtp(99, 1, 0, repair, draft_flex_mask([(media, 400, [0, 50])]))
    add_flex(items, t0, port, repair, 0.040, packet)
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_2d_capture():
    port, media, repair = 5018, 70, 71
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(40, 0, 0.000), (43, 9000, 0.060), (44, 12000, 0.080)])
    add_flex(items, t0, port, repair, 0.090, rtp_csrc(99, 1, 0, repair, [media], rfc_flex_ld(41, 2, 1)))
    add_flex(items, t0, port, repair, 0.120, rtp_csrc(99, 2, 0, repair, [media], rfc_flex_ld(41, 2, 2)))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_two_hole_capture():
    port, media, repair = 5020, 90, 91
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(50, 0, 0.000), (51, 3000, 0.020), (54, 12000, 0.060)])
    add_flex(items, t0, port, repair, 0.080, rtp_csrc(99, 1, 0, repair, [media], rfc_flex_mask(50, [0, 1, 2, 3])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_retx_capture():
    port, media, repair = 5022, 92, 93
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(90, 0, 0.000), (91, 3000, 0.020), (93, 9000, 0.060)])
    add_flex(items, t0, port, repair, 0.080, rtp(99, 1, 0, repair, rfc_flex_retx(92, media)))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_late_capture():
    port, media, repair = 5024, 94, 95
    sdp = flex_sdp(port, ["a=rtpmap:99 flexfec/90000", "a=fmtp:99 repair-window=1000000"], [(media, repair)])
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (12, 6000, 0.040), (14, 12000, 0.060)])
    add_flex(items, t0, port, repair, 0.400, rtp(99, 1, 0, repair, rfc_flex_mask(10, [0, 1, 2, 3, 4])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def flex_rows(name, report, expected):
    got = {item.get("seq"): item for item in report.get("recoveries") or []}
    if set(got) != set(expected):
        return fail(name + " recoveries " + json.dumps(report.get("recoveries")))
    for seq, fields in expected.items():
        item = got[seq]
        for key, value in fields.items():
            if key == "delay_s":
                if not near(item.get(key), value):
                    return fail("%s seq %s delay %s want %s" % (name, seq, item.get(key), value))
            elif item.get(key) != value:
                return fail("%s seq %s %s=%s want %s" % (name, seq, key, item.get(key), value))
    return 0


def flex_timed_capture(port, media, repair, flex_offset, repair_window, rtx_offset=None):
    lines = ["a=rtpmap:99 flexfec/90000"]
    if repair_window is not None:
        lines.append("a=fmtp:99 repair-window=%d" % repair_window)
    payloads = "96 99"
    rtx_ssrc = None
    if rtx_offset is not None:
        # Two holes under the mask. RTX repairs 12 on the second pass, which
        # can repair 13 only when that copy is inside the FlexFEC deadline.
        rtx_ssrc = repair + 1
        payloads = "96 97 99"
        lines = [
            "a=rtpmap:97 rtx/90000",
            "a=fmtp:97 apt=96",
            "a=ssrc-group:FID %d %d" % (media, rtx_ssrc),
        ] + lines
    sdp = flex_sdp(port, lines, [(media, repair)], payloads)
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    if rtx_offset is None:
        add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (12, 6000, 0.040), (14, 12000, 0.060)])
    else:
        add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (14, 12000, 0.060)])
        items.append((t0 + rtx_offset, ipv4_udp(
            "10.1.0.1", "10.1.0.2", 40000, port,
            rtp(97, 1, 480, rtx_ssrc, struct.pack(">H", 12) + b"\x10\x00\x00\x00"),
        )))
    add_flex(items, t0, port, repair, flex_offset, rtp(99, 1, 0, repair, rfc_flex_mask(10, [0, 1, 2, 3, 4])))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def ulpfec_rtx_capture(port, media, rtx_offset):
    # Sequences 12 and 13 are lost under one mask. RTX repairs 12. The FEC
    # packet can repair 13 only when that RTX arrives by 13's playout deadline.
    repair = media + 1
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=video %d RTP/AVPF 96 97 98" % port,
        "a=rtpmap:96 VP8/90000",
        "a=rtcp-fb:96 nack",
        "a=rtpmap:97 rtx/90000",
        "a=fmtp:97 apt=96",
        "a=rtpmap:98 ulpfec/90000",
        "a=ssrc-group:FID %d %d" % (media, repair),
    ]
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (14, 12000, 0.060)])
    items.append((t0 + 0.070, ipv4_udp("10.1.0.2", "10.1.0.1", 5003, 40000, rtcp_nack(99, media, [(12, 0x0001)]))))
    items.append((t0 + 0.090, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, port, rtp(98, 30, 15000, media, ulpfec_payload(12, [0, 1])),
    )))
    payload = b"\x10\x00\x00\x00"
    items.append((t0 + rtx_offset, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, port, rtp(97, 1, 480, repair, struct.pack(">H", 12) + payload),
    )))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def ulpfec_overlap_capture():
    port, media = 5050, 0x60
    sdp = [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=video %d RTP/AVPF 96 98" % port,
        "a=rtpmap:96 VP8/90000",
        "a=rtpmap:98 ulpfec/90000",
    ]
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(sdp)))]
    add_media(items, t0, port, media, [(10, 0, 0.000), (11, 3000, 0.020), (14, 12000, 0.080)])
    # Mask over 12, 13, 14 arrives before 12 can be recovered, so the first pass leaves both holes.
    items.append((t0 + 0.090, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, port, rtp(98, 30, 15000, media, ulpfec_payload(12, [0, 1, 2])),
    )))
    # Mask over 10, 11, 12 has a single hole. Recovering 12 lets the earlier mask recover 13.
    items.append((t0 + 0.110, ipv4_udp(
        "10.1.0.1", "10.1.0.2", 40000, port, rtp(98, 31, 18000, media, ulpfec_payload(10, [0, 1, 2])),
    )))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, media)


def opus_payload(kind):
    # Config 1 is SILK narrowband, 20 ms, mono, one frame. LBRR is bit 6 of the
    # first frame byte. Bit 7 is VAD. Config 19 is CELT, which has no LBRR.
    if kind == "lbrr":
        return bytes([0x08, 0x40, 0x11, 0x22])
    if kind == "vad":
        return bytes([0x08, 0x80, 0x11, 0x22])
    if kind == "celt":
        return bytes([0x98, 0x40, 0x11, 0x22])
    return bytes([0x08, 0x00, 0x11, 0x22])


def opus_sdp(port):
    return [
        "v=0",
        "o=- 1 1 IN IP4 10.1.0.1",
        "s=-",
        "c=IN IP4 10.1.0.2",
        "t=0 0",
        "m=audio %d RTP/AVP 111" % port,
        "a=rtpmap:111 opus/48000/2",
        "a=fmtp:111 useinbandfec=1",
        "a=rtcp-fb:111 nack",
    ]


def opus_lbrr_capture(port, ssrc, rows, nack):
    t0 = 1001.0
    items = [(1000.0, ipv4_udp("10.1.0.1", "10.1.0.2", 5060, 5060, sip(opus_sdp(port))))]
    for seq, timestamp, offset, kind in rows:
        items.append((t0 + offset, ipv4_udp(
            "10.1.0.1", "10.1.0.2", 40000, port, rtp(111, seq, timestamp, ssrc, opus_payload(kind)),
        )))
    if nack is not None:
        nack_at, pid = nack
        items.append((t0 + nack_at, ipv4_udp("10.1.0.2", "10.1.0.1", 5003, 40000, rtcp_nack(99, ssrc, [(pid, 0)]))))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", port, ssrc)


def plain_capture():
    ssrc = 0x40
    t0 = 1001.0
    items = []
    for seq, timestamp, offset in ((1, 0, 0.000), (2, 160, 0.020), (5, 640, 0.040)):
        items.append((t0 + offset, ipv4_udp("10.1.0.1", "10.1.0.2", 40000, 5008, rtp(0, seq, timestamp, ssrc, b"\xff" * 160))))
    return pcap(items), key_for("10.1.0.1", 40000, "10.1.0.2", 5008, ssrc)


def run_case(processors, name, blob, stream_key, codec, expected, delays=None, flags=None):
    streams = [{"key": stream_key}]
    if codec:
        streams[0]["codec"] = codec
    for label, process in processors:
        try:
            document = process(blob, streams)
            _stream, report = report_of(document, stream_key)
        except RuntimeError as error:
            return fail(f"{name} via {label}: {error}")
        status = check_counts(f"{name} via {label}", report, expected)
        if status:
            return status
        for field, value in (flags or {}).items():
            if bool(report.get(field)) != value:
                return fail(f"{name} via {label}: {field}={report.get(field)} want {value}")
        if delays is not None:
            got = report.get("rtx_delays_s") or []
            if len(got) != len(delays):
                return fail(f"{name} via {label}: delays {got} want {delays}")
            for got_delay, want in zip(got, delays):
                if not near(got_delay, want):
                    return fail(f"{name} via {label}: delay {got_delay} want {want}")
        if expected.get("recovered_red", 0) and not any("LBRR" in note or "in-band" in note for note in report.get("notes") or []):
            if flags and flags.get("opus_inband_fec"):
                return fail(name + " via " + label + " did not describe the Opus LBRR limit")
        if flags and flags.get("flexfec") and not any("FlexFEC" in note for note in report.get("notes") or []):
            return fail(name + " via " + label + " did not mention FlexFEC")
        want_counted = bool((flags or {}).get("opus_inband_fec_counted", False))
        if bool(report.get("opus_inband_fec_counted")) != want_counted:
            return fail(name + " via " + label + " opus_inband_fec_counted=" + str(report.get("opus_inband_fec_counted")))
        header = (_stream.get("csv") or "").splitlines()[0]
        if "Delay Basis" in header or not header.startswith("No., PCAP No."):
            return fail(name + " via " + label + " changed the per-packet CSV header")
    print(name + " ok")
    return 0


def check_cli(rtp_process, blob, stream_key):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "capture.pcap"
        selection = root / "selection.json"
        out = root / "out"
        capture.write_bytes(blob)
        selection.write_text(json.dumps({"streams": [{"key": stream_key}]}))
        out.mkdir()
        result = subprocess.run(
            [rtp_process, "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail(result.stderr or result.stdout)
        media = [path for path in out.iterdir() if path.suffix == ".csv" and path.name != "mitigation.csv"]
        if len(media) != 1:
            return fail("expected one media csv, got " + " ".join(path.name for path in out.iterdir()))
        header = media[0].read_text(errors="replace").splitlines()[0]
        if not header.startswith("No., PCAP No.") or "Delay Basis" in header:
            return fail("media CSV header changed: " + header)
        report_path = out / "mitigation.json"
        table_path = out / "mitigation.csv"
        if not report_path.is_file() or not table_path.is_file():
            return fail("missing mitigation outputs: " + " ".join(path.name for path in out.iterdir()))
        document = json.loads(report_path.read_text())
        found = None
        for item in document.get("streams", []):
            if item.get("key") == stream_key:
                found = item.get("mitigation")
        if not found or found.get("wire_lost") != 2 or found.get("residual_lost") != 1:
            return fail("cli mitigation.json " + json.dumps(found))
        table = table_path.read_text().splitlines()
        if not table or not table[0].startswith("Stream Key, Sequence, Loss Time"):
            return fail("mitigation csv header: " + (table[0] if table else ""))
        if len(table) != 3:
            return fail("mitigation csv rows " + str(len(table)))
        late = subprocess.run(
            [rtp_process, "--playout-ms", "10", "--select", str(selection), str(capture), "-o", str(root / "late")],
            check=False, capture_output=True, text=True,
        )
        if late.returncode != 0:
            return fail(late.stderr or late.stdout)
        (root / "late").mkdir(exist_ok=True)
        late_doc = json.loads((root / "late" / "mitigation.json").read_text())
        late_report = late_doc["streams"][0]["mitigation"]
        if late_report.get("recovered_rtx") != 0 or late_report.get("late_recoveries") != 2 or late_report.get("residual_lost") != 2:
            return fail("playout window did not reclassify RTX: " + json.dumps(late_report))
        if abs(float(late_report.get("playout_window_s")) - 0.01) > 0.0001:
            return fail("playout window " + str(late_report.get("playout_window_s")))
    print("cli outputs ok")
    return 0


def main() -> int:
    if len(sys.argv) not in (3, 4):
        print("usage: check_mitigation.py <stream_json> <rtp_process> [rtp_detect.js]", file=sys.stderr)
        return 2
    stream_json = sys.argv[1]
    rtp_process = sys.argv[2]
    wasm_js = sys.argv[3] if len(sys.argv) == 4 else ""
    processors = [("stream_json", lambda blob, streams: process_native(stream_json, blob, streams))]
    if wasm_js:
        processors.append(("wasm", lambda blob, streams: process_wasm(wasm_js, blob, streams)))

    rtx_blob, rtx_key = rtx_capture(True)
    status = run_case(
        processors, "nack rtx", rtx_blob, rtx_key, None,
        {
            "wire_lost": 2, "nack_packets": 1, "nack_requests": 2, "rtx_received": 2,
            "recovered_rtx": 1, "recovered_red": 0, "recovered_fec": 0, "recovered": 1,
            "late_recoveries": 1, "residual_lost": 1, "media_packets": 4,
        },
        delays=[0.04, 0.30],
        flags={"nack": True, "rtx": True, "red": False, "ulpfec": False, "flexfec": False, "opus_inband_fec": False},
    )
    if status:
        return status
    try:
        _stream, report = report_of(process_native(stream_json, rtx_blob, [{"key": rtx_key}]), rtx_key)
    except RuntimeError as error:
        return fail(str(error))
    if not report.get("gaps") or report["gaps"][0].get("recovered") != 1 or report["gaps"][0].get("residual") != 1:
        return fail("rtx gap was not split: " + json.dumps(report.get("gaps")))
    credited = [item for item in report.get("recoveries") or [] if item.get("technique") == "rtx" and not item.get("late")]
    if len(credited) != 1 or credited[0].get("basis") != "nack" or not near(credited[0].get("delay_s"), 0.04):
        return fail("rtx recovery " + json.dumps(report.get("recoveries")))

    apt_blob, apt_key = rtx_capture(False)
    status = run_case(
        processors, "rtx apt", apt_blob, apt_key, None,
        {
            "wire_lost": 2, "rtx_received": 1, "recovered_rtx": 1, "late_recoveries": 0,
            "residual_lost": 1, "recovered": 1,
        },
        flags={"rtx": True, "nack": True},
    )
    if status:
        return status

    red_blob, red_key = red_capture()
    status = run_case(
        processors, "opus red", red_blob, red_key, None,
        {
            "wire_lost": 2, "recovered_red": 1, "recovered_rtx": 0, "recovered_fec": 0,
            "recovered": 1, "late_recoveries": 0, "residual_lost": 1, "media_packets": 5,
            "nack_requests": 0,
        },
        flags={"red": True, "opus_inband_fec": True, "rtx": False, "flexfec": False},
    )
    if status:
        return status

    fec_blob, fec_key = fec_capture()
    status = run_case(
        processors, "ulpfec", fec_blob, fec_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered_rtx": 0, "recovered_red": 0,
            "recovered": 1, "residual_lost": 0, "late_recoveries": 0, "media_packets": 4,
        },
        flags={"ulpfec": True, "flexfec": True, "flexfec_decoded": False, "nack": True, "red": False},
    )
    if status:
        return status
    try:
        _stream, ulp = report_of(process_native(stream_json, fec_blob, [{"key": fec_key}]), fec_key)
    except RuntimeError as error:
        return fail(str(error))
    ulp_rows = [item for item in ulp.get("recoveries") or [] if not item.get("late")]
    if len(ulp_rows) != 1 or ulp_rows[0].get("technique") != "fec":
        return fail("ulpfec technique changed: " + json.dumps(ulp.get("recoveries")))

    single_blob, single_key = flex_single_capture()
    status = run_case(
        processors, "flexfec mask", single_blob, single_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0,
            "late_recoveries": 0, "recovered_rtx": 0, "recovered_red": 0, "media_packets": 4,
            "nack_requests": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "ulpfec": False, "nack": True},
    )
    if status:
        return status
    try:
        single_stream, single = report_of(process_native(stream_json, single_blob, [{"key": single_key}]), single_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec mask", single, {13: {"technique": "FlexFEC", "basis": "nack", "late": False, "delay_s": 0.030}})
    if status:
        return status
    if not single.get("gaps") or single["gaps"][0].get("recovered") != 1 or single["gaps"][0].get("residual") != 0:
        return fail("flexfec gap " + json.dumps(single.get("gaps")))
    if not any("1000 ms" in note for note in single.get("notes") or []):
        return fail("repair-window was not read: " + json.dumps(single.get("notes")))
    if not any("lateness limit" in note for note in single.get("notes") or []):
        return fail("repair-window is not the lateness limit: " + json.dumps(single.get("notes")))
    if "FlexFEC" not in (single_stream.get("mitigation_csv") or ""):
        return fail("mitigation_csv missing FlexFEC")

    k_blob, k_key = flex_k_capture()
    status = run_case(
        processors, "flexfec k mask", k_blob, k_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0,
            "late_recoveries": 0, "media_packets": 17,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "ulpfec": False},
    )
    if status:
        return status
    try:
        _stream, k_report = report_of(process_native(stream_json, k_blob, [{"key": k_key}]), k_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec k mask", k_report, {316: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.020}})
    if status:
        return status

    draft_blob, draft_key = flex_draft_k_capture()
    status = run_case(
        processors, "flexfec-03 k mask", draft_blob, draft_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0,
            "late_recoveries": 0, "media_packets": 17,
        },
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        _stream, draft_report = report_of(process_native(stream_json, draft_blob, [{"key": draft_key}]), draft_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec-03 k mask", draft_report, {316: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.020}})
    if status:
        return status

    row_blob, row_key = flex_draft_row_capture()
    status = run_case(
        processors, "flexfec-03 row", row_blob, row_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0, "late_recoveries": 0,
            "media_packets": 4,
        },
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        _stream, row_report = report_of(process_native(stream_json, row_blob, [{"key": row_key}]), row_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec-03 row", row_report, {13: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.020}})
    if status:
        return status

    multi_blob, multi_a, multi_b = flex_multi_capture(False)
    status = run_case(
        processors, "flexfec multi", multi_blob, multi_a, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0, "late_recoveries": 0,
        },
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        # Two video SSRCs on one 4-tuple collapse in the process pass, so read
        # the second SSRC on its own. Mitigation still sees both SSRCs.
        _stream, multi_b_report = report_of(process_native(stream_json, multi_blob, [{"key": multi_b}]), multi_b)
    except RuntimeError as error:
        return fail(str(error))
    status = check_counts("flexfec multi other", multi_b_report, {
        "wire_lost": 0, "recovered_fec": 0, "residual_lost": 0, "media_packets": 3,
    })
    if status:
        return status
    if not multi_b_report.get("flexfec_decoded"):
        return fail("second SSRC was not associated with the FlexFEC packet")

    blocked_blob, blocked_a, blocked_b = flex_multi_capture(True)
    status = run_case(
        processors, "flexfec multi blocked", blocked_blob, blocked_a, None,
        {"wire_lost": 1, "recovered_fec": 0, "recovered": 0, "residual_lost": 1, "late_recoveries": 0},
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        _stream, blocked_b_report = report_of(
            process_native(stream_json, blocked_blob, [{"key": blocked_b}]), blocked_b,
        )
    except RuntimeError as error:
        return fail(str(error))
    if blocked_b_report.get("recovered") or blocked_b_report.get("wire_lost") != 1:
        return fail("blocked second SSRC " + json.dumps(blocked_b_report))

    for label, encoding in (("flexfec 110-bit mask", "rfc"), ("flexfec-03 109-bit mask", "draft")):
        long_blob, long_key = flex_long_capture(encoding)
        status = run_case(
            processors, label, long_blob, long_key, None,
            {
                "wire_lost": 50, "recovered_fec": 1, "recovered": 1, "residual_lost": 49,
                "late_recoveries": 0, "media_packets": 2,
            },
            flags={"flexfec": True, "flexfec_decoded": True},
        )
        if status:
            return status
        try:
            _stream, long_report = report_of(process_native(stream_json, long_blob, [{"key": long_key}]), long_key)
        except RuntimeError as error:
            return fail(str(error))
        status = flex_rows(label, long_report, {450: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.020}})
        if status:
            return status

    grid_blob, grid_key = flex_2d_capture()
    status = run_case(
        processors, "flexfec 2d", grid_blob, grid_key, None,
        {
            "wire_lost": 2, "recovered_fec": 2, "recovered": 2, "residual_lost": 0,
            "late_recoveries": 0, "media_packets": 3,
        },
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        _stream, grid = report_of(process_native(stream_json, grid_blob, [{"key": grid_key}]), grid_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec 2d", grid, {
        41: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.060},
        42: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.060},
    })
    if status:
        return status
    if not grid.get("gaps") or grid["gaps"][0].get("lost") != 2 or grid["gaps"][0].get("recovered") != 2:
        return fail("2d gap " + json.dumps(grid.get("gaps")))
    if not near(grid["recoveries"][0].get("t"), 0.120) or not near(grid["recoveries"][1].get("t"), 0.120):
        return fail("2d recovery time " + json.dumps(grid.get("recoveries")))

    hole_blob, hole_key = flex_two_hole_capture()
    status = run_case(
        processors, "flexfec two holes", hole_blob, hole_key, None,
        {
            "wire_lost": 2, "recovered_fec": 0, "recovered": 0, "residual_lost": 2, "late_recoveries": 0,
        },
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status

    retx_blob, retx_key = flex_retx_capture()
    status = run_case(
        processors, "flexfec retransmission", retx_blob, retx_key, None,
        {"wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0, "late_recoveries": 0},
        flags={"flexfec": True, "flexfec_decoded": True},
    )
    if status:
        return status
    try:
        _stream, retx = report_of(process_native(stream_json, retx_blob, [{"key": retx_key}]), retx_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec retransmission", retx, {92: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.020}})
    if status:
        return status

    late_blob, late_key = flex_late_capture()
    status = run_case(
        processors, "flexfec repair-window wider", late_blob, late_key, None,
        {
            "wire_lost": 1, "recovered_fec": 1, "recovered": 1, "residual_lost": 0, "late_recoveries": 0,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": True},
    )
    if status:
        return status
    try:
        _stream, late_flex = report_of(process_native(stream_json, late_blob, [{"key": late_key}]), late_key)
    except RuntimeError as error:
        return fail(str(error))
    # repair-window is 1000 ms, so a 340 ms repair is in time. The playout window is 200 ms.
    status = flex_rows("flexfec repair-window wider", late_flex, {13: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.340}})
    if status:
        return status
    if not any("lateness limit" in note for note in late_flex.get("notes") or []):
        return fail("wider repair-window note: " + json.dumps(late_flex.get("notes")))

    absent_blob, absent_key = flex_timed_capture(5032, 110, 111, 0.400, None)
    status = run_case(
        processors, "flexfec repair-window absent", absent_blob, absent_key, None,
        {
            "wire_lost": 1, "recovered_fec": 0, "recovered": 0, "residual_lost": 1, "late_recoveries": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": False},
    )
    if status:
        return status
    try:
        _stream, absent = report_of(process_native(stream_json, absent_blob, [{"key": absent_key}]), absent_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec repair-window absent", absent, {13: {"technique": "FlexFEC", "basis": "loss", "late": True, "delay_s": 0.340}})
    if status:
        return status
    if any("repair-window is" in note for note in absent.get("notes") or []):
        return fail("absent repair-window was quoted: " + json.dumps(absent.get("notes")))
    if not any("no repair-window" in note for note in absent.get("notes") or []):
        return fail("absent repair-window note: " + json.dumps(absent.get("notes")))

    tight_blob, tight_key = flex_timed_capture(5034, 112, 113, 0.160, 50000)
    status = run_case(
        processors, "flexfec repair-window tighter", tight_blob, tight_key, None,
        {
            "wire_lost": 1, "recovered_fec": 0, "recovered": 0, "residual_lost": 1, "late_recoveries": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": True},
    )
    if status:
        return status
    try:
        _stream, tight = report_of(process_native(stream_json, tight_blob, [{"key": tight_key}]), tight_key)
    except RuntimeError as error:
        return fail(str(error))
    # 100 ms delay is inside the 200 ms playout window and outside the 50 ms repair-window.
    status = flex_rows("flexfec repair-window tighter", tight, {13: {"technique": "FlexFEC", "basis": "loss", "late": True, "delay_s": 0.100}})
    if status:
        return status
    if not any("repair-window is 50 ms" in note for note in tight.get("notes") or []):
        return fail("tight repair-window note: " + json.dumps(tight.get("notes")))

    # Loss of 12 and 13 is revealed at 60 ms. RTX for 12 at 100 ms is inside the
    # 200 ms playout window, which is the deadline when SDP has no repair-window.
    # The second pass uses that copy to recover 13.
    flex_rtx_blob, flex_rtx_key = flex_timed_capture(5036, 120, 121, 0.080, None, 0.100)
    status = run_case(
        processors, "flexfec rtx in time", flex_rtx_blob, flex_rtx_key, None,
        {
            "wire_lost": 2, "recovered_rtx": 1, "recovered_fec": 1, "recovered": 2,
            "residual_lost": 0, "late_recoveries": 0, "media_packets": 3, "rtx_received": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": False, "rtx": True, "ulpfec": False},
    )
    if status:
        return status
    try:
        _stream, flex_rtx = report_of(process_native(stream_json, flex_rtx_blob, [{"key": flex_rtx_key}]), flex_rtx_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec rtx in time", flex_rtx, {
        12: {"technique": "rtx", "basis": "loss", "late": False, "delay_s": 0.040},
        13: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.040},
    })
    if status:
        return status
    flex_13 = [item for item in flex_rtx.get("recoveries") or [] if item.get("seq") == 13]
    if len(flex_13) != 1 or not near(flex_13[0].get("t"), 0.100):
        return fail("flexfec waited for rtx " + json.dumps(flex_rtx.get("recoveries")))
    if not any("no repair-window" in note for note in flex_rtx.get("notes") or []):
        return fail("flexfec rtx in time fell back to a repair-window: " + json.dumps(flex_rtx.get("notes")))

    # The same two holes with RTX at 400 ms. That is 340 ms after the gap was
    # revealed, past the 200 ms playout window. The second pass used to treat
    # the late copy as known and record a late FlexFEC recovery of 13. It must
    # not: 13 has no recovery at all.
    flex_late_blob, flex_late_key = flex_timed_capture(5038, 130, 131, 0.080, None, 0.400)
    status = run_case(
        processors, "flexfec rtx late", flex_late_blob, flex_late_key, None,
        {
            "wire_lost": 2, "recovered_rtx": 0, "recovered_fec": 0, "recovered": 0,
            "residual_lost": 2, "late_recoveries": 1, "media_packets": 3, "rtx_received": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": False, "rtx": True},
    )
    if status:
        return status
    try:
        _stream, flex_late = report_of(process_native(stream_json, flex_late_blob, [{"key": flex_late_key}]), flex_late_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec rtx late", flex_late, {
        12: {"technique": "rtx", "basis": "loss", "late": True, "delay_s": 0.340},
    })
    if status:
        return status

    # Same 340 ms RTX, with a 1000 ms repair-window. The copy is late for the
    # playout window and in time for FlexFEC, so the second pass recovers 13.
    # With no repair-window the case above leaves 13 unrecovered.
    flex_wide_blob, flex_wide_key = flex_timed_capture(5044, 140, 141, 0.080, 1000000, 0.400)
    status = run_case(
        processors, "flexfec rtx repair-window", flex_wide_blob, flex_wide_key, None,
        {
            "wire_lost": 2, "recovered_rtx": 0, "recovered_fec": 1, "recovered": 1,
            "residual_lost": 1, "late_recoveries": 1, "media_packets": 3, "rtx_received": 1,
        },
        flags={"flexfec": True, "flexfec_decoded": True, "flexfec_repair_window": True, "rtx": True},
    )
    if status:
        return status
    try:
        _stream, flex_wide = report_of(process_native(stream_json, flex_wide_blob, [{"key": flex_wide_key}]), flex_wide_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("flexfec rtx repair-window", flex_wide, {
        12: {"technique": "rtx", "basis": "loss", "late": True, "delay_s": 0.340},
        13: {"technique": "FlexFEC", "basis": "loss", "late": False, "delay_s": 0.340},
    })
    if status:
        return status
    if not any("repair-window is 1000 ms" in note for note in flex_wide.get("notes") or []):
        return fail("flexfec rtx repair-window note: " + json.dumps(flex_wide.get("notes")))

    overlap_blob, overlap_key = ulpfec_overlap_capture()
    status = run_case(
        processors, "ulpfec two pass", overlap_blob, overlap_key, None,
        {
            "wire_lost": 2, "recovered_fec": 2, "recovered": 2, "residual_lost": 0,
            "late_recoveries": 0, "recovered_rtx": 0, "recovered_red": 0, "media_packets": 3,
        },
        flags={"ulpfec": True, "flexfec": False, "opus_inband_fec": False},
    )
    if status:
        return status
    try:
        _stream, overlap = report_of(process_native(stream_json, overlap_blob, [{"key": overlap_key}]), overlap_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("ulpfec two pass", overlap, {
        12: {"technique": "fec", "basis": "loss", "late": False, "delay_s": 0.030},
        13: {"technique": "fec", "basis": "loss", "late": False, "delay_s": 0.030},
    })
    if status:
        return status
    if not near(overlap["recoveries"][0].get("t"), 0.110) or not near(overlap["recoveries"][1].get("t"), 0.110):
        return fail("ulpfec second pass time " + json.dumps(overlap.get("recoveries")))
    if not any("tried again" in note for note in overlap.get("notes") or []):
        return fail("ulpfec note: " + json.dumps(overlap.get("notes")))
    if not any("playout deadline" in note for note in overlap.get("notes") or []):
        return fail("ulpfec deadline note: " + json.dumps(overlap.get("notes")))

    rtx_fec_blob, rtx_fec_key = ulpfec_rtx_capture(5064, 0x70, 0.110)
    status = run_case(
        processors, "ulpfec rtx in time", rtx_fec_blob, rtx_fec_key, None,
        {
            "wire_lost": 2, "recovered_rtx": 1, "recovered_fec": 1, "recovered": 2,
            "residual_lost": 0, "late_recoveries": 0, "media_packets": 3,
            "nack_packets": 1, "nack_requests": 2, "rtx_received": 1,
        },
        flags={"ulpfec": True, "rtx": True, "nack": True, "flexfec": False},
    )
    if status:
        return status
    try:
        _stream, rtx_fec = report_of(process_native(stream_json, rtx_fec_blob, [{"key": rtx_fec_key}]), rtx_fec_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("ulpfec rtx in time", rtx_fec, {
        12: {"technique": "rtx", "basis": "nack", "late": False, "delay_s": 0.040},
        13: {"technique": "fec", "basis": "nack", "late": False, "delay_s": 0.040},
    })
    if status:
        return status
    fec_rows = [item for item in rtx_fec.get("recoveries") or [] if item.get("seq") == 13]
    if len(fec_rows) != 1 or not near(fec_rows[0].get("t"), 0.110):
        return fail("ulpfec waited for rtx " + json.dumps(rtx_fec.get("recoveries")))

    late_rtx_blob, late_rtx_key = ulpfec_rtx_capture(5066, 0x72, 0.400)
    status = run_case(
        processors, "ulpfec rtx late", late_rtx_blob, late_rtx_key, None,
        {
            "wire_lost": 2, "recovered_rtx": 0, "recovered_fec": 0, "recovered": 0,
            "residual_lost": 2, "late_recoveries": 1, "media_packets": 3,
            "rtx_received": 1, "nack_requests": 2,
        },
        flags={"ulpfec": True, "rtx": True, "nack": True, "flexfec": False},
    )
    if status:
        return status
    try:
        _stream, late_rtx = report_of(process_native(stream_json, late_rtx_blob, [{"key": late_rtx_key}]), late_rtx_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("ulpfec rtx late", late_rtx, {
        12: {"technique": "rtx", "basis": "nack", "late": True, "delay_s": 0.330},
    })
    if status:
        return status

    lbrr_rows = [
        (1, 0, 0.000, "none"),
        (2, 960, 0.020, "none"),
        (4, 2880, 0.100, "lbrr"),
        (5, 3840, 0.120, "none"),
        (7, 5760, 0.160, "vad"),
        (9, 7680, 0.200, "celt"),
    ]
    lbrr_blob, lbrr_key = opus_lbrr_capture(5040, 0x51, lbrr_rows, (0.030, 3))
    status = run_case(
        processors, "opus lbrr in time", lbrr_blob, lbrr_key, None,
        {
            "wire_lost": 3, "recovered_lbrr": 1, "recovered": 1, "recovered_fec": 0,
            "recovered_red": 0, "residual_lost": 2, "late_recoveries": 0, "media_packets": 6,
        },
        flags={"opus_inband_fec": True, "opus_inband_fec_counted": True, "nack": True, "ulpfec": False, "flexfec": False},
    )
    if status:
        return status
    try:
        lbrr_stream, lbrr = report_of(process_native(stream_json, lbrr_blob, [{"key": lbrr_key}]), lbrr_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("opus lbrr in time", lbrr, {3: {"technique": "LBRR", "basis": "nack", "late": False, "delay_s": 0.070}})
    if status:
        return status
    if not any("low-bitrate" in note for note in lbrr.get("notes") or []):
        return fail("lbrr note: " + json.dumps(lbrr.get("notes")))
    if "LBRR" not in (lbrr_stream.get("mitigation_csv") or ""):
        return fail("mitigation_csv missing LBRR")

    late_rows = [
        (1, 0, 0.000, "none"),
        (2, 960, 0.020, "none"),
        (4, 2880, 0.400, "lbrr"),
    ]
    late_lbrr_blob, late_lbrr_key = opus_lbrr_capture(5042, 0x52, late_rows, (0.040, 3))
    status = run_case(
        processors, "opus lbrr late", late_lbrr_blob, late_lbrr_key, None,
        {
            "wire_lost": 1, "recovered_lbrr": 0, "recovered": 0, "recovered_fec": 0,
            "residual_lost": 1, "late_recoveries": 1, "media_packets": 3,
        },
        flags={"opus_inband_fec": True, "opus_inband_fec_counted": True, "nack": True},
    )
    if status:
        return status
    try:
        _stream, late_lbrr = report_of(process_native(stream_json, late_lbrr_blob, [{"key": late_lbrr_key}]), late_lbrr_key)
    except RuntimeError as error:
        return fail(str(error))
    status = flex_rows("opus lbrr late", late_lbrr, {3: {"technique": "LBRR", "basis": "nack", "late": True, "delay_s": 0.360}})
    if status:
        return status

    plain_blob, plain_key = plain_capture()
    status = run_case(
        processors, "no mitigation", plain_blob, plain_key, None,
        {
            "wire_lost": 2, "residual_lost": 2, "recovered": 0, "recovered_rtx": 0,
            "recovered_red": 0, "recovered_fec": 0, "nack_requests": 0, "rtx_received": 0,
            "late_recoveries": 0,
        },
        flags={"nack": False, "rtx": False, "red": False, "ulpfec": False, "flexfec": False, "opus_inband_fec": False},
    )
    if status:
        return status

    return check_cli(rtp_process, rtx_blob, rtx_key)


if __name__ == "__main__":
    raise SystemExit(main())
