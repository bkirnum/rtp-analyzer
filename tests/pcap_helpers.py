"""Shared Ethernet / IPv4 / UDP / RTP / classic pcap builders for Python tests.

Synthetic test captures belong here instead of hand-rolling packet headers in
each test script. The scenario generator keeps its own stricter writer in
tests/data/scenario_writer.py.
"""

import socket
import struct


ETHERNET_IPV4 = bytes.fromhex("001122334455aabbccddeeff0800")
PCAP_GLOBAL_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
DEFAULT_BASE_TS = 1_700_000_000
DEFAULT_STEP_S = 0.02


def ipv4_checksum(header):
    """RFC 1071 16-bit one's-complement checksum for a 20-byte IPv4 header."""
    total = sum(struct.unpack(">10H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_frame(src, dst, proto, segment, *, ident=1, ttl=64):
    """Ethernet + IPv4 header (valid checksum) + L4 segment."""
    segment = bytes(segment)
    ip_len = 20 + len(segment)
    src_raw = socket.inet_aton(src)
    dst_raw = socket.inet_aton(dst)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, ident & 0xFFFF, 0, ttl & 0xFF, proto & 0xFF, 0,
        src_raw, dst_raw,
    )
    checksum = ipv4_checksum(header)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, ident & 0xFFFF, 0, ttl & 0xFF, proto & 0xFF, checksum,
        src_raw, dst_raw,
    )
    return ETHERNET_IPV4 + header + segment


def udp_segment(sport, dport, payload):
    """UDP header (checksum 0) + payload."""
    payload = bytes(payload)
    return struct.pack(">HHHH", sport & 0xFFFF, dport & 0xFFFF, 8 + len(payload), 0) + payload


def ipv4_udp(src, dst, sport, dport, payload, *, ident=1, ttl=64):
    """Ethernet + IPv4 + UDP frame carrying `payload`."""
    return ipv4_frame(src, dst, 17, udp_segment(sport, dport, payload), ident=ident, ttl=ttl)


def rtp_packet(pt, seq, timestamp, ssrc, payload=b"", *, marker=False, csrcs=()):
    """RTP v2 packet with optional marker bit and CSRC list."""
    first = 0x80 | (len(csrcs) & 0x0F)
    second = (0x80 if marker else 0) | (pt & 0x7F)
    header = struct.pack(
        ">BBHII",
        first,
        second,
        seq & 0xFFFF,
        timestamp & 0xFFFFFFFF,
        ssrc & 0xFFFFFFFF,
    )
    for csrc in csrcs:
        header += struct.pack(">I", csrc & 0xFFFFFFFF)
    return header + bytes(payload)


def rtcp_rr(ssrc, extra=b""):
    """Empty RTCP Receiver Report (PT 201, length 1) plus optional trailing bytes."""
    return struct.pack(">BBHI", 0x80, 201, 1, ssrc & 0xFFFFFFFF) + bytes(extra)


def pcap_packet(ts, frame):
    """One classic pcap packet record from a timestamp in seconds."""
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    if usec >= 1_000_000:
        sec += 1
        usec -= 1_000_000
    frame = bytes(frame)
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


def pcap_packet_us(ts_us, frame):
    """One classic pcap packet record from an exact microsecond timestamp."""
    sec, usec = divmod(int(ts_us), 1_000_000)
    frame = bytes(frame)
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


def pcap_from_timed_frames(items):
    """Classic pcap file from `(timestamp_seconds, frame)` pairs."""
    return PCAP_GLOBAL_HEADER + b"".join(pcap_packet(ts, frame) for ts, frame in items)


def pcap_from_timed_frames_us(items):
    """Classic pcap file from `(timestamp_us, frame)` pairs."""
    return PCAP_GLOBAL_HEADER + b"".join(pcap_packet_us(ts_us, frame) for ts_us, frame in items)


def rewrite_classic_pcap_rtp(pcap_bytes, mutate):
    """Rewrite RTP sequence numbers in a little-endian classic pcap.

    mutate(ssrc, seq) returns the new sequence number, or None to drop the packet.
    """
    data = bytearray(pcap_bytes)
    if data[:4] != PCAP_GLOBAL_HEADER[:4]:
        raise RuntimeError("capture is not a little-endian classic pcap")
    out = bytearray(data[:24])
    offset = 24
    while offset + 16 <= len(data):
        incl = struct.unpack_from("<I", data, offset + 8)[0]
        frame = bytearray(data[offset + 16:offset + 16 + incl])
        header = data[offset:offset + 16]
        offset += 16 + incl
        keep = True
        if len(frame) >= 42 and frame[12:14] == b"\x08\x00":
            ihl = (frame[14] & 0x0F) * 4
            if frame[23] == 17 and len(frame) >= 14 + ihl + 8 + 12:
                rtp_at = 14 + ihl + 8
                if frame[rtp_at] >> 6 == 2:
                    seq, _ts, ssrc = struct.unpack_from(">HII", frame, rtp_at + 2)
                    new_seq = mutate(ssrc, seq)
                    if new_seq is None:
                        keep = False
                    elif new_seq != seq:
                        struct.pack_into(">H", frame, rtp_at + 2, new_seq & 0xFFFF)
        if keep:
            out.extend(header)
            out.extend(frame)
    return bytes(out)


def pcap_from_frames(frames, *, start=DEFAULT_BASE_TS, step=DEFAULT_STEP_S):
    """Classic pcap file from frames spaced by `step` seconds starting at `start`."""
    return pcap_from_timed_frames((start + index * step, frame) for index, frame in enumerate(frames))
