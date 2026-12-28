"""Shared Ethernet / IPv4 / UDP / RTP / classic pcap builders for Python tests.

Synthetic test captures belong here instead of hand-rolling packet headers in
each test script. The scenario generator keeps its own stricter writer in
tests/data/scenario_writer.py.
"""

import socket
import struct


ETHERNET_IPV4 = bytes.fromhex("001122334455aabbccddeeff0800")
PCAP_GLOBAL_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
PCAP_MAGICS = frozenset({
    0xA1B2C3D4,
    0xD4C3B2A1,
    0xA1B23C4D,
    0x4D3CB2A1,
    0x0A0D0D0A,  # pcapng Section Header Block
})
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


def classic_pcap_records(pcap_bytes):
    """Return `(global_header, [(record_header, frame), ...])` for a little-endian classic pcap."""
    data = bytes(pcap_bytes)
    if len(data) < 24 or data[:4] != PCAP_GLOBAL_HEADER[:4]:
        raise RuntimeError("capture is not a little-endian classic pcap")
    records = []
    offset = 24
    while offset + 16 <= len(data):
        header = data[offset:offset + 16]
        included = struct.unpack_from("<I", header, 8)[0]
        offset += 16
        records.append((header, data[offset:offset + included]))
        offset += included
    return data[:24], records


def iter_classic_pcap_frames(pcap_bytes):
    """Yield `(sec, usec, frame)` for each record in a little-endian classic pcap."""
    _header, records = classic_pcap_records(pcap_bytes)
    for record_header, frame in records:
        sec, usec = struct.unpack_from("<II", record_header, 0)
        yield sec, usec, frame


def rebuild_classic_pcap(header, records):
    """Reassemble a classic pcap from `classic_pcap_records()` output."""
    return header + b"".join(item + frame for item, frame in records)


def ipv4_udp_payload(frame):
    """Return `(udp_segment, udp_payload)` for an Ethernet/IPv4/UDP frame, or `(None, None)`."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None, None
    ihl = (frame[14] & 0x0F) * 4
    if len(frame) < 14 + ihl + 8 or frame[23] != 17:
        return None, None
    udp = frame[14 + ihl:]
    if len(udp) < 8:
        return None, None
    udp_len = struct.unpack_from(">H", udp, 4)[0]
    payload = udp[8:udp_len] if udp_len >= 8 else udp[8:]
    return udp, payload


def rtp_frame_offset(frame):
    """Byte offset of the RTP v2 header in an Ethernet/IPv4/UDP frame, or None."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 0x0F) * 4
    rtp_at = 14 + ihl + 8
    if frame[23] != 17 or len(frame) < rtp_at + 12:
        return None
    if frame[rtp_at] >> 6 != 2:
        return None
    return rtp_at


def rtp_payload_type(frame):
    """RTP v2 payload type (0-127) in an Ethernet/IPv4/UDP frame, or None."""
    rtp_at = rtp_frame_offset(frame)
    if rtp_at is None:
        return None
    return frame[rtp_at + 1] & 0x7F


def rewrite_classic_pcap_rtp(pcap_bytes, mutate):
    """Rewrite RTP sequence numbers in a little-endian classic pcap.

    mutate(ssrc, seq) returns the new sequence number, or None to drop the packet.
    """
    global_header, records = classic_pcap_records(pcap_bytes)
    kept = []
    for record_header, raw_frame in records:
        frame = bytearray(raw_frame)
        keep = True
        rtp_at = rtp_frame_offset(frame)
        if rtp_at is not None:
            seq, _ts, ssrc = struct.unpack_from(">HII", frame, rtp_at + 2)
            new_seq = mutate(ssrc, seq)
            if new_seq is None:
                keep = False
            elif new_seq != seq:
                struct.pack_into(">H", frame, rtp_at + 2, new_seq & 0xFFFF)
        if keep:
            kept.append((record_header, bytes(frame)))
    return rebuild_classic_pcap(global_header, kept)


def pcap_from_frames(frames, *, start=DEFAULT_BASE_TS, step=DEFAULT_STEP_S):
    """Classic pcap file from frames spaced by `step` seconds starting at `start`."""
    return pcap_from_timed_frames((start + index * step, frame) for index, frame in enumerate(frames))
