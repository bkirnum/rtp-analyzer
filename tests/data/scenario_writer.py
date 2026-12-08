#!/usr/bin/env python3
"""Ethernet / IPv4 / UDP / RTP and a basic RTCP sender report.

Phase 0 of the synthetic capture generator. Later phases add codecs,
WebRTC packaging, and impairments on top of these headers. Addresses have
to be RFC 5737 documentation addresses. The bytes are a pure function of
the arguments, so one scenario and one seed always rebuild the same capture.
"""

import ipaddress
import socket
import struct


DOC_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
# Same stand-in header the other synthetic captures use.
ETHERNET = bytes.fromhex("001122334455aabbccddeeff0800")
PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def require_documentation_ipv4(address):
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as error:
        raise ValueError("not an IP address: %s" % address) from error
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise ValueError("the phase 0 writer emits IPv4 only, not %s" % address)
    if not any(parsed in network for network in DOC_V4):
        raise ValueError(
            "%s is not an RFC 5737 documentation address "
            "(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)" % address
        )
    return parsed


def ethernet_ipv4_udp(src, dst, sport, dport, payload, ident):
    """One Ethernet frame carrying IPv4 and UDP. The UDP checksum is 0."""
    require_documentation_ipv4(src)
    require_documentation_ipv4(dst)
    if not 0 <= sport <= 65535 or not 0 <= dport <= 65535:
        raise ValueError("UDP port out of range")
    if isinstance(ident, bool) or not isinstance(ident, int):
        raise ValueError("IPv4 identification must be an integer")
    # The field is 16 bits. A scenario may hold 100k packets, so the index wraps.
    ident &= 0xFFFF
    payload = bytes(payload)
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    src_raw = socket.inet_aton(src)
    dst_raw = socket.inet_aton(dst)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, ident, 0, 64, 17, 0,
        src_raw, dst_raw,
    )
    total = sum(struct.unpack(">10H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, ident, 0, 64, 17, checksum,
        src_raw, dst_raw,
    )
    return ETHERNET + header + udp


def rtp(payload_type, sequence, timestamp, ssrc, payload, marker=False):
    """RTP version 2, no padding, no extension, no CSRC list."""
    if not 0 <= payload_type <= 127:
        raise ValueError("RTP payload type out of range")
    if len(payload) < 1:
        raise ValueError("RTP payload is empty")
    second = payload_type & 0x7F
    if marker:
        second |= 0x80
    header = struct.pack(
        ">BBHII",
        0x80,
        second,
        sequence & 0xFFFF,
        timestamp & 0xFFFFFFFF,
        ssrc & 0xFFFFFFFF,
    )
    return header + bytes(payload)


def rtcp_sender_report(ssrc, ntp_seconds, ntp_fraction, rtp_timestamp, packet_count, octet_count):
    """One RTCP SR with no reception reports (RFC 3550, PT 200).

    The length field is 6: the header word plus the six sender-info words,
    minus one. The packet is 28 bytes.
    """
    header = struct.pack(">BBH", 0x80, 200, 6)
    body = struct.pack(
        ">IIIIII",
        ssrc & 0xFFFFFFFF,
        ntp_seconds & 0xFFFFFFFF,
        ntp_fraction & 0xFFFFFFFF,
        rtp_timestamp & 0xFFFFFFFF,
        packet_count & 0xFFFFFFFF,
        octet_count & 0xFFFFFFFF,
    )
    packet = header + body
    if len(packet) != 28:
        raise ValueError("RTCP SR must be 28 bytes")
    return packet


def classic_pcap(packets):
    """Classic pcap, microsecond timestamps, Ethernet link type.

    `packets` is a sequence of `(timestamp_us, frame)` already in the order
    they should appear. Timestamp seconds have to fit in 32 bits.
    """
    chunks = [PCAP_HEADER]
    for timestamp_us, frame in packets:
        if timestamp_us < 0:
            raise ValueError("negative pcap timestamp")
        sec, usec = divmod(int(timestamp_us), 1_000_000)
        if sec > 0xFFFFFFFF or usec > 999_999:
            raise ValueError("pcap timestamp does not fit")
        frame = bytes(frame)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)
