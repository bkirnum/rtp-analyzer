#!/usr/bin/env python3
"""Ethernet / IPv4 / UDP / RTP and a basic RTCP sender report.

Phase 0 of the synthetic capture generator. Phase 1 adds the audio payload
shapes that sit on these headers: a 20 ms Opus SILK frame, an Opus DTX
packet, RFC 3389 comfort noise, and an RFC 4733 telephone-event. Phase 2
adds the video payload shapes at a 90 kHz clock: VP8 (RFC 7741), VP9 with
SVC (RFC 9628), AV1 aggregation, H.264 (RFC 6184), and a PLI (RFC 4585).
Addresses have to be RFC 5737 documentation addresses. The bytes are a pure
function of the arguments, so one scenario and one seed always rebuild the
same capture.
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


def rtp(payload_type, sequence, timestamp, ssrc, payload, marker=False, extension=b"", padding=False):
    """RTP version 2, no CSRC list. `extension` is the RFC 8285 block, if any.

    `padding` sets the P bit. The payload already ends with the padding count.
    """
    if not 0 <= payload_type <= 127:
        raise ValueError("RTP payload type out of range")
    if not isinstance(padding, bool):
        raise ValueError("RTP padding flag must be a boolean")
    extension = bytes(extension)
    if len(payload) < 1:
        raise ValueError("RTP payload is empty")
    second = payload_type & 0x7F
    if marker:
        second |= 0x80
    flags = 0x80
    if padding:
        flags |= 0x20
    if extension:
        flags |= 0x10
    header = struct.pack(
        ">BBHII",
        flags,
        second,
        sequence & 0xFFFF,
        timestamp & 0xFFFFFFFF,
        ssrc & 0xFFFFFFFF,
    )
    return header + extension + bytes(payload)


def abs_send_time(offset_us):
    """24-bit abs-send-time, 6.18 fixed point, from a send-time offset in microseconds.

    The value wraps every 64 seconds. One second is bit 18 (2^18 ticks).
    """
    if isinstance(offset_us, bool) or not isinstance(offset_us, int) or offset_us < 0:
        raise ValueError("abs-send-time offset must be a non-negative integer")
    value = (offset_us * (1 << 18) // 1_000_000) & 0xFFFFFF
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))


def one_byte_header_extension(elements):
    """RFC 8285 one-byte header (0xBEDE). ID 0 pads to a 32-bit boundary."""
    body = bytearray()
    for eid, data in elements:
        data = bytes(data)
        if isinstance(eid, bool) or not isinstance(eid, int) or not 1 <= eid <= 14:
            raise ValueError("one-byte extension id is 1..14")
        if not 1 <= len(data) <= 16:
            raise ValueError("one-byte extension data is 1..16 bytes")
        body.append((eid << 4) | (len(data) - 1))
        body.extend(data)
    while len(body) % 4:
        body.append(0)
    return struct.pack(">HH", 0xBEDE, len(body) // 4) + bytes(body)


def two_byte_header_extension(elements):
    """RFC 8285 two-byte header (0x1000).

    A zero byte is padding. One is always added so the walk has to advance
    past an id of 0, then the block is filled out to a 32-bit boundary.
    """
    body = bytearray()
    for eid, data in elements:
        data = bytes(data)
        if isinstance(eid, bool) or not isinstance(eid, int) or not 1 <= eid <= 255:
            raise ValueError("two-byte extension id is 1..255")
        if len(data) > 255:
            raise ValueError("two-byte extension data is too long")
        body.append(eid)
        body.append(len(data))
        body.extend(data)
    body.append(0)
    while len(body) % 4:
        body.append(0)
    return struct.pack(">HH", 0x1000, len(body) // 4) + bytes(body)


def packaging_extension(profile, index, mid, rid, offset_us):
    """abs-send-time, transport-wide CC, and optional mid and rid.

    The transport-wide sequence is the packet index plus one. abs-send-time
    is the send-time offset in 6.18 fixed point.
    """
    elements = [
        (1, abs_send_time(offset_us)),
        (2, struct.pack(">H", (index + 1) & 0xFFFF)),
    ]
    if mid:
        elements.append((3, mid.encode("ascii")))
    if rid:
        elements.append((4, rid.encode("ascii")))
    if profile == "one-byte":
        return one_byte_header_extension(elements)
    if profile == "two-byte":
        return two_byte_header_extension(elements)
    raise ValueError("extension profile must be one-byte or two-byte")


def rtcp_receiver_report(ssrc):
    """Empty RTCP RR, payload type 201, length 1. Eight bytes."""
    if isinstance(ssrc, bool) or not isinstance(ssrc, int) or not 0 <= ssrc <= 0xFFFFFFFF:
        raise ValueError("RR SSRC is not 32 bits")
    packet = struct.pack(">BBHI", 0x80, 201, 1, ssrc & 0xFFFFFFFF)
    if len(packet) != 8:
        raise ValueError("RTCP RR must be 8 bytes")
    return packet


def rtcp_receiver_report_block(
    sender_ssrc, media_ssrc, fraction_lost, cumulative_lost, highest_seq, jitter, lsr, dlsr
):
    """RTCP RR with one report block (RFC 3550). Thirty-two bytes, length 7."""
    for value, label, limit in (
        (sender_ssrc, "RR sender SSRC", 0xFFFFFFFF),
        (media_ssrc, "RR media SSRC", 0xFFFFFFFF),
        (fraction_lost, "fraction lost", 255),
        (highest_seq, "extended highest sequence", 0xFFFFFFFF),
        (jitter, "reported jitter", 0xFFFFFFFF),
        (lsr, "LSR", 0xFFFFFFFF),
        (dlsr, "DLSR", 0xFFFFFFFF),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
            raise ValueError("%s is out of range" % label)
    if isinstance(cumulative_lost, bool) or not isinstance(cumulative_lost, int):
        raise ValueError("cumulative lost must be an integer")
    if not -0x800000 <= cumulative_lost <= 0x7FFFFF:
        raise ValueError("cumulative lost does not fit in 24 bits")
    lost = cumulative_lost & 0xFFFFFF
    packet = struct.pack(
        ">BBHII BBH IIII",
        0x81,
        201,
        7,
        sender_ssrc & 0xFFFFFFFF,
        media_ssrc & 0xFFFFFFFF,
        fraction_lost,
        (lost >> 16) & 0xFF,
        lost & 0xFFFF,
        highest_seq & 0xFFFFFFFF,
        jitter & 0xFFFFFFFF,
        lsr & 0xFFFFFFFF,
        dlsr & 0xFFFFFFFF,
    )
    if len(packet) != 32:
        raise ValueError("RTCP RR with one block must be 32 bytes")
    return packet


def rtx_payload(original_seq, payload):
    """RFC 4588: the original sequence number, then the original payload."""
    if isinstance(original_seq, bool) or not isinstance(original_seq, int):
        raise ValueError("RTX original sequence must be an integer")
    return struct.pack(">H", original_seq & 0xFFFF) + bytes(payload)


def red_payload(block_pt, redundant, primary, timestamp_offset):
    """RFC 2198 with one redundant block and a primary block of the same PT."""
    if not 0 <= block_pt <= 127:
        raise ValueError("RED block payload type is out of range")
    redundant = bytes(redundant)
    primary = bytes(primary)
    if not redundant or not primary or len(redundant) > 0x3FF:
        raise ValueError("RED block length is out of range")
    if not 0 <= timestamp_offset <= 0x3FFF:
        raise ValueError("RED timestamp offset is 14 bits")
    word = ((timestamp_offset & 0x3FFF) << 10) | len(redundant)
    header = bytes((
        0x80 | block_pt,
        (word >> 16) & 0xFF,
        (word >> 8) & 0xFF,
        word & 0xFF,
    ))
    return header + redundant + bytes((block_pt,)) + primary


def ulpfec_payload(base_seq, repair):
    """RFC 5109 short mask. Bit 0 protects `base_seq` and no other sequence.

    L is clear, so the mask is 16 bits at the end of the 14-byte header.
    The recovery fields stay zero; the mask is what a receiver classifies.
    """
    if isinstance(base_seq, bool) or not isinstance(base_seq, int):
        raise ValueError("ULPFEC base sequence must be an integer")
    packet = bytearray(14)
    packet[2] = (base_seq >> 8) & 0xFF
    packet[3] = base_seq & 0xFF
    packet[12] = 0x80
    return bytes(packet) + bytes(repair)


def flexfec03_payload(protected_ssrc, base_seq, repair):
    """One flexfec-03 packet, F=1, one protected SSRC, one row of one packet."""
    if isinstance(protected_ssrc, bool) or not isinstance(protected_ssrc, int):
        raise ValueError("FlexFEC protected SSRC must be an integer")
    repair = bytes(repair)
    # R=0, F=1. Recovery fields stay 0. SSRCCount is 1.
    head = bytes((0x40, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0))
    block = struct.pack(">IH", protected_ssrc & 0xFFFFFFFF, base_seq & 0xFFFF)
    return head + block + bytes((1, 1)) + repair


def srtp_payload(body, tag_len=10):
    """Ciphertext plus a fixed 80-bit authentication tag. The header stays clear."""
    if not isinstance(tag_len, int) or tag_len < 1:
        raise ValueError("SRTP tag length")
    return bytes(body) + bytes((0xA5,)) * tag_len


def opus_silk_20ms(stereo, body, lbrr=False):
    """One 20 ms SILK narrowband frame, RFC 6716 config 1, code 0.

    The TOC stereo bit follows `stereo`. The first frame byte is VAD (0x80)
    or the in-band FEC LBRR flag (0x40). LBRR is the bit after the VAD flags
    inside the SILK frame, not a bit in the TOC. A frame of one byte or less
    is not FEC. `body` is every frame byte after that flag.
    """
    if not isinstance(stereo, bool):
        raise ValueError("opus stereo flag must be a boolean")
    if not isinstance(lbrr, bool):
        raise ValueError("opus LBRR flag must be a boolean")
    body = bytes(body)
    toc = (1 << 3) | (0x04 if stereo else 0)
    flag = 0x40 if lbrr else 0x80
    return bytes([toc, flag]) + body


def opus_dtx(stereo, extra=b""):
    """A short Opus packet for a DTX silence slot.

    Same 20 ms SILK TOC as a speech frame. The first frame byte has the VAD
    bit and both LBRR bits cleared. On a stereo packet the second LBRR flag
    is bit 4, so a silence packet is not in-band FEC.
    """
    if not isinstance(stereo, bool):
        raise ValueError("opus stereo flag must be a boolean")
    extra = bytes(extra)
    toc = (1 << 3) | (0x04 if stereo else 0)
    if extra:
        extra = bytes([extra[0] & 0x2F]) + extra[1:]
    return bytes([toc]) + extra


def comfort_noise(level):
    """RFC 3389 comfort noise. One byte: the level is the low 7 bits."""
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 127:
        raise ValueError("comfort noise level must be 0..127")
    return bytes([level])


def telephone_event(event, end, volume, duration):
    """RFC 4733 telephone-event. Four bytes: event, E/R/volume, duration.

    Duration is in RTP timestamp units and is big-endian. The reserved bit
    stays 0. `end` is the E bit; the generator sends that packet three times.
    """
    if isinstance(event, bool) or not isinstance(event, int) or not 0 <= event <= 255:
        raise ValueError("telephone-event id out of range")
    if not isinstance(end, bool):
        raise ValueError("telephone-event end flag must be a boolean")
    if isinstance(volume, bool) or not isinstance(volume, int) or not 0 <= volume <= 63:
        raise ValueError("telephone-event volume is 6 bits")
    if isinstance(duration, bool) or not isinstance(duration, int) or not 0 <= duration <= 65535:
        raise ValueError("telephone-event duration is 16 bits")
    second = (0x80 if end else 0) | volume
    return struct.pack(">BBH", event, second, duration)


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


class BitPacker:
    """MSB-first bits, which is how the video payload headers are packed."""

    def __init__(self):
        self._bits = []

    def add(self, value, width):
        if isinstance(value, bool) or not isinstance(value, int) or width < 1:
            raise ValueError("bit field needs an integer width")
        if value < 0 or value >= (1 << width):
            raise ValueError("bit field does not fit in %d bits" % width)
        for shift in range(width - 1, -1, -1):
            self._bits.append((value >> shift) & 1)

    def finish(self):
        if len(self._bits) % 8:
            raise ValueError("payload header is not a whole number of bytes")
        out = bytearray()
        for start in range(0, len(self._bits), 8):
            byte = 0
            for bit in self._bits[start:start + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


def _chunk(body, first_room, next_room):
    if first_room < 1 or next_room < 1:
        raise ValueError("packet has no room for a video payload")
    body = bytes(body)
    if not body:
        raise ValueError("video frame body is empty")
    chunks = []
    offset = 0
    room = first_room
    while offset < len(body):
        take = min(room, len(body) - offset)
        chunks.append(body[offset:offset + take])
        offset += take
        room = next_room
    return chunks


def _picture_id_15(picture_id):
    if isinstance(picture_id, bool) or not isinstance(picture_id, int) or not 0 <= picture_id <= 0x7FFF:
        raise ValueError("PictureID is 15 bits")
    return bytes((0x80 | ((picture_id >> 8) & 0x7F), picture_id & 0xFF))


def vp8_packets(picture_id, keyframe, body, width, height, max_packet):
    """RFC 7741 packets for one frame.

    The descriptor is the extended form with a 15-bit PictureID. The first
    packet sets S and carries the 3-byte payload header. A key frame then
    has the 0x9d012a start code and the little-endian width and height.
    Later packets of the frame clear S. The caller sets the RTP marker on
    the last packet.
    """
    if not isinstance(keyframe, bool):
        raise ValueError("VP8 keyframe flag must be a boolean")
    if isinstance(max_packet, bool) or not isinstance(max_packet, int) or max_packet < 1:
        raise ValueError("VP8 max packet size must be an integer")
    body = bytes(body)
    if keyframe:
        if isinstance(width, bool) or not isinstance(width, int) or not 1 <= width <= 0x3FFF:
            raise ValueError("VP8 width is 14 bits")
        if isinstance(height, bool) or not isinstance(height, int) or not 1 <= height <= 0x3FFF:
            raise ValueError("VP8 height is 14 bits")
        key_header = bytes((0x9D, 0x01, 0x2A)) + struct.pack("<HH", width, height)
    else:
        key_header = b""
    size = len(body)
    if size > 0x7FFFF:
        raise ValueError("VP8 first partition size is 19 bits")
    size0 = size & 0x7
    size1 = (size >> 3) & 0xFF
    size2 = (size >> 11) & 0xFF
    tag = bytes(((size0 << 5) | (1 << 4) | (0 if keyframe else 1), size1, size2))
    prefix = tag + key_header
    chunks = _chunk(body, max_packet - 4 - len(prefix), max_packet - 4)
    pid = _picture_id_15(picture_id)
    payloads = []
    for index, chunk in enumerate(chunks):
        first = 0x80 | (0x10 if index == 0 else 0)
        desc = bytes((first, 0x80)) + pid
        payloads.append(desc + (prefix + chunk if index == 0 else chunk))
    return payloads


def vp9_frame_header(keyframe, width, height):
    """Uncompressed header bits the VP9 parser walks on the first packet.

    A key frame is profile 0, show-frame, with the 0x498342 sync code, a
    BT.709 color config, and a frame size. A delta frame is the same first
    byte with the inter frame type. Both end on a byte boundary.
    """
    if not isinstance(keyframe, bool):
        raise ValueError("VP9 keyframe flag must be a boolean")
    pack = BitPacker()
    pack.add(2, 2)
    pack.add(0, 1)
    pack.add(0, 1)
    pack.add(0, 1)
    pack.add(0 if keyframe else 1, 1)
    pack.add(1, 1)
    pack.add(0, 1)
    if keyframe:
        if isinstance(width, bool) or not isinstance(width, int) or not 1 <= width <= 0xFFFF:
            raise ValueError("VP9 width does not fit")
        if isinstance(height, bool) or not isinstance(height, int) or not 1 <= height <= 0xFFFF:
            raise ValueError("VP9 height does not fit")
        pack.add(0x49, 8)
        pack.add(0x83, 8)
        pack.add(0x42, 8)
        pack.add(2, 3)
        pack.add(0, 1)
        pack.add(width - 1, 16)
        pack.add(height - 1, 16)
        pack.add(0, 1)
    pack.add(0, 3)
    if not keyframe:
        pack.add(0, 5)
    return pack.finish()


def vp9_descriptor(picture_id, predicted, flexible, begin, end, scalability, non_ref,
                   spatial, temporal, switch_up, depends, tl0picidx, p_diff,
                   spatial_sizes, picture_group):
    """RFC 9628 payload descriptor, flexible or non-flexible.

    Layer indices are always present. PictureID is 15 bits. The scalability
    structure, when set, carries each spatial size and the picture group.
    """
    _picture_id_15(picture_id)
    if not 0 <= spatial <= 7 or not 0 <= temporal <= 7:
        raise ValueError("VP9 layer index does not fit")
    if not 0 <= tl0picidx <= 255:
        raise ValueError("VP9 TL0PICIDX is one byte")
    pack = BitPacker()
    pack.add(1, 1)
    pack.add(1 if predicted else 0, 1)
    pack.add(1, 1)
    pack.add(1 if flexible else 0, 1)
    pack.add(1 if begin else 0, 1)
    pack.add(1 if end else 0, 1)
    pack.add(1 if scalability else 0, 1)
    pack.add(1 if non_ref else 0, 1)
    pack.add(1, 1)
    pack.add((picture_id >> 8) & 0x7F, 7)
    pack.add(picture_id & 0xFF, 8)
    pack.add(temporal, 3)
    pack.add(1 if switch_up else 0, 1)
    pack.add(spatial, 3)
    pack.add(1 if depends else 0, 1)
    if flexible:
        if predicted:
            if isinstance(p_diff, bool) or not isinstance(p_diff, int) or not 1 <= p_diff <= 127:
                raise ValueError("flexible predicted VP9 frame needs a P_DIFF")
            pack.add(p_diff, 7)
            pack.add(0, 1)
    else:
        pack.add(tl0picidx, 8)
    if scalability:
        if not spatial_sizes:
            raise ValueError("VP9 scalability structure needs spatial sizes")
        if len(spatial_sizes) > 8:
            raise ValueError("VP9 spatial layer count")
        pack.add(len(spatial_sizes) - 1, 3)
        pack.add(1, 1)
        pack.add(1, 1)
        pack.add(0, 3)
        for width, height in spatial_sizes:
            pack.add(width, 16)
            pack.add(height, 16)
        if not picture_group or len(picture_group) > 255:
            raise ValueError("VP9 picture group is missing")
        pack.add(len(picture_group), 8)
        for entry in picture_group:
            diffs = entry["p_diff"]
            if len(diffs) > 3:
                raise ValueError("VP9 picture group reference count")
            pack.add(entry["temporal"], 3)
            pack.add(1 if entry["switch_up"] else 0, 1)
            pack.add(len(diffs), 2)
            pack.add(0, 2)
            for diff in diffs:
                pack.add(diff, 8)
    return pack.finish()


def vp9_packets(picture_id, keyframe, body, width, height, max_packet, spatial, temporal,
                flexible, switch_up, depends, tl0picidx, p_diff, scalability,
                spatial_sizes, picture_group, non_ref):
    """One VP9 layer, split so each packet carries its own descriptor.

    B is set on the first packet and E on the last. Z is `non_ref`: this
    layer is not a reference for a higher spatial layer. The caller sets
    the RTP marker; for SVC that is the last packet of the picture, not of
    every layer. The scalability structure is only on the first packet.
    The frame header is only there too, because that is the start of the
    VP9 frame.
    """
    if not isinstance(non_ref, bool):
        raise ValueError("VP9 Z bit must be a boolean")
    body = bytes(body)
    header = vp9_frame_header(keyframe, width, height)

    def desc(begin, end, ss):
        return vp9_descriptor(
            picture_id, not keyframe, flexible, begin, end, ss, non_ref,
            spatial, temporal, switch_up, depends, tl0picidx, p_diff,
            spatial_sizes if ss else (), picture_group if ss else (),
        )

    first = desc(True, False, scalability)
    later = desc(False, False, False)
    chunks = _chunk(body, max_packet - len(first) - len(header), max_packet - len(later))
    payloads = []
    last = len(chunks) - 1
    for index, chunk in enumerate(chunks):
        head = desc(index == 0, index == last, scalability and index == 0)
        payloads.append(head + (header + chunk if index == 0 else chunk))
        if len(payloads[-1]) > max_packet:
            raise ValueError("VP9 packet exceeds the max size")
    return payloads


def av1_aggregation(z, y, w, n):
    """One AV1 aggregation header. The low three bits stay 0."""
    if any(bit not in (0, 1) for bit in (z, y, n)):
        raise ValueError("AV1 Z/Y/N bit must be 0 or 1")
    if isinstance(w, bool) or not isinstance(w, int) or not 0 <= w <= 3:
        raise ValueError("AV1 W field is 2 bits")
    return bytes(((z << 7) | (y << 6) | (w << 4) | (n << 3),))


# OBU_SEQUENCE_HEADER with the size bit clear, plus four constant body bytes.
AV1_SEQUENCE_OBU = bytes((0x08, 0x00, 0x00, 0x00, 0x00))
# OBU_FRAME, size bit clear. The RTP layer carries the length.
AV1_FRAME_OBU = bytes((0x30,))


def av1_packets(keyframe, body, max_packet):
    """AV1 RTP payloads. A key frame aggregates a sequence header and a frame OBU.

    W counts the OBU elements. The sequence header has a one-byte leb128
    length. The frame OBU is last, so it has no length, and Y stays set
    while that OBU continues into the next packet. A continuation sets Z
    and does not repeat the OBU header. N is set only on the first packet
    of a key frame.
    """
    if not isinstance(keyframe, bool):
        raise ValueError("AV1 keyframe flag must be a boolean")
    if isinstance(max_packet, bool) or not isinstance(max_packet, int) or max_packet < 1:
        raise ValueError("AV1 max packet size must be an integer")
    body = bytes(body)
    if keyframe:
        if len(AV1_SEQUENCE_OBU) > 127:
            raise ValueError("AV1 sequence header length needs one leb128 byte")
        prefix = bytes((len(AV1_SEQUENCE_OBU),)) + AV1_SEQUENCE_OBU + AV1_FRAME_OBU
        w_first = 2
        n_first = 1
    else:
        prefix = AV1_FRAME_OBU
        w_first = 1
        n_first = 0
    chunks = _chunk(body, max_packet - 1 - len(prefix), max_packet - 1)
    payloads = []
    last = len(chunks) - 1
    for index, chunk in enumerate(chunks):
        end = index == last
        if index == 0:
            header = av1_aggregation(0, 0 if end else 1, w_first, n_first)
            payloads.append(header + prefix + chunk)
        else:
            header = av1_aggregation(1, 0 if end else 1, 1, 0)
            payloads.append(header + chunk)
    return payloads


# Short parameter sets. The NAL type is what the capture checks; the bytes
# after it are a stand-in, not a decodable SPS.
H264_SPS = bytes((0x67, 0x42, 0x00, 0x1E, 0xAB, 0x40))
H264_PPS = bytes((0x68, 0xCE, 0x06, 0xE2))


def h264_stap_a(nals):
    """RFC 6184 STAP-A. Each NAL is a 16-bit length plus the NAL bytes."""
    if not nals:
        raise ValueError("STAP-A needs a NAL unit")
    out = bytearray((0x78,))
    for nal in nals:
        nal = bytes(nal)
        if len(nal) < 1 or len(nal) > 65535:
            raise ValueError("STAP-A NAL size is out of range")
        out += struct.pack(">H", len(nal))
        out += nal
    return bytes(out)


def h264_mtap(nal_type, nals):
    """RFC 6184 MTAP16 (26) or MTAP24 (27) with one or more aggregated NALs.

    DONB, DOND, and the timestamp offset are zero. Each NAL size is the
    16-bit length of the NAL bytes that follow.
    """
    if isinstance(nals, (bytes, bytearray)):
        nals = (nals,)
    if nal_type not in (26, 27):
        raise ValueError("MTAP NAL type must be 26 or 27")
    if not nals:
        raise ValueError("MTAP needs a NAL unit")
    offset = b"\x00\x00" if nal_type == 26 else b"\x00\x00\x00"
    out = bytearray((nal_type,)) + b"\x00\x00"
    for nal in nals:
        nal = bytes(nal)
        if len(nal) < 1 or len(nal) > 65535:
            raise ValueError("MTAP NAL size is out of range")
        out += struct.pack(">H", len(nal)) + b"\x00" + offset + nal
    return bytes(out)


def h264_single(body):
    """One non-IDR slice, NAL type 1, NRI 2."""
    body = bytes(body)
    if not body:
        raise ValueError("H.264 slice is empty")
    return bytes((0x41,)) + body


def h264_fu_a(body, max_packet):
    """FU-A of an IDR slice, NAL type 5. S on the first fragment, E on the last."""
    if isinstance(max_packet, bool) or not isinstance(max_packet, int) or max_packet < 3:
        raise ValueError("H.264 max packet size must leave room for an FU-A header")
    chunks = _chunk(bytes(body), max_packet - 2, max_packet - 2)
    payloads = []
    last = len(chunks) - 1
    for index, chunk in enumerate(chunks):
        start = index == 0
        end = index == last
        fu = (0x80 if start else 0) | (0x40 if end else 0) | 5
        payloads.append(bytes((0x7C, fu)) + chunk)
    return payloads


def h264_idr_access_unit(body, max_packet):
    """STAP-A of SPS and PPS, then the IDR slice as FU-A fragments."""
    stap = h264_stap_a((H264_SPS, H264_PPS))
    if len(stap) > max_packet:
        raise ValueError("STAP-A does not fit in one packet")
    return [stap] + h264_fu_a(body, max_packet)


def rtcp_fir(sender_ssrc, media_ssrc, seq_nr):
    """PSFB FIR, FMT 4, payload type 206 (RFC 5104). Twenty bytes, length 4.

    The length field is 4 because the packet is five 32-bit words. The media
    SSRC in the common feedback header is 0, and the FCI names the stream.
    """
    for value, label in ((sender_ssrc, "FIR sender SSRC"), (media_ssrc, "FIR media SSRC")):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("%s is not a 32-bit SSRC" % label)
    if isinstance(seq_nr, bool) or not isinstance(seq_nr, int) or not 0 <= seq_nr <= 255:
        raise ValueError("FIR sequence number is 8 bits")
    packet = struct.pack(
        ">BBHIIIBBH",
        0x84,
        206,
        4,
        sender_ssrc & 0xFFFFFFFF,
        0,
        media_ssrc & 0xFFFFFFFF,
        seq_nr,
        0,
        0,
    )
    if len(packet) != 20:
        raise ValueError("FIR must be 20 bytes")
    return packet


def rtcp_nack(sender_ssrc, media_ssrc, pid, blp):
    """RTPFB Generic NACK, FMT 1, payload type 205 (RFC 4585). Sixteen bytes."""
    for value, label in ((sender_ssrc, "NACK sender SSRC"), (media_ssrc, "NACK media SSRC")):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("%s is not a 32-bit SSRC" % label)
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 <= pid <= 65535:
        raise ValueError("NACK PID is 16 bits")
    if isinstance(blp, bool) or not isinstance(blp, int) or not 0 <= blp <= 65535:
        raise ValueError("NACK BLP is 16 bits")
    packet = struct.pack(
        ">BBHIIHH",
        0x81,
        205,
        3,
        sender_ssrc & 0xFFFFFFFF,
        media_ssrc & 0xFFFFFFFF,
        pid & 0xFFFF,
        blp & 0xFFFF,
    )
    if len(packet) != 16:
        raise ValueError("Generic NACK must be 16 bytes")
    return packet


def rtcp_pli(sender_ssrc, media_ssrc):
    """PSFB PLI, FMT 1, payload type 206, length 2 (RFC 4585). Twelve bytes."""
    for value, label in ((sender_ssrc, "PLI sender SSRC"), (media_ssrc, "PLI media SSRC")):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("%s is not a 32-bit SSRC" % label)
    packet = struct.pack(">BBHII", 0x81, 206, 2, sender_ssrc & 0xFFFFFFFF, media_ssrc & 0xFFFFFFFF)
    if len(packet) != 12:
        raise ValueError("PLI must be 12 bytes")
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
