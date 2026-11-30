"""Synthetic RTP captures for the chart tests. No real media."""

import socket
import struct


BASE_SEC = 1_700_000_000

AUDIO_KEY = "udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304"
OPUS_KEY = "udp|10.0.0.1:4000|10.0.0.2:4004|0x11111111"
VIDEO_KEY = "udp|10.0.0.1:4000|10.0.0.2:4006|0x22222222"


def uint16_delta(curr, prev):
    curr &= 0xFFFF
    prev &= 0xFFFF
    if curr < 0x3FFF and prev > 0xBFFF:
        return _int16(curr + (0xFFFF - prev + 1))
    if prev < 0x3FFF and curr > 0xBFFF:
        return -_int16(prev + (0xFFFF - curr + 1))
    return _int16(curr - prev)


def uint32_delta(curr, prev):
    curr &= 0xFFFFFFFF
    prev &= 0xFFFFFFFF
    if curr < 0x3FFFFFFF and prev > 0xBFFFFFFF:
        return _int32(curr + (0xFFFFFFFF - prev + 1))
    if prev < 0x3FFFFFFF and curr > 0xBFFFFFFF:
        return -_int32(prev + (0xFFFFFFFF - curr + 1))
    return _int32(curr - prev)


def _int16(value):
    value &= 0xFFFF
    if value >= 0x8000:
        value -= 0x10000
    return value


def _int32(value):
    value &= 0xFFFFFFFF
    if value >= 0x80000000:
        value -= 0x100000000
    return value


def audio_packets():
    # 16-bit sequence wrap, 32-bit timestamp wrap, one loss, one duplicate,
    # one late packet. Capture steps are a little slower than the 20 ms RTP
    # step so the drift chart has something to show.
    rows = [
        (65533, 0xFFFFFF61, 0),
        (65534, 0x00000001, 23000),
        (65535, 0x000000A1, 46000),
        (0, 0x00000141, 69000),
        (1, 0x000001E1, 92000),
        (2, 0x00000281, 115000),
        (4, 0x000003C1, 161000),
        (4, 0x000003C1, 175000),
        (6, 0x00000501, 221000),
        (5, 0x00000461, 240000),
    ]
    return [_row(seq, ts, offset, 0) for seq, ts, offset in rows]


def opus_packets():
    # 960 ticks at 48 kHz is 20 ms. The channel count on opus/48000/2 is not the clock.
    rows = []
    timestamp = 48000
    for index in range(6):
        rows.append(_row(1000 + index, timestamp, index * 20000, 0))
        timestamp += 960
    return rows


def video_packets():
    # Four frames. The third frame drops one packet. Marker on the last
    # packet of each frame; packets inside a frame share a timestamp.
    frames = [
        (1, 900000, 0, [1, 2, 3]),
        (4, 903000, 40000, [4, 5, 6]),
        (7, 906000, 80000, [7, 9]),
        (10, 909000, 120000, [10, 11, 12]),
    ]
    rows = []
    for _seq, timestamp, start, sequences in frames:
        for index, seq in enumerate(sequences):
            marker = 1 if index == len(sequences) - 1 else 0
            rows.append(_row(seq, timestamp, start + index * 1000, marker))
    return rows


def _row(seq, timestamp, offset_us, marker):
    return {
        "seq": seq,
        "timestamp": timestamp,
        "offset_us": offset_us,
        "marker": marker,
    }


def capture_seconds(offset_us):
    sec = BASE_SEC + offset_us // 1_000_000
    usec = offset_us % 1_000_000
    return sec + usec / 1_000_000.0


def expected_rows(packets, seconds_per_timestamp):
    """Per-packet values the engine writes once the first timestamp is non-zero."""
    prev_ts = 0
    prev_seq = 0
    prev_cap = None
    capture = 0.0
    rtp = 0.0
    rows = []
    for packet in packets:
        cap = capture_seconds(packet["offset_us"])
        measured = prev_ts != 0
        gap = 0
        interarrival = 0.0
        timestamp_delta = 0
        rtp_delta = 0.0
        if measured:
            interarrival = cap - prev_cap
            capture += interarrival
            timestamp_delta = uint32_delta(packet["timestamp"], prev_ts)
            rtp_delta = timestamp_delta * seconds_per_timestamp
            rtp += rtp_delta
            gap = uint16_delta(packet["seq"], prev_seq)
        rows.append({
            "measured": measured,
            "capture": capture,
            "rtp": rtp,
            "gap": gap,
            "interarrival": interarrival,
            "timestamp": packet["timestamp"] & 0xFFFFFFFF,
            "timestamp_delta": timestamp_delta,
            "rtp_delta": rtp_delta,
            "marker": packet["marker"],
            "sequence": packet["seq"],
        })
        prev_ts = packet["timestamp"] & 0xFFFFFFFF
        prev_seq = packet["seq"]
        prev_cap = cap
    return rows


def sequence_counts(rows):
    lost = 0
    out_of_order = 0
    duplicates = 0
    in_order = 0
    for row in rows:
        if not row["measured"]:
            continue
        gap = row["gap"]
        if gap > 1:
            lost += gap - 1
        elif gap == 0:
            duplicates += 1
        elif gap < 0:
            out_of_order += 1
        elif gap == 1:
            in_order += 1
    return {"lost": lost, "outOfOrder": out_of_order, "duplicates": duplicates, "inOrder": in_order}


def pcap_bytes(streams):
    """streams is a list of (src_port, dst_port, pt, ssrc, payload, packets)."""
    frames = []
    for src_port, dst_port, pt, ssrc, payload, packets in streams:
        for packet in packets:
            rtp = struct.pack(
                ">BBHII",
                0x80,
                ((0x80 if packet["marker"] else 0) | (pt & 0x7F)),
                packet["seq"] & 0xFFFF,
                packet["timestamp"] & 0xFFFFFFFF,
                ssrc,
            ) + payload
            frame = _ipv4_udp("10.0.0.1", "10.0.0.2", src_port, dst_port, rtp)
            frames.append((packet["offset_us"], frame))
    frames.sort(key=lambda item: item[0])
    blob = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for offset_us, frame in frames:
        sec = BASE_SEC + offset_us // 1_000_000
        usec = offset_us % 1_000_000
        blob += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
    return blob


def streams():
    pcmu = bytes([0xFF]) * 160
    opus = bytes([0x00, 0x00])
    h264 = bytes([0x61, 0x00, 0x00])
    return [
        (4000, 4002, 0, 0x01020304, pcmu, audio_packets()),
        (4000, 4004, 96, 0x11111111, opus, opus_packets()),
        (4000, 4006, 97, 0x22222222, h264, video_packets()),
    ]


def selection():
    return {
        "streams": [
            {"key": AUDIO_KEY, "codec": "PCMU/8000"},
            {"key": OPUS_KEY, "codec": "opus/48000/2"},
            {"key": VIDEO_KEY, "codec": "H264/90000"},
        ]
    }


def _ipv4_udp(src, dst, sport, dport, payload):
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
