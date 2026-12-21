#!/usr/bin/env python3
"""Build each registered scenario and check detect and process against its expected file.

The capture file name, keys, and ports come from tests/data/synthetic_call.json.
Captures are written in a temp directory. Nothing here is a real capture.

The expected JSON under tests/data/scenarios/ is committed in canonical
six-decimal format with top-level keys detect, process, scenario, and seed.
Analyzer detect metrics are compared against detect (regenerate with
generate_scenario.py --update); stream_json and rtp_process next to rtp_detect
are compared against process.

    check_scenarios.py <rtp_detect> [rtp_detect.js]

With rtp_detect.js, the WebAssembly detect build has to report the same detect metrics.
"""

import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data"
GENERATOR = DATA / "generate_scenario.py"
WRITER = DATA / "scenario_writer.py"
HYGIENE = ROOT / "tests" / "check_pcap_hygiene.py"
SCENARIOS = DATA / "scenarios"
MANIFEST = DATA / "synthetic_call.json"

EXACT = (
    "key", "transport", "src_ip", "src_port", "dst_ip", "dst_port", "ssrc",
    "kind", "codec", "codec_source", "packet_count", "seq_first", "seq_last",
    "sequence_gaps", "packets_lost_estimate", "clock_rate", "encoding_parameters",
    "rtcp_packets", "suspicious", "selected_by_default",
)
FLOATS = ("first_timestamp", "last_timestamp", "duration_seconds", "jitter_seconds")
COUNTS = (
    "error", "packets_read", "sip_packets", "rtp_packets", "rtcp_packets",
    "stun_packets", "dtls_packets",
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def published(value):
    if value is None:
        return None
    return "%.6f" % float(value)


def run_json(args):
    result = subprocess.run(args, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "command failed")
    return json.loads(result.stdout)


def compare_detect(name, source, actual, expected):
    want = expected["detect"]
    for field in COUNTS:
        if actual.get(field) != want[field]:
            return fail("%s %s %s: got %r want %r" % (name, source, field, actual.get(field), want[field]))
    got_rows = actual.get("candidates")
    want_rows = want["candidates"]
    if not isinstance(got_rows, list) or len(got_rows) != len(want_rows):
        return fail("%s %s candidate count: got %s want %s" % (name, source, len(got_rows) if isinstance(got_rows, list) else got_rows, len(want_rows)))
    for index, (got, row) in enumerate(zip(got_rows, want_rows)):
        label = "%s %s candidate %d" % (name, source, index)
        for field in EXACT:
            if got.get(field) != row[field]:
                return fail("%s %s: got %r want %r" % (label, field, got.get(field), row[field]))
        for field in FLOATS:
            if published(got.get(field)) != published(row[field]):
                return fail("%s %s: got %r want %r" % (label, field, got.get(field), row[field]))
        for field in ("media_bytes", "probe_bytes", "padding_bytes"):
            if field in row and got.get(field) != row[field]:
                return fail("%s %s: got %r want %r" % (label, field, got.get(field), row[field]))
        for field in ("media_bitrate_bps", "probe_bitrate_bps"):
            if field in row and published(got.get(field)) != published(row[field]):
                return fail("%s %s: got %r want %r" % (label, field, got.get(field), row[field]))
        got_pts = got.get("payload_types")
        if got_pts != row["payload_types"]:
            return fail("%s payload_types: got %r want %r" % (label, got_pts, row["payload_types"]))
        got_flags = [item.get("name") for item in got.get("flags", [])]
        if got_flags != row["flags"]:
            return fail("%s flags: got %r want %r" % (label, got_flags, row["flags"]))
    return 0


def ipv4_ident(frame):
    return struct.unpack_from(">H", frame, 18)[0]


def writer_checks(writer):
    try:
        writer.ethernet_ipv4_udp("10.1.1.1", "192.0.2.1", 9, 10, b"\x00", 1)
    except ValueError:
        pass
    else:
        return fail("writer accepted an address outside RFC 5737")
    frame = writer.ethernet_ipv4_udp(
        "192.0.2.1", "198.51.100.1", 9, 10, writer.rtp(0, 1, 0, 1, b"\xff"), 1,
    )
    if not frame.startswith(writer.ETHERNET):
        return fail("ethernet header was not written")
    # The schema allows 100k packets. Identification is 16 bits and wraps.
    for raw in (1, 65535, 65536, 100_000):
        wrapped = writer.ethernet_ipv4_udp("192.0.2.1", "198.51.100.1", 9, 10, b"\x00", raw)
        if ipv4_ident(wrapped) != (raw & 0xFFFF):
            return fail("IPv4 identification %s wrapped to %s" % (raw, ipv4_ident(wrapped)))
    report = writer.rtcp_sender_report(1, 2, 3, 4, 5, 6)
    if len(report) != 28 or report[1] != 200:
        return fail("RTCP sender report is not a 28-byte PT 200 packet")
    speech = writer.opus_silk_20ms(True, b"\x11\x22", lbrr=False)
    repair = writer.opus_silk_20ms(True, b"\x11\x22", lbrr=True)
    # Config 1, stereo, code 0 is 0x0C. LBRR is bit 6 of the first frame byte.
    if speech[:2] != b"\x0c\x80" or repair[:2] != b"\x0c\x40" or speech[2:] != b"\x11\x22":
        return fail("opus 20 ms frame did not set the TOC or the LBRR flag")
    silence = writer.opus_dtx(True, b"\xff\x01")
    if silence[0] != 0x0C or silence[1] & 0xD0:
        return fail("opus DTX packet kept a VAD or LBRR flag")
    if writer.comfort_noise(30) != b"\x1e":
        return fail("comfort noise level was not the low 7 bits")
    try:
        writer.comfort_noise(200)
    except ValueError:
        pass
    else:
        return fail("comfort noise accepted a level above 127")
    tone = writer.telephone_event(5, False, 10, 160)
    ended = writer.telephone_event(5, True, 10, 640)
    if tone != bytes((5, 10, 0, 160)) or ended != bytes((5, 0x8A, 2, 128)):
        return fail("telephone-event payload is not event, E/R/volume, duration")
    vp8 = writer.vp8_packets(1, True, b"\x11", 320, 180, 1200)
    if len(vp8) != 1 or vp8[0][:4] != bytes((0x90, 0x80, 0x80, 0x01)):
        return fail("VP8 descriptor did not set X, S, and a 15-bit PictureID")
    if vp8[0][4:12] != bytes((0x30, 0x00, 0x00, 0x9D, 0x01, 0x2A, 0x40, 0x01)):
        return fail("VP8 key frame tag or start code is wrong")
    split = writer.vp8_packets(7, False, b"\xab" * 50, 320, 180, 40)
    if len(split) < 2 or split[0][0] & 0x10 == 0 or split[1][0] & 0x10:
        return fail("VP8 continuation packet kept the start bit")
    vp9 = writer.vp9_descriptor(
        4, False, False, True, True, False, False,
        1, 0, True, True, 3, None, (), (),
    )
    if vp9[0] != 0xAC:
        return fail("VP9 descriptor bits are not I, L, B, E")
    av1 = writer.av1_packets(True, b"\x22" * 40, 24)
    if len(av1) < 2 or av1[0][0] != 0x68 or (av1[1][0] & 0x80) == 0 or av1[-1][0] & 0x40:
        return fail("AV1 aggregation header did not fragment the frame OBU")
    if av1[0][1:3] != bytes((len(writer.AV1_SEQUENCE_OBU), 0x08)):
        return fail("AV1 sequence header OBU was not length-prefixed")
    stap = writer.h264_stap_a((writer.H264_SPS, writer.H264_PPS))
    if stap[0] != 0x78 or stap[1:3] != struct.pack(">H", len(writer.H264_SPS)) or stap[3] != 0x67:
        return fail("H.264 STAP-A did not carry the SPS")
    fus = writer.h264_fu_a(b"\x44" * 20, 10)
    if len(fus) < 2 or fus[0][:2] != bytes((0x7C, 0x85)) or fus[-1][1] & 0x40 == 0 or fus[0][1] & 0x40:
        return fail("H.264 FU-A did not split the IDR slice")
    one_byte = writer.packaging_extension("one-byte", 3, "a", None, 60_000)
    two_byte = writer.packaging_extension("two-byte", 3, "v", "hi", 60_000)
    if writer.abs_send_time(20_000) != bytes((0x00, 0x14, 0x7A)):
        return fail("abs-send-time is not 6.18 fixed point of the send offset")
    # abs-send-time, twcc, mid "v", rid "hi" are 16 bytes, then a zero pad.
    if one_byte[:2] != b"\xbe\xde" or two_byte[:2] != b"\x10\x00" or len(two_byte) % 4 or two_byte[4 + 16] != 0:
        return fail("header extension profile, alignment, or two-byte padding is wrong")
    padded = writer.rtp(111, 1, 0, 1, bytes(3) + bytes((4,)), padding=True)
    if padded[0] != 0xA0 or padded[-1] != 4:
        return fail("RTP padding bit or padding count was not written")
    if writer.rtx_payload(1000, b"\x11") != b"\x03\xe8\x11":
        return fail("RTX payload is not the original sequence plus the payload")
    fec = writer.ulpfec_payload(1000, b"\x22")
    if len(fec) < 14 or fec[0] & 0x40 or fec[2:4] != b"\x03\xe8" or fec[12:14] != b"\x80\x00":
        return fail("ULPFEC short mask does not protect only its base sequence")
    if writer.rtcp_receiver_report(7) != struct.pack(">BBHI", 0x80, 201, 1, 7):
        return fail("RTCP receiver report is not an 8-byte PT 201 packet")
    if writer.srtp_payload(b"\x01\x02")[-10:] != b"\xa5" * 10:
        return fail("SRTP payload is missing the 80-bit tag")
    pli = writer.rtcp_pli(2, 3)
    if pli != struct.pack(">BBHII", 0x81, 206, 2, 2, 3):
        return fail("PLI is not a 12-byte PSFB FMT 1 packet")
    one = writer.classic_pcap([(1_700_000_000_000_000, frame)])
    two = writer.classic_pcap([(1_700_000_000_000_000, frame)])
    if one != two or not one.startswith(writer.PCAP_HEADER):
        return fail("pcap writer is not deterministic")
    return 0


def sender_reports(blob):
    offset = 24
    found = []
    while offset + 16 <= len(blob):
        _sec, _usec, included, _orig = struct.unpack_from("<IIII", blob, offset)
        offset += 16
        frame = blob[offset:offset + included]
        offset += included
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        udp = frame[14 + ihl:]
        if len(udp) < 8:
            continue
        payload = udp[8:]
        if len(payload) >= 28 and payload[0] == 0x80 and payload[1] == 200:
            rtp_ts, count, octets = struct.unpack_from(">III", payload, 16)
            found.append((rtp_ts, count, octets))
    return found


def iter_rtp(blob, payload_types):
    """RTP packets whose payload type is one this scenario sends. RTCP is not."""
    offset = 24
    found = []
    while offset + 16 <= len(blob):
        sec, usec, included, _orig = struct.unpack_from("<IIII", blob, offset)
        offset += 16
        frame = blob[offset:offset + included]
        offset += included
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        if len(frame) < 14 + ihl + 8 or frame[14 + 9] != 17:
            continue
        udp = frame[14 + ihl:]
        if len(udp) < 8:
            continue
        payload = udp[8:struct.unpack_from(">H", udp, 4)[0]]
        if len(payload) < 12 or (payload[0] & 0xC0) != 0x80:
            continue
        if payload[0] & 0x0F:
            continue
        pt = payload[1] & 0x7F
        if pt not in payload_types:
            continue
        header = 12
        extension = b""
        if payload[0] & 0x10:
            if len(payload) < 16:
                continue
            words = struct.unpack_from(">H", payload, 14)[0]
            header = 16 + words * 4
            if len(payload) < header:
                continue
            extension = payload[12:header]
        seq, timestamp, ssrc = struct.unpack_from(">HII", payload, 2)
        found.append({
            "seq": seq,
            "timestamp": timestamp,
            "ssrc": ssrc,
            "ts_us": sec * 1_000_000 + usec,
            "pt": pt,
            "marker": bool(payload[1] & 0x80),
            "p_bit": bool(payload[0] & 0x20),
            "payload": payload[header:],
            "extension": extension,
            "src_ip": ".".join(str(byte) for byte in frame[26:30]),
            "dst_ip": ".".join(str(byte) for byte in frame[30:34]),
            "src_port": struct.unpack_from(">H", udp, 0)[0],
            "dst_port": struct.unpack_from(">H", udp, 2)[0],
        })
    return found


def scenario_pts(scenario):
    found = set()
    for stream in scenario["streams"]:
        found.add(stream["payload_type"])
        for fmt in stream.get("formats", []):
            found.add(fmt["payload_type"])
        for segment in stream.get("segments", []):
            if "payload_type" in segment:
                found.add(segment["payload_type"])
    return found


def opus_lbrr(payload):
    """The LBRR bit in a 20 ms SILK frame, matching engine/mitigation.cpp."""
    if len(payload) < 3 or payload[0] & 0x80 or (payload[0] >> 3) != 1:
        return False
    if len(payload) - 1 <= 1:
        return False
    if (payload[1] >> 6) & 1:
        return True
    return bool(payload[0] & 0x04 and (payload[1] >> 4) & 1)


def telephone_fields(payload):
    if len(payload) != 4:
        return None
    event, second, duration = struct.unpack(">BBH", payload)
    return {
        "event": event,
        "end": bool(second & 0x80),
        "reserved": bool(second & 0x40),
        "volume": second & 0x3F,
        "duration": duration,
    }


def check_uniform_clock(name, stream, rtp):
    if "segments" in stream:
        return 0
    step = stream["timestamp_step"]
    previous = rtp[0]
    for packet in rtp[1:]:
        seq_delta = (packet["seq"] - previous["seq"]) & 0xFFFF
        ts_delta = (packet["timestamp"] - previous["timestamp"]) & 0xFFFFFFFF
        if ts_delta != (seq_delta * step) & 0xFFFFFFFF:
            return fail(
                "%s timestamp moved %s for a sequence step of %s, want %s"
                % (name, ts_delta, seq_delta, seq_delta * step)
            )
        previous = packet
    if stream["codec"] == "G722":
        if stream["clock_rate"] != 8000 or stream["timestamp_step"] * 1_000_000 != stream["ptime_us"] * 8000:
            return fail(
                "%s G.722 RTP clock is 8000 Hz, so 20 ms advances the timestamp by 160, "
                "not by the 320 audio samples" % name
            )
    return 0


def check_schedule(name, scenario, rtp):
    """The packet shapes detect does not report: DTX jumps, LBRR, CN, DTMF."""
    if len(scenario["streams"]) != 1:
        return 0
    stream = scenario["streams"][0]
    if "segments" not in stream:
        if stream.get("payload") == "opus_fec":
            return check_fec(name, stream, rtp)
        return 0
    if stream.get("drop"):
        return fail("%s schedule drops are not what these checks model" % name)
    segments = stream["segments"]
    previous = None
    jumps = []
    for packet in rtp:
        if previous is not None:
            seq_delta = (packet["seq"] - previous["seq"]) & 0xFFFF
            ts_delta = (packet["timestamp"] - previous["timestamp"]) & 0xFFFFFFFF
            if seq_delta != 1:
                return fail("%s sequence jumped by %s; DTX and CN must not skip sequence numbers" % (name, seq_delta))
            jumps.append((ts_delta, packet))
        previous = packet
    for segment in segments:
        hold = segment.get("hold_slots", 1)
        if segment.get("type", "media") == "media" and hold > 1:
            want = hold * segment["timestamp_step"]
            if not any(delta == want for delta, _packet in jumps):
                return fail("%s has no timestamp jump of %s with a consecutive sequence number" % (name, want))
        if segment.get("payload") == "opus_dtx":
            short = [packet for packet in rtp if len(packet["payload"]) == segment["payload_bytes"]]
            if len(short) < segment["count"]:
                return fail("%s DTX packets are not the short ones" % name)
            if any(opus_lbrr(packet["payload"]) for packet in short):
                return fail("%s DTX packet has the LBRR flag" % name)
        if segment.get("payload") == "cn":
            noise = [packet for packet in rtp if packet["pt"] == segment["payload_type"]]
            if len(noise) != segment["count"]:
                return fail("%s comfort-noise packet count is %s" % (name, len(noise)))
            for packet in noise:
                if packet["payload"] != bytes((segment["level"],)):
                    return fail("%s comfort noise payload is not the level byte" % name)
        if segment.get("type") == "telephone-event":
            status = check_dtmf(name, segment, rtp)
            if status:
                return status
    return 0


def check_fec(name, stream, rtp):
    drops = set(stream.get("drop", []))
    if not drops:
        return fail("%s FEC scenario has no loss for the following frame to repair" % name)
    by_seq = {packet["seq"]: packet for packet in rtp}
    for index in sorted(drops):
        if (index + 1) in drops or index + 1 >= stream["packets"]:
            continue
        follower = by_seq.get((stream["seq_start"] + index + 1) & 0xFFFF)
        if follower is None or not opus_lbrr(follower["payload"]):
            return fail("%s packet after dropped index %s does not carry Opus LBRR" % (name, index))
    for packet in rtp:
        index = (packet["seq"] - stream["seq_start"]) & 0xFFFF
        if opus_lbrr(packet["payload"]) != ((index - 1) in drops):
            return fail("%s LBRR bit does not follow the dropped packet at sequence %s" % (name, packet["seq"]))
    return 0


def check_dtmf(name, segment, rtp):
    events = [packet for packet in rtp if packet["pt"] == segment["payload_type"]]
    want = segment["updates"] + segment["end_repeats"]
    if len(events) != want:
        return fail("%s telephone-event packet count is %s, want %s" % (name, len(events), want))
    if not events[0]["marker"] or any(packet["marker"] for packet in events[1:]):
        return fail("%s telephone-event marker bit is only the start of the event" % name)
    if any(packet["timestamp"] != events[0]["timestamp"] for packet in events):
        return fail("%s telephone-event packets do not share the event timestamp" % name)
    step = segment["timestamp_step"]
    for index, packet in enumerate(events[:segment["updates"]]):
        fields = telephone_fields(packet["payload"])
        duration = (index + 1) * step
        if fields is None or fields["end"] or fields["reserved"] or fields["event"] != segment["event"]:
            return fail("%s telephone-event update %s is not a growing event" % (name, index))
        if fields["volume"] != segment["volume"] or fields["duration"] != duration:
            return fail("%s telephone-event update %s duration is %s" % (name, index, fields["duration"]))
    final = segment["updates"] * step
    for packet in events[segment["updates"]:]:
        fields = telephone_fields(packet["payload"])
        if fields is None or not fields["end"] or fields["duration"] != final or fields["reserved"]:
            return fail("%s end-of-event packet is not the final duration with E set" % name)
    last = rtp.index(events[-1])
    if last + 1 < len(rtp):
        resumed = rtp[last + 1]
        if resumed["timestamp"] != (events[0]["timestamp"] + final) & 0xFFFFFFFF:
            return fail("%s media after the digit does not start at the end of the event" % name)
    return 0


def picture_layers(frame):
    if "layers" in frame:
        return frame["layers"]
    return [frame]


def groups_by_timestamp(rows):
    groups = []
    for packet in rows:
        if groups and groups[-1][0]["timestamp"] == packet["timestamp"]:
            groups[-1].append(packet)
        else:
            groups.append([packet])
    return groups


def sequence_has_gap(rows):
    seqs = [packet["seq"] for packet in rows]
    return any((nxt - prev) & 0xFFFF != 1 for prev, nxt in zip(seqs, seqs[1:]))


def sent_picture_ids(stream):
    dropped = set(stream.get("drop_frames", []))
    found = []
    picture_id = stream.get("picture_id_start", 0)
    for index, frame in enumerate(stream["frames"]):
        if index not in dropped:
            found.append((picture_id, picture_layers(frame)))
        picture_id += 1
    return found


def manifest_streams(name, scenario):
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    entry = manifest["scenarios"][name]
    bound = []
    for stream in scenario["streams"]:
        parts = entry["keys"][stream["key"]].split("|")
        src_ip, src_port = parts[1].rsplit(":", 1)
        dst_ip, dst_port = parts[2].rsplit(":", 1)
        bound.append({
            "stream": stream,
            "ssrc": int(parts[3], 16),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(src_port),
            "dst_port": int(dst_port),
            "rtcp": entry["ports"].get("rtcp"),
        })
    return bound


def parse_vp8(payload):
    if not payload:
        return None
    first = payload[0]
    offset = 1
    picture_id = None
    if first & 0x80:
        if len(payload) < 2:
            return None
        extended = payload[1]
        offset = 2
        if extended & 0x80:
            if len(payload) <= offset:
                return None
            picture_id = payload[offset] & 0x7F
            more = payload[offset] >> 7
            offset += 1
            if more:
                if len(payload) <= offset:
                    return None
                picture_id = (picture_id << 8) | payload[offset]
                offset += 1
        if extended & 0x40:
            offset += 1
        if extended & 0x30:
            offset += 1
    keyframe = None
    start_code = None
    width = None
    height = None
    if (first & 0x10) and (first & 0x07) == 0 and len(payload) >= offset + 3:
        keyframe = (payload[offset] & 0x01) == 0
        offset += 3
        if keyframe and len(payload) >= offset + 7:
            start_code = payload[offset:offset + 3]
            width, height = struct.unpack_from("<HH", payload, offset + 3)
            width &= 0x3FFF
            height &= 0x3FFF
    return {
        "s": bool(first & 0x10),
        "picture_id": picture_id,
        "keyframe": keyframe,
        "start_code": start_code,
        "width": width,
        "height": height,
    }


def parse_vp9(payload):
    if not payload:
        return None
    first = payload[0]
    i_bit = (first >> 7) & 1
    p_bit = (first >> 6) & 1
    l_bit = (first >> 5) & 1
    f_bit = (first >> 4) & 1
    b_bit = (first >> 3) & 1
    e_bit = (first >> 2) & 1
    v_bit = (first >> 1) & 1
    offset = 1
    picture_id = None
    if i_bit:
        if len(payload) <= offset:
            return None
        picture_id = payload[offset] & 0x7F
        more = payload[offset] >> 7
        offset += 1
        if more:
            if len(payload) <= offset:
                return None
            picture_id = (picture_id << 8) | payload[offset]
            offset += 1
    spatial = temporal = None
    if l_bit:
        if len(payload) <= offset:
            return None
        layer = payload[offset]
        offset += 1
        temporal = layer >> 5
        spatial = (layer >> 1) & 0x07
        if f_bit and p_bit:
            while True:
                if len(payload) <= offset:
                    return None
                reference = payload[offset]
                offset += 1
                if (reference & 1) == 0:
                    break
        elif not f_bit:
            offset += 1
    widths = None
    if v_bit:
        if len(payload) <= offset:
            return None
        structure = payload[offset]
        offset += 1
        n_s = structure >> 5
        y_bit = (structure >> 4) & 1
        g_bit = (structure >> 3) & 1
        widths = []
        if y_bit:
            for _index in range(n_s + 1):
                if len(payload) < offset + 4:
                    return None
                width, height = struct.unpack_from(">HH", payload, offset)
                offset += 4
                widths.append((width, height))
        if g_bit:
            if len(payload) <= offset:
                return None
            n_g = payload[offset]
            offset += 1
            for _index in range(n_g):
                if len(payload) <= offset:
                    return None
                references = (payload[offset] >> 2) & 0x03
                offset += 1 + references
                if len(payload) < offset:
                    return None
    return {
        "p": p_bit,
        "f": f_bit,
        "b": b_bit,
        "e": e_bit,
        "z": first & 1,
        "picture_id": picture_id,
        "spatial": spatial,
        "temporal": temporal,
        "widths": widths,
    }


def parse_av1(payload):
    if not payload:
        return None
    header = payload[0]
    return {
        "z": (header >> 7) & 1,
        "y": (header >> 6) & 1,
        "w": (header >> 4) & 3,
        "n": (header >> 3) & 1,
        "reserved": header & 0x07,
    }


def parse_h264(payload):
    if not payload:
        return None
    nal = payload[0] & 0x1F
    info = {"nal": nal, "fu": None, "stap": []}
    if nal == 28:
        if len(payload) < 2:
            return None
        info["fu"] = {
            "s": bool(payload[1] & 0x80),
            "e": bool(payload[1] & 0x40),
            "type": payload[1] & 0x1F,
        }
    elif nal == 24:
        offset = 1
        while offset + 2 <= len(payload):
            size = struct.unpack_from(">H", payload, offset)[0]
            offset += 2
            if size < 1 or offset + size > len(payload):
                return None
            info["stap"].append(payload[offset] & 0x1F)
            offset += size
        if offset != len(payload):
            return None
    return info


def check_vp8(name, stream, rows):
    groups = groups_by_timestamp(rows)
    expected = sent_picture_ids(stream)
    if len(groups) != len(expected):
        return fail("%s VP8 picture count is %s, want %s" % (name, len(groups), len(expected)))
    saw_key = False
    saw_delta = False
    saw_split = False
    for group, (picture_id, _layers) in zip(groups, expected):
        if len(group) > 1:
            saw_split = True
        if not group[-1]["marker"] or any(packet["marker"] for packet in group[:-1]):
            return fail("%s VP8 marker bit is not the last packet of the frame" % name)
        for index, packet in enumerate(group):
            parsed = parse_vp8(packet["payload"])
            if parsed is None or parsed["picture_id"] != picture_id:
                return fail("%s VP8 PictureID is not %s" % (name, picture_id))
            if parsed["s"] != (index == 0):
                return fail("%s VP8 start bit does not mark the first packet of the frame" % name)
            if index == 0:
                if parsed["keyframe"] is None:
                    return fail("%s VP8 frame is missing the payload header" % name)
                if parsed["keyframe"]:
                    saw_key = True
                    if parsed["start_code"] != b"\x9d\x01\x2a":
                        return fail("%s VP8 key frame is missing the start code" % name)
                    if parsed["width"] != stream["width"] or parsed["height"] != stream["height"]:
                        return fail("%s VP8 key frame size is %sx%s" % (name, parsed["width"], parsed["height"]))
                else:
                    saw_delta = True
    if not saw_key or not saw_delta or not saw_split:
        return fail("%s VP8 capture needs a split key frame and a delta frame" % name)
    if stream.get("drop_frames") and not sequence_has_gap(rows):
        return fail("%s dropped picture did not leave a sequence gap" % name)
    return 0


def check_vp9(name, stream, rows):
    expected = sent_picture_ids(stream)
    parsed = []
    for packet in rows:
        desc = parse_vp9(packet["payload"])
        if desc is None or desc["picture_id"] is None:
            return fail("%s VP9 descriptor is truncated" % name)
        parsed.append((packet, desc))
    cursor = 0
    saw_flex = False
    saw_fixed = False
    saw_split = False
    saw_ss = False
    spatial = set()
    temporal = set()
    for picture_id, layers in expected:
        picture_timestamp = None
        highest = max(layer.get("spatial", 0) for layer in layers)
        for layer in layers:
            if cursor >= len(parsed):
                return fail("%s VP9 ran out of packets" % name)
            start = cursor
            while True:
                if cursor >= len(parsed):
                    return fail("%s VP9 layer does not end" % name)
                packet, desc = parsed[cursor]
                if picture_timestamp is None:
                    picture_timestamp = packet["timestamp"]
                elif packet["timestamp"] != picture_timestamp:
                    return fail("%s VP9 spatial layers of one picture do not share a timestamp" % name)
                if desc["picture_id"] != picture_id or desc["spatial"] != layer["spatial"] or desc["temporal"] != layer["temporal"]:
                    return fail("%s VP9 layer index or PictureID does not follow the picture" % name)
                if desc["f"] != bool(layer.get("flexible", False)) or desc["p"] != (layer["kind"] == "delta"):
                    return fail("%s VP9 mode bit does not follow the layer" % name)
                non_ref = not any(
                    other.get("spatial", 0) > layer.get("spatial", 0)
                    and (other["depends"] if "depends" in other else other.get("spatial", 0) > 0)
                    for other in layers
                )
                if desc["z"] != non_ref:
                    return fail("%s VP9 Z bit does not follow spatial dependency" % name)
                if desc["b"] != (cursor == start):
                    return fail("%s VP9 B bit is not the start of the layer" % name)
                # M is the last packet of the highest spatial layer, not every E.
                if bool(packet["marker"]) != (bool(desc["e"]) and layer.get("spatial", 0) == highest):
                    return fail("%s VP9 marker bit is not the last packet of the picture" % name)
                spatial.add(desc["spatial"])
                temporal.add(desc["temporal"])
                saw_flex = saw_flex or bool(desc["f"])
                saw_fixed = saw_fixed or not desc["f"]
                if layer.get("ss") and cursor == start:
                    want = [tuple(pair) for pair in stream["spatial_sizes"]]
                    if desc["widths"] != want:
                        saw_ss = False
                        return fail("%s VP9 scalability structure sizes are %s" % (name, desc["widths"]))
                    saw_ss = True
                cursor += 1
                if desc["e"]:
                    break
            if cursor - start > 1:
                saw_split = True
    if cursor != len(parsed):
        return fail("%s VP9 has packets outside the pictures" % name)
    if saw_flex and saw_fixed:
        return fail("%s VP9 flexible mode changes inside the stream" % name)
    if not saw_split or not saw_ss or len(spatial) < 2 or len(temporal) < 2:
        return fail("%s VP9 capture is missing a spatial layer, a temporal layer, or a split frame" % name)
    return 0


def check_av1(name, stream, rows):
    groups = groups_by_timestamp(rows)
    expected = sent_picture_ids(stream)
    if len(groups) != len(expected):
        return fail("%s AV1 picture count is %s, want %s" % (name, len(groups), len(expected)))
    saw_split = False
    saw_key = False
    saw_delta = False
    for group, (_picture_id, layers) in zip(groups, expected):
        layer = layers[0]
        if len(group) > 1:
            saw_split = True
        for index, packet in enumerate(group):
            desc = parse_av1(packet["payload"])
            last = index == len(group) - 1
            if desc is None or desc["reserved"]:
                return fail("%s AV1 aggregation header reserved bits are set" % name)
            if desc["z"] != (index > 0) or desc["y"] != (0 if last else 1):
                return fail("%s AV1 Z/Y bits do not follow the OBU fragment" % name)
            if bool(packet["marker"]) != last:
                return fail("%s AV1 marker bit is not the last packet of the frame" % name)
            if layer["kind"] == "key":
                saw_key = True
                if desc["n"] != (index == 0) or desc["w"] != (2 if index == 0 else 1):
                    return fail("%s AV1 key frame did not aggregate the sequence header" % name)
            else:
                saw_delta = True
                if desc["n"] or desc["w"] != 1:
                    return fail("%s AV1 delta frame aggregation header is wrong" % name)
    if not saw_key or not saw_delta or not saw_split:
        return fail("%s AV1 capture needs a fragmented key frame and a delta frame" % name)
    return 0


def check_h264(name, stream, rows, sdp):
    if b"packetization-mode=1" not in sdp:
        return fail("%s SDP does not offer packetization-mode=1" % name)
    groups = groups_by_timestamp(rows)
    expected = sent_picture_ids(stream)
    if len(groups) != len(expected):
        return fail("%s H.264 picture count is %s, want %s" % (name, len(groups), len(expected)))
    saw_idr = False
    saw_single = False
    for group, (_picture_id, layers) in zip(groups, expected):
        layer = layers[0]
        if not group[-1]["marker"] or any(packet["marker"] for packet in group[:-1]):
            return fail("%s H.264 marker bit is not the last packet of the access unit" % name)
        parsed = [parse_h264(packet["payload"]) for packet in group]
        if any(item is None for item in parsed):
            return fail("%s H.264 payload is truncated" % name)
        if layer["kind"] == "single":
            saw_single = True
            if len(parsed) != 1 or parsed[0]["nal"] != 1:
                return fail("%s single NAL is not one type-1 packet" % name)
        else:
            saw_idr = True
            if parsed[0]["nal"] != 24 or parsed[0]["stap"] != [7, 8]:
                return fail("%s IDR access unit does not start with STAP-A SPS and PPS" % name)
            fus = parsed[1:]
            if len(fus) < 2 or any(item["fu"] is None or item["fu"]["type"] != 5 for item in fus):
                return fail("%s IDR slice is not FU-A fragmented" % name)
            if not fus[0]["fu"]["s"] or fus[0]["fu"]["e"] or not fus[-1]["fu"]["e"] or fus[-1]["fu"]["s"]:
                return fail("%s FU-A start and end bits are wrong" % name)
            if any(item["fu"]["s"] or item["fu"]["e"] for item in fus[1:-1]):
                return fail("%s FU-A middle packet has a start or end bit" % name)
    if not saw_idr or not saw_single:
        return fail("%s H.264 capture needs an IDR access unit and a single NAL" % name)
    return 0


def iter_pli(blob):
    offset = 24
    found = []
    while offset + 16 <= len(blob):
        sec, usec, included, _orig = struct.unpack_from("<IIII", blob, offset)
        offset += 16
        frame = blob[offset:offset + included]
        offset += included
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        if len(frame) < 14 + ihl + 8 or frame[14 + 9] != 17:
            continue
        udp = frame[14 + ihl:]
        if len(udp) < 8:
            continue
        payload = udp[8:struct.unpack_from(">H", udp, 4)[0]]
        if len(payload) < 12 or (payload[0] & 0xC0) != 0x80 or payload[1] != 206:
            continue
        sender, media = struct.unpack_from(">II", payload, 4)
        found.append({
            "fmt": payload[0] & 0x1F,
            "length": struct.unpack_from(">H", payload, 2)[0],
            "sender": sender,
            "media": media,
            "ts_us": sec * 1_000_000 + usec,
            "src_ip": ".".join(str(byte) for byte in frame[26:30]),
            "dst_ip": ".".join(str(byte) for byte in frame[30:34]),
            "src_port": struct.unpack_from(">H", udp, 0)[0],
            "dst_port": struct.unpack_from(">H", udp, 2)[0],
        })
    return found


def check_pli_packet(name, item, rows, pcap):
    stream = item["stream"]
    found = iter_pli(pcap)
    if len(found) != 1:
        return fail("%s PLI count is %s" % (name, len(found)))
    pli = found[0]
    if pli["fmt"] != 1 or pli["length"] != 2:
        return fail("%s PLI is not PSFB FMT 1" % name)
    if pli["sender"] != stream["pli"]["sender_ssrc"] or pli["media"] != item["ssrc"]:
        return fail("%s PLI SSRCs do not name the receiver and the media source" % name)
    rtcp_src, rtcp_dst = item["rtcp"]
    if (pli["src_ip"], pli["src_port"], pli["dst_ip"], pli["dst_port"]) != (
        item["dst_ip"], rtcp_dst, item["src_ip"], rtcp_src,
    ):
        return fail("%s PLI is not the reverse RTCP path" % name)
    before = [packet for packet in rows if packet["ts_us"] < pli["ts_us"]]
    after = [packet for packet in rows if packet["ts_us"] > pli["ts_us"]]
    if not before or not after:
        return fail("%s PLI is not between media packets" % name)
    if (after[0]["seq"] - before[-1]["seq"]) & 0xFFFF == 1:
        return fail("%s PLI does not follow a loss" % name)
    key = parse_vp8(after[0]["payload"])
    if key is None or not key["keyframe"] or not key["s"]:
        return fail("%s PLI is not followed by a key frame" % name)
    return 0


def abs_send_time_6_18(offset_us):
    """Same 24-bit 6.18 encoding as scenario_writer.abs_send_time."""
    value = (int(offset_us) * (1 << 18) // 1_000_000) & 0xFFFFFF
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))


def extension_ids(block):
    if len(block) < 4:
        return None
    magic, words = struct.unpack_from(">HH", block, 0)
    body = block[4:]
    if len(body) != words * 4:
        return None
    found = []
    if magic == 0xBEDE:
        offset = 0
        while offset < len(body):
            if body[offset] == 0:
                offset += 1
                continue
            eid = body[offset] >> 4
            length = (body[offset] & 0x0F) + 1
            offset += 1
            if offset + length > len(body):
                return None
            found.append((eid, body[offset:offset + length]))
            offset += length
        return "one-byte", found
    if magic == 0x1000:
        offset = 0
        while offset < len(body):
            if body[offset] == 0:
                offset += 1
                continue
            if offset + 2 > len(body):
                return None
            eid = body[offset]
            length = body[offset + 1]
            offset += 2
            if offset + length > len(body):
                return None
            found.append((eid, body[offset:offset + length]))
            offset += length
        return "two-byte", found
    return None


def check_detected_extension(name, scenario, detected):
    """The parser must classify 0x100X as two-byte.

    Skipping the block by its length word is what the unrecognized-profile
    branch does too, so packet counts stay the same if the 0x1000 compare
    regresses to the old 12-bit bitfield test. header_extension is set only
    on the recognized branch.
    """
    want = {}
    for item in manifest_streams(name, scenario):
        profile = item["stream"].get("extension")
        if profile:
            want["0x%08x" % item["ssrc"]] = profile
    if not want:
        return 0
    for row in detected.get("candidates", []):
        expected = want.get(row.get("ssrc"))
        if not expected:
            continue
        if row.get("header_extension") != expected:
            return fail(
                "%s %s header extension profile: got %r want %r"
                % (name, row.get("ssrc"), row.get("header_extension"), expected)
            )
    return 0


def check_padding(name, scenario, media, sdp):
    """The P bit, the count byte, and a contiguous sequence."""
    padded = [stream for stream in scenario["streams"] if stream.get("padding")]
    if not padded:
        return 0
    bound = {item["stream"]["key"]: item for item in manifest_streams(name, scenario)}
    for stream in padded:
        spec = stream["padding"]
        ssrc = bound[stream["key"]]["ssrc"]
        rows = [packet for packet in media if packet["ssrc"] == ssrc]
        if not rows:
            return fail("%s padding stream has no packets" % name)
        seqs = [packet["seq"] for packet in rows]
        if any((right - left) & 0xFFFF != 1 for left, right in zip(seqs, seqs[1:])):
            return fail("%s padding broke the sequence" % name)
        kind = spec["kind"]
        if kind == "probe":
            probes = [packet for packet in rows if packet["p_bit"] and packet["payload"][-1] == len(packet["payload"])]
            media_rows = [packet for packet in rows if not packet["p_bit"]]
            if len(probes) != len(media_rows) or len(probes) + len(media_rows) != len(rows):
                return fail("%s does not insert one padding-only probe per media packet" % name)
        elif kind == "only":
            if any(not packet["p_bit"] or packet["payload"][-1] != len(packet["payload"]) for packet in rows):
                return fail("%s probe packet is not padding-only" % name)
            if b"apt=" not in sdp or b"a=ssrc-group:FID " not in sdp:
                return fail("%s RTX probes are missing apt or FID" % name)
        elif kind == "trailer":
            count = spec["bytes"]
            for packet in rows:
                body = packet["payload"]
                if not packet["p_bit"] or body[-1] != count or count >= len(body):
                    return fail("%s trailer padding count is not inside the payload" % name)
        elif kind == "malformed":
            zeros = [packet for packet in rows if packet["p_bit"] and packet["payload"][-1] == 0]
            oversized = [packet for packet in rows if packet["p_bit"] and packet["payload"][-1] > len(packet["payload"])]
            if not zeros or not oversized:
                return fail("%s is missing a zero padding count or an oversized count" % name)
        else:
            return fail("%s padding kind is not checked" % name)
    return 0


def dropped_indexes(gen, stream):
    spec = stream.get("impairment") or {}
    count = stream["packets"]
    if "random_loss" in spec:
        loss = spec["random_loss"]
        return gen.random_loss_indexes(count, loss["seed"], loss["probability_ppm"])
    if "gilbert_elliott" in spec:
        loss = spec["gilbert_elliott"]
        return gen.gilbert_elliott_indexes(
            count, loss["seed"], loss["p_ppm"], loss["r_ppm"], loss["good_loss_ppm"], loss["bad_loss_ppm"],
        )
    return None


def check_impairments(name, scenario, media, sdp, gen):
    """The capture has to show the transform, not only the detect model of it."""
    bound = {item["stream"]["key"]: item for item in manifest_streams(name, scenario)}
    for stream in scenario["streams"]:
        spec = stream.get("impairment")
        if not spec:
            continue
        rows = [packet for packet in media if packet["pt"] == stream["payload_type"]]
        status = check_one_impairment(name, stream, rows, bound[stream["key"]]["ssrc"], gen)
        if status:
            return status
    for repair in scenario["streams"]:
        if not repair.get("from_mitigation"):
            continue
        primary = next(stream for stream in scenario["streams"] if stream["key"] == repair["associate"])
        status = check_one_mitigation(name, primary, repair, media, sdp, gen)
        if status:
            return status
    return 0


def check_one_impairment(name, stream, rows, ssrc, gen):
    spec = stream["impairment"]
    count = stream["packets"]
    step = stream["timestamp_step"]
    start = stream["seq_start"]
    dropped = dropped_indexes(gen, stream)
    if dropped is not None:
        if not dropped or len(dropped) >= count:
            return fail("%s loss dropped none or all of the packets" % name)
        if "gilbert_elliott" in spec and not any(b == a + 1 for a, b in zip(dropped, dropped[1:])):
            return fail("%s Gilbert-Elliott loss has no consecutive burst" % name)
        missing = [index for index in range(count) if not any(packet["seq"] == (start + index) & 0xFFFF for packet in rows)]
        if missing != dropped:
            return fail("%s dropped indexes %s, want %s" % (name, missing, dropped))
        for packet in rows:
            index = (packet["seq"] - start) & 0xFFFF
            if packet["timestamp"] != (index * step) & 0xFFFFFFFF:
                return fail("%s loss changed a media timestamp" % name)
    if "jitter" in spec:
        if [packet["seq"] for packet in rows] != [(start + index) & 0xFFFF for index in range(count)]:
            return fail("%s jitter changed the sequence" % name)
        deltas = [rows[index]["ts_us"] - rows[index - 1]["ts_us"] for index in range(1, len(rows))]
        if any(delta <= 0 for delta in deltas) or len(set(deltas)) < 2:
            return fail("%s jitter did not move arrivals while keeping order" % name)
    if "reorder" in spec:
        want = [(start + index) & 0xFFFF for index in range(count)]
        got = [packet["seq"] for packet in rows]
        backward = sum(1 for left, right in zip(got, got[1:]) if (right - left) & 0xFFFF >= 0x8000)
        if sorted(got) != sorted(want) or got == want or backward < 3:
            return fail("%s reorder is not a permutation with 3 backward steps" % name)
    if "duplicate" in spec:
        wanted = sorted((start + index) & 0xFFFF for index in spec["duplicate"]["indexes"])
        found = sorted(seq for seq in {packet["seq"] for packet in rows} if sum(packet["seq"] == seq for packet in rows) > 1)
        if found != wanted:
            return fail("%s duplicated sequences %s, want %s" % (name, found, wanted))
    if "clock_drift" in spec:
        ppm = spec["clock_drift"]["ppm"]
        for index, packet in enumerate(rows):
            want_ts = (index * step * (1_000_000 + ppm) // 1_000_000) & 0xFFFFFFFF
            if packet["seq"] != (start + index) & 0xFFFF or packet["timestamp"] != want_ts:
                return fail("%s clock drift timestamp does not follow the ppm" % name)
    if "seq_wrap" in spec:
        origin = (65536 - spec["seq_wrap"]["lead"]) & 0xFFFF
        for index, packet in enumerate(rows):
            if packet["seq"] != (origin + index) & 0xFFFF or packet["timestamp"] != (index * step) & 0xFFFFFFFF:
                return fail("%s sequence wrap did not start just below 65536" % name)
        if not any(packet["seq"] == 65535 for packet in rows) or not any(packet["seq"] == 0 for packet in rows):
            return fail("%s sequence did not pass 65535" % name)
    if "timestamp_jump" in spec:
        at = spec["timestamp_jump"]["at_index"]
        delta = spec["timestamp_jump"]["delta"]
        for index, packet in enumerate(rows):
            extra = delta if index >= at else 0
            if packet["seq"] != (start + index) & 0xFFFF or packet["timestamp"] != (index * step + extra) & 0xFFFFFFFF:
                return fail("%s timestamp jump is not one forward step" % name)
    if "ssrc_change" in spec:
        at = spec["ssrc_change"]["at_index"]
        new = spec["ssrc_change"]["ssrc"]
        if [packet["ssrc"] for packet in rows[:at]] != [ssrc] * at:
            return fail("%s SSRC change moved the first packets" % name)
        if [packet["ssrc"] for packet in rows[at:]] != [new] * (count - at):
            return fail("%s SSRC change did not switch at packet %s" % (name, at))
    return 0


def check_one_mitigation(name, primary, repair, media, sdp, gen):
    dropped = dropped_indexes(gen, primary)
    if not dropped:
        return fail("%s mitigation has no lost packets to repair" % name)
    seqs = [(primary["seq_start"] + index) & 0xFFFF for index in dropped]
    rows = [packet for packet in media if packet["pt"] == repair["payload_type"]]
    if len(rows) != len(seqs):
        return fail("%s repair packet count is %s, want %s" % (name, len(rows), len(seqs)))
    kind = repair.get("payload")
    if kind == "rtx":
        osn = [struct.unpack_from(">H", packet["payload"], 0)[0] for packet in rows]
        if osn != seqs or b"apt=" not in sdp or b"a=ssrc-group:FID " not in sdp:
            return fail("%s RTX does not retransmit the lost sequences" % name)
    elif kind == "red":
        pt = primary["payload_type"]
        if any((packet["payload"][0] & 0x80) == 0 or (packet["payload"][0] & 0x7F) != pt for packet in rows):
            return fail("%s RED packet does not carry the lost payload" % name)
        if b" red/" not in sdp:
            return fail("%s SDP does not name RED" % name)
    elif kind == "ulpfec":
        for packet, seq in zip(rows, seqs):
            base = struct.unpack_from(">H", packet["payload"], 2)[0]
            mask = struct.unpack_from(">H", packet["payload"], 12)[0]
            if packet["payload"][0] & 0x40 or base != seq or mask != 0x8000:
                return fail("%s ULPFEC mask does not cover the lost sequence" % name)
        if b" ulpfec/" not in sdp:
            return fail("%s SDP does not name ULPFEC" % name)
    elif kind == "flexfec":
        for packet, seq in zip(rows, seqs):
            base = struct.unpack_from(">H", packet["payload"], 16)[0]
            if (packet["payload"][0] & 0x40) == 0 or base != seq:
                return fail("%s FlexFEC does not protect the lost sequence" % name)
        if b"flexfec-03/" not in sdp or b"a=ssrc-group:FEC-FR " not in sdp or b"repair-window=" not in sdp:
            return fail("%s SDP does not associate FlexFEC" % name)
    else:
        return fail("%s mitigation payload is not RTX, RED, ULPFEC, or FlexFEC" % name)
    return 0


def check_packaging(name, scenario, media, sdp, pcap):
    streams = scenario["streams"]
    mids = [stream["mid"] for stream in streams if stream.get("mid")]
    if len(mids) > 1:
        if b"a=group:BUNDLE " + " ".join(mids).encode("ascii") not in sdp:
            return fail("%s SDP is missing the BUNDLE group" % name)
        for mid in mids:
            if ("a=mid:%s" % mid).encode("ascii") not in sdp:
                return fail("%s SDP is missing mid %s" % (name, mid))
        ports = {(packet["src_port"], packet["dst_port"]) for packet in media}
        if len(ports) != 1:
            return fail("%s BUNDLE streams do not share one UDP port pair" % name)
        if len({packet["ssrc"] for packet in media}) < 2:
            return fail("%s BUNDLE capture has one SSRC" % name)
    if any(stream.get("extension") for stream in streams):
        extmap = (
            (1, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"),
            (2, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"),
            (3, "urn:ietf:params:rtp-hdrext:sdes:mid"),
            (4, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
        )
        for ext_id, uri in extmap:
            if ("a=extmap:%d %s" % (ext_id, uri)).encode("ascii") not in sdp:
                return fail("%s SDP is missing extmap %d" % (name, ext_id))
        declared = {stream.get("extension") for stream in streams if stream.get("extension")}
        by_ssrc = {}
        for packet in media:
            by_ssrc.setdefault(packet["ssrc"], []).append(packet)
        bound = {item["ssrc"]: item["stream"] for item in manifest_streams(name, scenario)}
        saw = set()
        for ssrc, rows in by_ssrc.items():
            stream = bound[ssrc]
            if not stream.get("extension"):
                continue
            previous_twcc = 0
            for index, packet in enumerate(rows):
                parsed = extension_ids(packet.get("extension", b""))
                if parsed is None:
                    return fail("%s RTP packet is missing a header extension" % name)
                profile, elements = parsed
                saw.add(profile)
                if profile != stream["extension"]:
                    return fail("%s extension profile does not match the stream" % name)
                ids = [eid for eid, _data in elements]
                if ids[:2] != [1, 2] or len(elements[0][1]) != 3 or len(elements[1][1]) != 2:
                    return fail("%s extension ids or lengths do not match abs-send-time and transport-wide CC" % name)
                if elements[0][1] != abs_send_time_6_18(index * stream["ptime_us"]):
                    return fail("%s abs-send-time does not advance with the packet clock" % name)
                twcc = struct.unpack(">H", elements[1][1])[0]
                if twcc != previous_twcc + 1:
                    return fail("%s transport-wide sequence is not monotonic" % name)
                previous_twcc = twcc
                mid = stream.get("mid", "").encode("ascii")
                if (3, mid) not in elements:
                    return fail("%s mid extension does not match the SDP mid" % name)
                if stream.get("rid"):
                    rid = stream["rid"].encode("ascii")
                    if (4, rid) not in elements or len(rid) != len(elements[3][1] if len(elements) > 3 else b""):
                        return fail("%s rid extension length does not match" % name)
                if profile == "two-byte":
                    used = sum(2 + len(data) for _eid, data in elements)
                    body = packet["extension"][4:]
                    if used >= len(body) or body[used] != 0:
                        return fail("%s two-byte extension has no padding byte" % name)
        if declared - saw:
            return fail("%s is missing a header-extension profile" % name)
    if any(stream.get("rtcp_mux") for stream in streams):
        if b"a=rtcp-mux" not in sdp:
            return fail("%s SDP is missing a=rtcp-mux" % name)
        feedback = iter_rtcp_types(pcap)
        if sorted(item["pt"] for item in feedback) != [200, 201]:
            return fail("%s muxed RTCP is not one SR and one RR" % name)
        media_ports = {(packet["src_port"], packet["dst_port"]) for packet in media}
        for item in feedback:
            pair = (item["src_port"], item["dst_port"])
            reverse = (item["dst_port"], item["src_port"])
            if pair not in media_ports and reverse not in media_ports:
                return fail("%s RTCP is not on the RTP ports" % name)
    by_payload = {stream.get("payload", "opaque"): stream for stream in streams}
    if "rtx" in by_payload and "red" in by_payload and "flexfec" in by_payload:
        if b" rtx/" not in sdp or b" red/" not in sdp or b"flexfec-03/" not in sdp:
            return fail("%s SDP does not name RTX, RED, and FlexFEC" % name)
        if b"a=ssrc-group:FID " not in sdp or b"a=ssrc-group:FEC-FR " not in sdp:
            return fail("%s SDP does not associate RTX and FlexFEC with the primary" % name)
        if b"apt=" not in sdp or b"repair-window=" not in sdp:
            return fail("%s SDP is missing apt or repair-window" % name)
        primary = next(stream for stream in streams if stream.get("payload") == "opus")
        rtx = [packet for packet in media if packet["pt"] == by_payload["rtx"]["payload_type"]]
        red = [packet for packet in media if packet["pt"] == by_payload["red"]["payload_type"]]
        fec = [packet for packet in media if packet["pt"] == by_payload["flexfec"]["payload_type"]]
        if not rtx or not red or not fec:
            return fail("%s is missing an RTX, RED, or FlexFEC packet" % name)
        if len({packet["ssrc"] for packet in rtx + red + fec}) != 3:
            return fail("%s RTX, RED, and FlexFEC do not have their own SSRCs" % name)
        for index, packet in enumerate(rtx):
            if struct.unpack_from(">H", packet["payload"], 0)[0] != (primary["seq_start"] + index) & 0xFFFF:
                return fail("%s RTX original sequence does not follow the primary" % name)
        if any((packet["payload"][0] & 0x80) == 0 or (packet["payload"][0] & 0x7F) != primary["payload_type"] for packet in red):
            return fail("%s RED packet does not start with a redundant primary block" % name)
        if any((packet["payload"][0] & 0x40) == 0 or packet["payload"][8] != 1 for packet in fec):
            return fail("%s FlexFEC packet is not one F=1 protected source" % name)
    if b"RTP/SAVP" in sdp:
        if b"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:" not in sdp:
            return fail("%s SDP is missing a=crypto" % name)
        if b"a=fingerprint:sha-256 " not in sdp:
            return fail("%s SDP is missing a DTLS fingerprint" % name)
        if any(not packet["payload"].endswith(b"\xa5" * 10) for packet in media):
            return fail("%s SRTP payload is missing the authentication tag" % name)
    return 0


def iter_rtcp_types(blob):
    offset = 24
    found = []
    while offset + 16 <= len(blob):
        _sec, _usec, included, _orig = struct.unpack_from("<IIII", blob, offset)
        offset += 16
        frame = blob[offset:offset + included]
        offset += included
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 0x0F) * 4
        if len(frame) < 14 + ihl + 8 or frame[14 + 9] != 17:
            continue
        udp = frame[14 + ihl:]
        if len(udp) < 8:
            continue
        payload = udp[8:struct.unpack_from(">H", udp, 4)[0]]
        if len(payload) < 4 or (payload[0] & 0xC0) != 0x80 or payload[1] < 192:
            continue
        found.append({
            "pt": payload[1],
            "src_port": struct.unpack_from(">H", udp, 0)[0],
            "dst_port": struct.unpack_from(">H", udp, 2)[0],
        })
    return found


def check_video(name, scenario, media, pcap, sdp):
    bound = manifest_streams(name, scenario)
    widths = []
    totals = []
    video_lines = sdp.count(b"m=video ")
    if len(bound) > 1 and video_lines != 1:
        return fail("%s simulcast SDP has %s video m-lines" % (name, video_lines))
    for item in bound:
        stream = item["stream"]
        rows = [packet for packet in media if packet["ssrc"] == item["ssrc"]]
        if not rows:
            return fail("%s produced no RTP" % name)
        if any(packet["src_ip"] != item["src_ip"] or packet["dst_ip"] != item["dst_ip"] for packet in rows):
            return fail("%s RTP addresses do not follow the manifest key" % name)
        payload = stream["payload"]
        if payload == "vp8":
            status = check_vp8(name, stream, rows)
            if status:
                return status
            for packet in rows:
                parsed = parse_vp8(packet["payload"])
                if parsed and parsed["keyframe"]:
                    widths.append(parsed["width"])
                    break
            totals.append(sum(len(packet["payload"]) for packet in rows))
        elif payload == "vp9":
            status = check_vp9(name, stream, rows)
            if status:
                return status
        elif payload == "av1":
            status = check_av1(name, stream, rows)
            if status:
                return status
        elif payload == "h264":
            status = check_h264(name, stream, rows, sdp)
            if status:
                return status
        else:
            return fail("%s unknown video payload" % name)
        if stream.get("pli"):
            status = check_pli_packet(name, item, rows, pcap)
            if status:
                return status
    if len(bound) > 1:
        if len(set(widths)) != len(widths) or len(set(totals)) != len(totals):
            return fail("%s simulcast streams do not differ in resolution and payload size" % name)
    if any(stream["stream"].get("pli") for stream in bound) is False and iter_pli(pcap):
        return fail("%s has a PLI without a pli scenario" % name)
    return 0


def check_sender_reports(name, scenario, pcap):
    expected = []
    for stream in scenario["streams"]:
        if not stream.get("rtcp_sr") and not stream.get("rtcp_mux"):
            continue
        slots = stream["packets"]
        rtp_ts = (slots * stream["timestamp_step"]) & 0xFFFFFFFF
        expected.append((rtp_ts, stream["packets"], stream["packets"] * stream["payload_bytes"]))
    found = sender_reports(pcap)
    if found != expected:
        return fail("%s RTCP SR: got %s want %s" % (name, found, expected))
    return 0


def files_of(out, generated):
    return (
        (out / generated["pcap_name"]).read_bytes(),
        (out / generated["sdp_name"]).read_bytes(),
        (out / generated["expected_name"]).read_text(encoding="utf-8"),
    )


def check_scenario(gen, hygiene, tool, wasm_js, name, scenario_path):
    document = json.loads(scenario_path.read_text(encoding="utf-8"))
    if document.get("name") != name:
        return fail("%s name field is %r" % (scenario_path.name, document.get("name")))
    library = gen.generate(scenario_path)
    again = gen.generate(scenario_path)
    if library["pcap"] != again["pcap"] or library["sdp"] != again["sdp"] or library["expected_text"] != again["expected_text"]:
        return fail("%s generator output changed between calls" % name)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        first = root / "first"
        second = root / "second"
        other = root / "other"
        for out in (first, second):
            result = subprocess.run(
                [sys.executable, str(GENERATOR), str(scenario_path), "--out", str(out)],
                check=False, capture_output=True, text=True,
            )
            if result.returncode != 0:
                return fail(result.stderr or result.stdout or "generator failed")
        if files_of(first, library) != files_of(second, library):
            return fail("%s CLI output is not byte-identical" % name)
        if files_of(first, library) != (library["pcap"], library["sdp"], library["expected_text"]):
            return fail("%s CLI output differs from the library" % name)
        shifted = subprocess.run(
            [sys.executable, str(GENERATOR), str(scenario_path), "--out", str(other), "--seed", str(document["seed"] + 1)],
            check=False, capture_output=True, text=True,
        )
        if shifted.returncode != 0:
            return fail(shifted.stderr or shifted.stdout or "generator failed")
        other_pcap, other_sdp, other_expected = files_of(other, library)
        if other_pcap == library["pcap"] or other_sdp == library["sdp"]:
            return fail("%s seed did not change the capture" % name)
        if json.loads(other_expected)["detect"] != json.loads(library["expected_text"])["detect"]:
            return fail("%s seed changed the expected detect metrics" % name)
        problems = hygiene.check_pcap(first / library["pcap_name"])
        if problems:
            return fail("\n".join(problems))
        if document["sdp"]:
            if library["sdp"] not in library["pcap"]:
                return fail("%s SDP was not embedded in the capture" % name)
        elif b"application/sdp" in library["pcap"]:
            return fail("%s embedded an SDP" % name)
        status = check_sender_reports(name, document, library["pcap"])
        if status:
            return status
        media = iter_rtp(library["pcap"], scenario_pts(document))
        plain = document["streams"][0]
        if len(document["streams"]) == 1 and "frames" not in plain and not plain.get("impairment") and not plain.get("padding"):
            status = check_uniform_clock(name, document["streams"][0], media)
            if status:
                return status
            status = check_schedule(name, document, media)
            if status:
                return status
            if document["streams"][0].get("payload") == "opus_fec" and b"useinbandfec=1" not in library["sdp"]:
                return fail("%s SDP does not offer useinbandfec=1" % name)
        if any("frames" in stream for stream in document["streams"]):
            status = check_video(name, document, media, library["pcap"], library["sdp"])
            if status:
                return status
        status = check_padding(name, document, media, library["sdp"])
        if status:
            return status
        status = check_impairments(name, document, media, library["sdp"], gen)
        if status:
            return status
        status = check_packaging(name, document, media, library["sdp"], library["pcap"])
        if status:
            return status
        committed_path = SCENARIOS / library["expected_name"]
        if not committed_path.is_file():
            return fail("missing committed expected file %s" % committed_path.name)
        committed_text = committed_path.read_text(encoding="utf-8")
        status, committed = check_expected_text(
            name, document, library, committed_text, committed_path.name, gen,
        )
        if status:
            return status
        # The assembled key is not stored in the file. It is this 5-tuple, which
        # is what the manifest scan already owns as one string.
        for row in committed["detect"]["candidates"]:
            row["key"] = "udp|%s:%s|%s:%s|%s" % (
                row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"], row["ssrc"],
            )
        capture = first / library["pcap_name"]
        native = run_json([tool, str(capture), "--json"])
        status = compare_detect(name, "libpcap", native, committed)
        if status:
            return status
        status = check_detected_extension(name, document, native)
        if status:
            return status
        memory = run_json([tool, str(capture), "--memory", "--json"])
        status = compare_detect(name, "memory", memory, committed)
        if status:
            return status
        status = check_detected_extension(name, document, memory)
        if status:
            return status
        if wasm_js:
            wasm = run_json(["node", str(ROOT / "tests" / "wasm_detect.js"), wasm_js, str(capture)])
            status = compare_detect(name, "wasm", wasm, committed)
            if status:
                return status
            status = check_detected_extension(name, document, wasm)
            if status:
                return status
        status = check_process_metrics(name, committed["process"], capture, tool)
        if status:
            return status
    return 0


EXPECTED_KEYS = ("detect", "process", "scenario", "seed")
PROCESS_FIELDS = (
    "ssrc", "codec", "clock_rate", "packets", "lost_packets", "duplicates",
    "out_of_order", "sequence_errors", "rfc3550_jitter_ms", "network_jitter_seconds",
    "average_bitrate_kbps", "duration_seconds", "wire_lost", "residual_lost",
    "recovered", "recovered_rtx", "recovered_red", "recovered_fec", "recovered_lbrr",
    "rtx_received", "rtx", "red", "ulpfec", "flexfec", "flexfec_decoded",
    "opus_inband_fec", "width", "height",
)


def check_expected_text(name, document, library, committed_text, committed_name, gen):
    committed = json.loads(committed_text)
    if not isinstance(committed, dict):
        return fail("%s expected file %s must be a JSON object" % (name, committed_name)), None
    expected_keys = set(EXPECTED_KEYS)
    extra = set(committed) - expected_keys
    if extra:
        return fail("%s expected file has unknown keys: %s" % (name, ", ".join(sorted(extra)))), None
    missing = expected_keys - set(committed)
    if missing:
        return fail("%s expected file is missing keys: %s" % (name, ", ".join(sorted(missing)))), None
    generated = json.loads(library["expected_text"])
    if committed["scenario"] != generated["scenario"] or committed["scenario"] != document.get("name"):
        return fail(
            "%s expected scenario is %r, want %r" % (name, committed["scenario"], document.get("name"))
        ), None
    if (
        isinstance(committed["seed"], bool)
        or not isinstance(committed["seed"], int)
        or committed["seed"] != generated["seed"]
        or committed["seed"] != document.get("seed")
    ):
        return fail(
            "%s expected seed is %r, want %r" % (name, committed["seed"], document.get("seed"))
        ), None
    if committed["detect"] != generated["detect"]:
        return fail(
            "%s regenerated detect metrics differ from %s; "
            "run generate_scenario.py --update to refresh them" % (name, committed_name)
        ), None
    process_rows = committed["process"]
    if not isinstance(process_rows, list) or not process_rows:
        return fail("%s is missing committed process metrics" % name), None
    process_keys = set(PROCESS_FIELDS)
    for index, row in enumerate(process_rows):
        if not isinstance(row, dict):
            return fail("%s process stream %s must be a JSON object" % (name, index)), None
        row_extra = set(row) - process_keys
        if row_extra:
            return fail(
                "%s process stream %s has unknown keys: %s" % (name, index, ", ".join(sorted(row_extra)))
            ), None
        row_missing = process_keys - set(row)
        if row_missing:
            return fail(
                "%s process stream %s is missing %s" % (name, index, ", ".join(sorted(row_missing)))
            ), None
    canonical = dict(library["expected"])
    canonical["process"] = process_rows
    if committed_text != gen.dump_expected(canonical):
        return fail(
            "%s expected file %s is not in canonical six-decimal format; "
            "run generate_scenario.py --update to refresh it" % (name, committed_name)
        ), None
    return 0, committed


def check_update_format():
    """generate_scenario.py --update keeps process metrics in canonical six-decimal format."""
    scenario_src = SCENARIOS / "pcmu_clean.json"
    expected_src = SCENARIOS / "pcmu-clean.expected.json"
    want_text = expected_src.read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scenario_copy = root / scenario_src.name
        expected_copy = root / expected_src.name
        out_dir = root / "out"
        scenario_copy.write_text(scenario_src.read_text(encoding="utf-8"), encoding="utf-8")
        drifted = json.dumps(json.loads(want_text), indent=2, sort_keys=True) + "\n"
        expected_copy.write_text(drifted, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(GENERATOR), str(scenario_copy), "--out", str(out_dir), "--update"],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail("generate_scenario.py --update failed: %s" % (result.stderr or result.stdout))
        if expected_copy.read_text(encoding="utf-8") != want_text:
            return fail("generate_scenario.py --update did not preserve canonical six-decimal format")
    return 0


def close_metric(got, want):
    if isinstance(got, float):
        if not isinstance(want, float):
            return False
        return abs(got - want) <= 1e-6
    if isinstance(want, float):
        return False
    return type(got) is type(want) and got == want


def video_size(rtp_process, capture, stream_key):
    """Last Width and Height rtp_process reports, or None when the CSV has no size."""
    code, output, text = process_capture(rtp_process, capture.read_bytes(), capture.name, stream_key)
    if code != 0:
        raise RuntimeError(output.strip() or "rtp_process failed")
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return None, None
    header = [cell.strip() for cell in lines[0].split(",")]
    if "Width" not in header or "Height" not in header:
        return None, None
    cells = [cell.strip() for cell in lines[-1].split(",")]
    width = cells[header.index("Width")]
    height = cells[header.index("Height")]
    if not width or not height:
        return None, None
    return int(width), int(height)


def process_snapshot(stream_json, rtp_process, capture, keys):
    """Compact process metrics. Media bytes, CSV text, and recovery notes stay out."""
    with tempfile.TemporaryDirectory() as tmp:
        selection = Path(tmp) / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        result = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout or "stream_json failed")
    document = json.loads(result.stdout)
    if document.get("error"):
        raise RuntimeError(document["error"])
    rows = []
    for stream in document.get("streams", []):
        mitigation = stream.get("mitigation") or {}
        key = stream.get("key") or ""
        ssrc = key.rsplit("|", 1)[-1]
        # Width and height are video CSV columns. Audio process does not need
        # a decode pass, and PCMU has no FFmpeg parser.
        width = height = None
        if stream.get("media_kind") == "video" and key:
            width, height = video_size(rtp_process, capture, key)
        rows.append({
            "ssrc": ssrc,
            "codec": stream.get("codec"),
            "clock_rate": stream.get("clock_rate"),
            "packets": stream.get("packets"),
            "lost_packets": stream.get("lost_packets"),
            "duplicates": stream.get("duplicates"),
            "out_of_order": stream.get("out_of_order"),
            "sequence_errors": stream.get("sequence_errors"),
            "rfc3550_jitter_ms": stream.get("rfc3550_jitter_ms"),
            "network_jitter_seconds": stream.get("network_jitter_seconds"),
            "average_bitrate_kbps": stream.get("average_bitrate_kbps"),
            "duration_seconds": stream.get("duration_seconds"),
            "wire_lost": mitigation.get("wire_lost"),
            "residual_lost": mitigation.get("residual_lost"),
            "recovered": mitigation.get("recovered"),
            "recovered_rtx": mitigation.get("recovered_rtx"),
            "recovered_red": mitigation.get("recovered_red"),
            "recovered_fec": mitigation.get("recovered_fec"),
            "recovered_lbrr": mitigation.get("recovered_lbrr"),
            "rtx_received": mitigation.get("rtx_received"),
            "rtx": mitigation.get("rtx"),
            "red": mitigation.get("red"),
            "ulpfec": mitigation.get("ulpfec"),
            "flexfec": mitigation.get("flexfec"),
            "flexfec_decoded": mitigation.get("flexfec_decoded"),
            "opus_inband_fec": mitigation.get("opus_inband_fec"),
            "width": width,
            "height": height,
        })
    rows.sort(key=lambda row: row["ssrc"])
    return rows


def check_process_metrics(name, expected, capture, tool):
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    if not stream_json.is_file() or not rtp_process.is_file():
        return fail("%s needs stream_json and rtp_process next to %s" % (name, tool))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    keys = list(manifest["scenarios"][name]["keys"].values())
    got = process_snapshot(stream_json, rtp_process, capture, keys)
    if len(got) != len(expected):
        return fail("%s process stream count: got %s want %s" % (name, len(got), len(expected)))
    for index, (row, want) in enumerate(zip(got, expected)):
        extra = set(want) - set(PROCESS_FIELDS)
        if extra:
            return fail("%s process stream %s has unknown keys: %s" % (name, index, ", ".join(sorted(extra))))
        for field in PROCESS_FIELDS:
            if field not in want:
                return fail("%s process stream %s is missing %s" % (name, index, field))
            if not close_metric(row.get(field), want[field]):
                return fail(
                    "%s process %s %s: got %r want %r" % (name, row.get("ssrc"), field, row.get(field), want[field])
                )
    return 0


def process_capture(rtp_process, pcap, pcap_name, stream_key):
    """Run rtp_process on one generated capture. The key is read from the manifest."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / pcap_name
        capture.write_bytes(pcap)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": stream_key}]}), encoding="utf-8")
        out = root / "out"
        result = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        csvs = [path for path in out.glob("*.csv") if path.name != "mitigation.csv"] if out.is_dir() else []
        text = "\n".join(path.read_text(encoding="utf-8") for path in csvs)
        return result.returncode, result.stderr or result.stdout, text


def check_processed_video(rtp_process, gen):
    """Locks the VP8 frame-size read and the AV1 null-buffer guard.

    Without the descriptor length, vp8_clean is reported as a nonsense size.
    Without the null guard, av1_obu crashes rtp_process.
    """
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    vp8_spec = json.loads((SCENARIOS / "vp8_clean.json").read_text(encoding="utf-8"))
    want_width = str(vp8_spec["streams"][0]["width"])
    want_height = str(vp8_spec["streams"][0]["height"])
    vp8 = gen.generate(SCENARIOS / "vp8_clean.json")
    code, output, text = process_capture(
        rtp_process, vp8["pcap"], vp8["pcap_name"], manifest["scenarios"]["vp8_clean"]["keys"]["video"],
    )
    if code != 0:
        return fail("vp8_clean rtp_process failed: %s" % output.strip())
    lines = text.splitlines()
    if len(lines) < 2:
        return fail("vp8_clean rtp_process wrote no video rows")
    header = [cell.strip() for cell in lines[0].split(",")]
    width_at = header.index("Width")
    height_at = header.index("Height")
    for line in lines[1:]:
        cells = [cell.strip() for cell in line.split(",")]
        if cells[width_at] != want_width or cells[height_at] != want_height:
            return fail(
                "vp8_clean frame size is %s x %s, want %s x %s"
                % (cells[width_at], cells[height_at], want_width, want_height)
            )
    av1 = gen.generate(SCENARIOS / "av1_obu.json")
    code, output, text = process_capture(
        rtp_process, av1["pcap"], av1["pcap_name"], manifest["scenarios"]["av1_obu"]["keys"]["video"],
    )
    if code != 0:
        return fail("av1_obu rtp_process failed: %s" % output.strip())
    if len(text.splitlines()) < 2:
        return fail("av1_obu rtp_process wrote no video rows")
    return 0


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: check_scenarios.py <rtp_detect> [rtp_detect.js]", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    wasm_js = sys.argv[2] if len(sys.argv) == 3 else ""
    writer = load(WRITER, "scenario_writer")
    gen = load(GENERATOR, "generate_scenario")
    hygiene = load(HYGIENE, "check_pcap_hygiene")
    status = writer_checks(writer)
    if status:
        return status
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    registered = manifest.get("scenarios")
    if not isinstance(registered, dict) or not registered:
        return fail("tests/data/synthetic_call.json has no scenarios")
    on_disk = {
        path.stem: path
        for path in SCENARIOS.glob("*.json")
        if not path.name.endswith(".expected.json")
    }
    if set(on_disk) != set(registered):
        return fail("scenario files %s do not match the manifest %s" % (sorted(on_disk), sorted(registered)))
    for name in sorted(registered):
        try:
            status = check_scenario(gen, hygiene, tool, wasm_js, name, on_disk[name])
        except (RuntimeError, OSError, ValueError, json.JSONDecodeError) as error:
            return fail("%s: %s" % (name, error))
        if status:
            return status
    status = check_update_format()
    if status:
        return status
    process = Path(tool).with_name("rtp_process")
    if not process.is_file():
        return fail("%s is required next to %s for the VP8 size and AV1 process checks" % (process, tool))
    try:
        status = check_processed_video(process, gen)
    except (RuntimeError, OSError, ValueError, json.JSONDecodeError) as error:
        return fail("video process checks: %s" % error)
    if status:
        return status
    if wasm_js:
        print("scenario wasm detect matches")
    print("scenarios ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
