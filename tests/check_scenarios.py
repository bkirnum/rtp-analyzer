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

import ast
import base64
import contextlib
import importlib.util
import io
import json
import math
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pcap_helpers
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
            if (field in got) != (field in row):
                return fail("%s %s presence: got %r want %r" % (label, field, field in got, field in row))
            if field in row and got.get(field) != row[field]:
                return fail("%s %s: got %r want %r" % (label, field, got.get(field), row[field]))
        for field in ("media_bitrate_bps", "probe_bitrate_bps"):
            if (field in got) != (field in row):
                return fail("%s %s presence: got %r want %r" % (label, field, field in got, field in row))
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
    found = []
    for _sec, _usec, frame in pcap_helpers.iter_classic_pcap_frames(blob):
        _udp, payload = pcap_helpers.ipv4_udp_payload(frame)
        if payload is None:
            continue
        if len(payload) >= 28 and payload[0] == 0x80 and payload[1] == 200:
            rtp_ts, count, octets = struct.unpack_from(">III", payload, 16)
            found.append((rtp_ts, count, octets))
    return found


def iter_rtp(blob, payload_types):
    """RTP packets whose payload type is one this scenario sends. RTCP is not."""
    found = []
    for sec, usec, frame in pcap_helpers.iter_classic_pcap_frames(blob):
        udp, payload = pcap_helpers.ipv4_udp_payload(frame)
        if payload is None:
            continue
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
            status = check_dtmf(name, segment, rtp, stream)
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


def check_dtmf(name, segment, rtp, stream):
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
        event_clock = 8000
        for fmt in stream.get("formats", []):
            if fmt.get("payload_type") == segment["payload_type"]:
                event_clock = fmt["clock_rate"]
        advance = final * stream["clock_rate"] // event_clock
        if resumed["timestamp"] != (events[0]["timestamp"] + advance) & 0xFFFFFFFF:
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
        if layer["kind"] not in ("truncated", "mtap16", "mtap16_pair", "mtap24") and any(item is None for item in parsed):
            return fail("%s H.264 payload is truncated" % name)
        if layer["kind"] == "truncated":
            payload = group[0]["payload"] if group else b""
            if len(group) != 1 or payload != b"\x7c":
                return fail("%s truncated NAL is not a one-byte FU-A indicator" % name)
        elif layer["kind"] in ("mtap16", "mtap16_pair", "mtap24"):
            payload = group[0]["payload"] if group else b""
            if layer["kind"] == "mtap16":
                want = b"\x1a\x00\x00\x00\x03\x00\x00\x00\x67\x42\x00"
            elif layer["kind"] == "mtap16_pair":
                want = b"\x1a\x00\x00\x00\x03\x00\x00\x00\x67\x42\x00\x00\x03\x00\x00\x00\x68\x01\x02"
            else:
                want = b"\x1b\x00\x00\x00\x03\x00\x00\x00\x00\x67\x42\x00"
            if len(group) != 1 or payload != want:
                return fail("%s %s packet is not the aggregated NAL" % (name, layer["kind"]))
        elif layer["kind"] == "single":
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
    found = []
    for sec, usec, frame in pcap_helpers.iter_classic_pcap_frames(blob):
        udp, payload = pcap_helpers.ipv4_udp_payload(frame)
        if payload is None:
            continue
        if len(payload) < 12 or (payload[0] & 0xC0) != 0x80 or payload[1] != 206 or (payload[0] & 0x1F) != 1:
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
    pad_bytes = 0
    if magic == 0xBEDE:
        offset = 0
        while offset < len(body):
            if body[offset] == 0:
                pad_bytes += 1
                offset += 1
                continue
            eid = body[offset] >> 4
            if eid == 15:
                break
            length = (body[offset] & 0x0F) + 1
            offset += 1
            if offset + length > len(body):
                return None
            found.append((eid, body[offset:offset + length]))
            offset += length
        return "one-byte", found, pad_bytes
    if (magic & 0xFFF0) == 0x1000:
        offset = 0
        while offset < len(body):
            if body[offset] == 0:
                pad_bytes += 1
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
        return "two-byte", found, pad_bytes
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


def stream_ssrcs(stream, initial_ssrc):
    ssrcs = {initial_ssrc}
    spec = stream.get("impairment") or {}
    if "ssrc_change" in spec:
        ssrcs.add(spec["ssrc_change"]["ssrc"])
    return ssrcs


def is_probe_packet(packet):
    body = packet["payload"]
    return bool(packet["p_bit"] and body and body[-1] == len(body))


def parse_sdp_media_sections(sdp):
    """Split an SDP blob into its m= media sections and their a= attributes."""
    text = sdp.decode("ascii", errors="replace")
    sections = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("m="):
            parts = line[2:].split()
            if len(parts) < 4:
                continue
            try:
                port = int(parts[1])
            except ValueError:
                continue
            current = {
                "media": parts[0],
                "port": port,
                "proto": parts[2],
                "formats": parts[3:],
                "attrs": [],
            }
            sections.append(current)
        elif current is not None and line.startswith("a="):
            current["attrs"].append(line[2:])
    return sections


def sdp_section_for_stream(sections, item):
    stream = item["stream"]
    pt = str(stream["payload_type"])
    for section in sections:
        if (
            section["media"] == stream["media"]
            and section["port"] == item["dst_port"]
            and pt in section["formats"]
        ):
            return section
    return None


def check_rtx_sdp(name, sdp, rtx_item, primary_item):
    """Verify rtpmap, apt=, and a=ssrc-group:FID belong to this RTX stream's m= section."""
    rtx_stream = rtx_item["stream"]
    primary_stream = primary_item["stream"]
    rtx_pt = rtx_stream["payload_type"]
    primary_pt = primary_stream["payload_type"]
    sections = parse_sdp_media_sections(sdp)
    section = sdp_section_for_stream(sections, rtx_item)
    if section is None:
        return fail(
            "%s SDP is missing m=%s %d section for RTX payload type %d"
            % (name, rtx_stream["media"], rtx_item["dst_port"], rtx_pt)
        )
    if str(primary_pt) not in section["formats"]:
        return fail(
            "%s RTX m-section does not offer associated primary payload type %d"
            % (name, primary_pt)
        )
    rtpmap_prefix = "rtpmap:%d " % rtx_pt
    has_rtpmap = any(
        attr.startswith(rtpmap_prefix)
        and attr[len(rtpmap_prefix):].lower().startswith("rtx/")
        for attr in section["attrs"]
    )
    if not has_rtpmap:
        return fail("%s RTX m-section is missing a=rtpmap:%d rtx/..." % (name, rtx_pt))
    fmtp_prefix = "fmtp:%d " % rtx_pt
    want_apt = "apt=%d" % primary_pt
    has_apt = False
    for attr in section["attrs"]:
        if not attr.startswith(fmtp_prefix):
            continue
        params = attr[len(fmtp_prefix):]
        tokens = [tok.strip() for part in params.split(";") for tok in part.split()]
        if want_apt in tokens:
            has_apt = True
            break
    if not has_apt:
        return fail("%s RTX m-section is missing a=fmtp:%d %s" % (name, rtx_pt, want_apt))
    want_fid = ["FID", str(primary_item["ssrc"]), str(rtx_item["ssrc"])]
    has_fid = any(
        attr.startswith("ssrc-group:") and attr[len("ssrc-group:"):].split() == want_fid
        for attr in section["attrs"]
    )
    if not has_fid:
        return fail(
            "%s RTX m-section is missing a=ssrc-group:FID %d %d"
            % (name, primary_item["ssrc"], rtx_item["ssrc"])
        )
    return 0


def check_padding(name, scenario, media, sdp):
    """The P bit, the count byte, and sequence invariants with any stacked impairment."""
    padded = [stream for stream in scenario["streams"] if stream.get("padding")]
    if not padded:
        return 0
    bound = {item["stream"]["key"]: item for item in manifest_streams(name, scenario)}
    for stream in padded:
        spec = stream["padding"]
        impairment = stream.get("impairment") or {}
        ssrcs = stream_ssrcs(stream, bound[stream["key"]]["ssrc"])
        rows = [packet for packet in media if packet["ssrc"] in ssrcs]
        if not rows:
            return fail("%s padding stream has no packets" % name)
        origin = (
            (65536 - impairment["seq_wrap"]["lead"]) & 0xFFFF
            if "seq_wrap" in impairment
            else stream["seq_start"]
        )
        kind = spec["kind"]
        stride = 2 if kind == "probe" else 1
        expected_count = stream["packets"] * stride
        seqs = [packet["seq"] for packet in rows]
        has_loss_or_dup = bool(stream.get("drop")) or any(
            key in impairment for key in ("random_loss", "gilbert_elliott", "duplicate")
        )
        if not has_loss_or_dup:
            expected_seqs = [(origin + index) & 0xFFFF for index in range(expected_count)]
            if "reorder" in impairment:
                if sorted(seqs) != sorted(expected_seqs):
                    return fail("%s padding broke the sequence set" % name)
            elif seqs != expected_seqs:
                return fail("%s padding broke the sequence" % name)
        if kind == "probe":
            media_rows = [packet for packet in rows if not packet["p_bit"]]
            probe_rows = [packet for packet in rows if packet["p_bit"]]
            if not media_rows or len(media_rows) != len(probe_rows):
                return fail("%s does not insert one padding-only probe per media packet" % name)
            probe_by_seq = {}
            for probe_pkt in probe_rows:
                if not is_probe_packet(probe_pkt):
                    return fail("%s does not insert one padding-only probe per media packet" % name)
                if probe_pkt["seq"] in probe_by_seq:
                    return fail("%s has duplicate probe sequence %s" % (name, probe_pkt["seq"]))
                probe_by_seq[probe_pkt["seq"]] = probe_pkt
            seen_media_seqs = set()
            for media_pkt in media_rows:
                if media_pkt["seq"] in seen_media_seqs:
                    return fail("%s has duplicate media sequence %s" % (name, media_pkt["seq"]))
                seen_media_seqs.add(media_pkt["seq"])
                probe_pkt = probe_by_seq.get((media_pkt["seq"] + 1) & 0xFFFF)
                if probe_pkt is None:
                    return fail("%s probe sequence does not follow its media packet" % name)
                if probe_pkt["timestamp"] != media_pkt["timestamp"] or probe_pkt["ssrc"] != media_pkt["ssrc"]:
                    return fail("%s probe does not share timestamp and SSRC with its media packet" % name)
        elif kind == "only":
            if any(not is_probe_packet(packet) for packet in rows):
                return fail("%s probe packet is not padding-only" % name)
            associate = stream.get("associate")
            if not associate or associate not in bound:
                return fail("%s RTX probe stream is missing associated primary stream" % name)
            status = check_rtx_sdp(name, sdp, bound[stream["key"]], bound[associate])
            if status:
                return status
        elif kind == "trailer":
            count = spec["bytes"]
            for packet in rows:
                body = packet["payload"]
                if not packet["p_bit"] or not body or body[-1] != count or count >= len(body):
                    return fail("%s trailer padding count is not inside the payload" % name)
        elif kind == "malformed":
            saw_zero = False
            saw_oversized = False
            for packet in rows:
                body = packet["payload"]
                if not packet["p_bit"] or not body:
                    return fail("%s malformed padding packet is missing P bit or payload" % name)
                pad_count = body[-1]
                if pad_count == 0:
                    saw_zero = True
                elif pad_count > len(body):
                    saw_oversized = True
                else:
                    return fail(
                        "%s malformed scenario contains a valid padded packet (seq %s, count %s, len %s)"
                        % (name, packet["seq"], pad_count, len(body))
                    )
            if not saw_zero or not saw_oversized:
                return fail("%s is missing a zero padding count or an oversized count" % name)
        else:
            return fail("%s padding kind is not checked" % name)
        if stream.get("drop"):
            media_rows = [packet for packet in rows if not packet["p_bit"]] if kind == "probe" else rows
            present = {packet["seq"] for packet in media_rows}
            missing = [
                index for index in range(stream["packets"])
                if ((origin + stride * index) & 0xFFFF) not in present
            ]
            if missing != sorted(stream["drop"]):
                return fail("%s padded drop indexes %s, want %s" % (name, missing, sorted(stream["drop"])))
    return 0


def dropped_indexes(gen, stream):
    spec = stream.get("impairment") or {}
    count = stream["packets"]
    dropped = None
    if "random_loss" in spec:
        loss = spec["random_loss"]
        dropped = set(gen.random_loss_indexes(count, loss["seed"], loss["probability_ppm"]))
    if "gilbert_elliott" in spec:
        loss = spec["gilbert_elliott"]
        burst = gen.gilbert_elliott_indexes(
            count, loss["seed"], loss["p_ppm"], loss["r_ppm"], loss["good_loss_ppm"], loss["bad_loss_ppm"],
        )
        dropped = set(burst) if dropped is None else (dropped | set(burst))
    if dropped is None:
        return None
    return sorted(dropped)


def check_impairments(name, scenario, media, sdp, gen):
    """The capture has to show the transform, not only the detect model of it."""
    bound = {item["stream"]["key"]: item for item in manifest_streams(name, scenario)}
    for stream in scenario["streams"]:
        spec = stream.get("impairment")
        if not spec:
            continue
        ssrc = bound[stream["key"]]["ssrc"]
        ssrcs = stream_ssrcs(stream, ssrc)
        rows = [packet for packet in media if packet["ssrc"] in ssrcs and packet["pt"] == stream["payload_type"]]
        status = check_one_impairment(name, stream, rows, ssrc, gen)
        if status:
            return status
    for repair in scenario["streams"]:
        if not repair.get("from_mitigation"):
            continue
        primary = next(stream for stream in scenario["streams"] if stream["key"] == repair["associate"])
        status = check_one_mitigation(name, primary, repair, media, sdp, gen, bound=bound)
        if status:
            return status
    return 0


def check_one_impairment(name, stream, rows, ssrc, gen):
    spec = stream["impairment"]
    probe_stride = gen.sequence_stride(stream)
    count = stream["packets"]
    if probe_stride * count > 65536:
        return fail("%s impairment check needs unique 16-bit sequences" % name)
    step = stream["timestamp_step"]
    origin = gen.sequence_origin(stream)
    media_rows = [packet for packet in rows if not packet["p_bit"]] if probe_stride == 2 else rows

    def expected_seq(index):
        return (origin + probe_stride * index) & 0xFFFF

    def expected_ts(index):
        if "clock_drift" in spec:
            ppm = spec["clock_drift"]["ppm"]
            ts = (index * step * (1_000_000 + ppm) // 1_000_000) & 0xFFFFFFFF
        else:
            ts = (index * step) & 0xFFFFFFFF
        if "timestamp_jump" in spec and index >= spec["timestamp_jump"]["at_index"]:
            ts = (ts + spec["timestamp_jump"]["delta"]) & 0xFFFFFFFF
        return ts

    def expected_ssrc(index):
        if "ssrc_change" in spec and index >= spec["ssrc_change"]["at_index"]:
            return spec["ssrc_change"]["ssrc"]
        return ssrc

    seq_to_index = {expected_seq(index): index for index in range(count)}
    burst = None
    dropped_set = set()
    if "random_loss" in spec:
        loss = spec["random_loss"]
        dropped_set.update(gen.random_loss_indexes(count, loss["seed"], loss["probability_ppm"]))
    if "gilbert_elliott" in spec:
        loss = spec["gilbert_elliott"]
        burst = gen.gilbert_elliott_indexes(
            count, loss["seed"], loss["p_ppm"], loss["r_ppm"], loss["good_loss_ppm"], loss["bad_loss_ppm"],
        )
        dropped_set.update(burst)
    dropped = sorted(dropped_set) if ("random_loss" in spec or "gilbert_elliott" in spec) else None
    dup_set = set(spec["duplicate"]["indexes"]) if "duplicate" in spec else set()
    delivered_indexes = []
    for index in range(count):
        if index in dropped_set:
            continue
        delivered_indexes.append(index)
        if index in dup_set:
            delivered_indexes.append(index)
    want_seqs = [expected_seq(index) for index in delivered_indexes]
    got_seqs = [packet["seq"] for packet in media_rows]

    if dropped is not None:
        if not dropped or len(dropped) >= count:
            return fail("%s loss dropped none or all of the packets" % name)
        if burst is not None:
            if not any(b == a + 1 for a, b in zip(burst, burst[1:])):
                return fail("%s Gilbert-Elliott loss has no consecutive burst" % name)
        present = set(got_seqs)
        missing = [index for index in range(count) if expected_seq(index) not in present]
        if missing != dropped:
            return fail("%s dropped indexes %s, want %s" % (name, missing, dropped))
        for packet in media_rows:
            index = seq_to_index.get(packet["seq"])
            if index is None or packet["timestamp"] != expected_ts(index):
                return fail("%s loss changed a media timestamp" % name)
    if "jitter" in spec:
        if "reorder" not in spec and got_seqs != want_seqs:
            return fail("%s jitter changed the sequence" % name)
        all_deltas = [rows[index]["ts_us"] - rows[index - 1]["ts_us"] for index in range(1, len(rows))]
        media_deltas = [media_rows[index]["ts_us"] - media_rows[index - 1]["ts_us"] for index in range(1, len(media_rows))]
        bad_delta = any(delta < 0 for delta in all_deltas) if "duplicate" in spec else any(delta <= 0 for delta in all_deltas)
        if bad_delta or len(set(media_deltas)) < 2:
            return fail("%s jitter did not move arrivals while keeping order" % name)
    if "reorder" in spec:
        backward = sum(1 for left, right in zip(got_seqs, got_seqs[1:]) if (right - left) & 0xFFFF >= 0x8000)
        min_backward = 3 if len(spec["reorder"]["pairs"]) >= 3 else 1
        if sorted(got_seqs) != sorted(want_seqs) or got_seqs == want_seqs or backward < min_backward:
            return fail("%s reorder is not a permutation with %d backward steps" % (name, min_backward))
    if "duplicate" in spec:
        wanted = sorted(expected_seq(index) for index in spec["duplicate"]["indexes"])
        found = sorted(seq for seq in set(got_seqs) if got_seqs.count(seq) > 1)
        if found != wanted:
            return fail("%s duplicated sequences %s, want %s" % (name, found, wanted))
    if "clock_drift" in spec:
        if ("reorder" not in spec and got_seqs != want_seqs) or sorted(got_seqs) != sorted(want_seqs):
            return fail("%s clock drift changed the sequence" % name)
        for packet in media_rows:
            index = seq_to_index.get(packet["seq"])
            if index is None or packet["timestamp"] != expected_ts(index):
                return fail("%s clock drift timestamp does not follow the ppm" % name)
    if "seq_wrap" in spec:
        if ("reorder" not in spec and got_seqs != want_seqs) or sorted(got_seqs) != sorted(want_seqs):
            return fail("%s sequence wrap did not start just below 65536" % name)
        for packet in media_rows:
            index = seq_to_index.get(packet["seq"])
            if index is None or packet["timestamp"] != expected_ts(index):
                return fail("%s sequence wrap did not start just below 65536" % name)
        all_seqs = {packet["seq"] for packet in rows}
        expected_all_seqs = set()
        for index in delivered_indexes:
            base = expected_seq(index)
            expected_all_seqs.add(base)
            if probe_stride == 2:
                expected_all_seqs.add((base + 1) & 0xFFFF)
        if not any(seq >= origin for seq in all_seqs) or not any(seq < origin for seq in all_seqs):
            return fail("%s sequence did not pass 65535" % name)
        for boundary in (65535, 0):
            if boundary in expected_all_seqs and boundary not in all_seqs:
                return fail("%s sequence did not pass 65535" % name)
    if "timestamp_jump" in spec:
        if ("reorder" not in spec and got_seqs != want_seqs) or sorted(got_seqs) != sorted(want_seqs):
            return fail("%s timestamp jump changed the sequence" % name)
        for packet in media_rows:
            index = seq_to_index.get(packet["seq"])
            if index is None or packet["timestamp"] != expected_ts(index):
                return fail("%s timestamp jump is not one forward step" % name)
    if "ssrc_change" in spec:
        at = spec["ssrc_change"]["at_index"]
        new = spec["ssrc_change"]["ssrc"]
        for packet in media_rows:
            index = seq_to_index.get(packet["seq"])
            if index is None or packet["ssrc"] != expected_ssrc(index):
                return fail("%s SSRC change did not switch at packet %s" % (name, at))
        seen_ssrcs = {packet["ssrc"] for packet in media_rows}
        if ssrc not in seen_ssrcs or new not in seen_ssrcs:
            return fail("%s SSRC change did not switch at packet %s" % (name, at))
    return 0


def check_one_mitigation(name, primary, repair, media, sdp, gen, bound=None):
    dropped = dropped_indexes(gen, primary)
    if not dropped:
        return fail("%s mitigation has no lost packets to repair" % name)
    origin = gen.sequence_origin(primary)
    seqs = [(origin + index) & 0xFFFF for index in dropped]
    rows = [packet for packet in media if packet["pt"] == repair["payload_type"]]
    if len(rows) != len(seqs):
        return fail("%s repair packet count is %s, want %s" % (name, len(rows), len(seqs)))
    kind = repair.get("payload")
    if kind == "rtx":
        osn = [struct.unpack_from(">H", packet["payload"], 0)[0] for packet in rows]
        if osn != seqs:
            return fail("%s RTX does not retransmit the lost sequences" % name)
        if bound is None:
            bound = {
                item["stream"]["key"]: item
                for item in manifest_streams(name, {"streams": [primary, repair]})
            }
        status = check_rtx_sdp(name, sdp, bound[repair["key"]], bound[primary["key"]])
        if status:
            return status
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


def check_packaging(name, scenario, media, sdp, pcap, gen):
    streams = scenario["streams"]
    bound_items = manifest_streams(name, scenario)
    bound_by_ssrc = {item["ssrc"]: item["stream"] for item in bound_items}
    bound_by_key = {item["stream"]["key"]: item for item in bound_items}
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
        sections = parse_sdp_media_sections(sdp)
        for item in bound_items:
            if not item["stream"].get("extension"):
                continue
            section = sdp_section_for_stream(sections, item)
            if section is None:
                return fail(
                    "%s SDP is missing m=%s %d section for extension stream %s"
                    % (name, item["stream"]["media"], item["dst_port"], item["stream"]["key"])
                )
            for ext_id, uri in gen.EXTMAP:
                if ("extmap:%d %s" % (ext_id, uri)) not in section["attrs"]:
                    return fail("%s SDP is missing extmap %d" % (name, ext_id))
        declared = {stream.get("extension") for stream in streams if stream.get("extension")}
        by_ssrc = {}
        for packet in media:
            by_ssrc.setdefault(packet["ssrc"], []).append(packet)
        saw = set()
        for ssrc, rows in by_ssrc.items():
            stream = bound_by_ssrc[ssrc]
            if not stream.get("extension"):
                continue
            previous_twcc = 0
            for index, packet in enumerate(rows):
                parsed = extension_ids(packet.get("extension", b""))
                if parsed is None:
                    return fail("%s RTP packet is missing a header extension" % name)
                profile, elements, pad_bytes = parsed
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
                    if (4, rid) not in elements:
                        return fail("%s rid extension does not match" % name)
                if profile == "two-byte" and pad_bytes < 1:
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
        primary = next(stream for stream in streams if stream.get("payload") == "opus")
        status = check_rtx_sdp(name, sdp, bound_by_key[by_payload["rtx"]["key"]], bound_by_key[primary["key"]])
        if status:
            return status
        if b" red/" not in sdp or b"flexfec-03/" not in sdp:
            return fail("%s SDP does not name RED and FlexFEC" % name)
        if b"a=ssrc-group:FEC-FR " not in sdp or b"repair-window=" not in sdp:
            return fail("%s SDP does not associate FlexFEC with the primary" % name)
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
    found = []
    for _sec, _usec, frame in pcap_helpers.iter_classic_pcap_frames(blob):
        udp, payload = pcap_helpers.ipv4_udp_payload(frame)
        if payload is None:
            continue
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
            widths.append(stream["width"])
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
    )


def check_scenario(gen, hygiene, tool, wasm_js, name, scenario_path):
    document = json.loads(scenario_path.read_text(encoding="utf-8"))
    if document.get("name") != name:
        return fail("%s name field is %r" % (scenario_path.name, document.get("name")))
    library = gen.generate(scenario_path)
    again = gen.generate(scenario_path)
    if library["pcap"] != again["pcap"] or library["sdp"] != again["sdp"]:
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
        if files_of(first, library) != (library["pcap"], library["sdp"]):
            return fail("%s CLI output differs from the library" % name)
        shifted = subprocess.run(
            [sys.executable, str(GENERATOR), str(scenario_path), "--out", str(other), "--seed", str(document["seed"] + 1)],
            check=False, capture_output=True, text=True,
        )
        if shifted.returncode != 0:
            return fail(shifted.stderr or shifted.stdout or "generator failed")
        other_pcap, other_sdp = files_of(other, library)
        if other_pcap == library["pcap"] or other_sdp == library["sdp"]:
            return fail("%s seed did not change the capture" % name)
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
        status = check_packaging(name, document, media, library["sdp"], library["pcap"], gen)
        if status:
            return status
        committed_path = SCENARIOS / library["expected_name"]
        if not committed_path.is_file():
            return fail("missing committed expected file %s" % committed_path.name)
        committed_text = committed_path.read_text(encoding="utf-8")
        status, committed = check_expected_text(
            name, document, committed_text, committed_path.name, gen,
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
        other_native = run_json([tool, str(other / library["pcap_name"]), "--json"])
        status = compare_detect(name, "seed+1", other_native, committed)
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
        status = check_rtcp_outputs(name, capture, tool, wasm_js)
        if status:
            return status
        status = check_quality_outputs(name, capture, tool, wasm_js)
        if status:
            return status
        status = check_dtmf_audio(name, document, capture, tool)
        if status:
            return status
        if name == "g711_dtmf":
            status = check_dtmf_regressions(capture, tool)
            if status:
                return status
        if name == "opus_dtmf_lead":
            status = check_opus_dtmf_only(capture, tool)
            if status:
                return status
        if name == "vp8_simulcast":
            status = check_simulcast_csv(name, capture, tool, committed)
            if status:
                return status
    return 0


EXPECTED_KEYS = ("detect", "process", "scenario", "seed")
DETECT_KEYS = (
    "candidates", "dtls_packets", "error", "packets_read",
    "rtcp_packets", "rtp_packets", "sip_packets", "stun_packets",
)
DETECT_CANDIDATE_KEYS = (
    "clock_rate", "codec", "codec_source", "dst_ip", "dst_port",
    "duration_seconds", "encoding_parameters", "first_timestamp", "flags",
    "jitter_seconds", "kind", "last_timestamp", "packet_count",
    "packets_lost_estimate", "payload_types", "rtcp_packets",
    "selected_by_default", "seq_first", "seq_last", "sequence_gaps",
    "src_ip", "src_port", "ssrc", "suspicious", "transport",
)
DETECT_PADDING_KEYS = (
    "media_bitrate_bps", "media_bytes", "padding_bytes",
    "probe_bitrate_bps", "probe_bytes",
)
PAYLOAD_TYPE_KEYS = ("codec", "codec_source", "packets", "pt")
PROCESS_FIELDS = (
    "ssrc", "codec", "clock_rate", "packets", "lost_packets", "duplicates",
    "out_of_order", "sequence_errors", "rfc3550_jitter_ms", "network_jitter_seconds",
    "average_bitrate_kbps", "duration_seconds", "wire_lost", "residual_lost",
    "recovered", "recovered_rtx", "recovered_red", "recovered_fec", "recovered_lbrr",
    "rtx_received", "rtx", "red", "ulpfec", "flexfec", "flexfec_decoded",
    "opus_inband_fec", "width", "height",
    "rtcp_packets", "rtcp_sender_reports", "rtcp_receiver_reports",
    "rtcp_pli", "rtcp_fir", "rtcp_nack", "rtcp_rtt_count", "rtcp_have_rtt",
    "rtcp_rtt_last_seconds", "rtcp_have_receiver_report", "rtcp_fraction_lost",
    "rtcp_cumulative_lost", "rtcp_reported_jitter", "rtcp_reported_jitter_ms",
    "quality_available", "quality_r_factor", "quality_mos", "quality_rtt_source",
    "quality_loss_source", "quality_ppl_percent", "quality_burst_r",
)


def check_detect_schema(name, detect):
    if not isinstance(detect, dict):
        return fail("%s expected detect block must be a JSON object" % name)
    detect_keys = set(DETECT_KEYS)
    extra = set(detect) - detect_keys
    if extra:
        return fail("%s expected detect block has unknown keys: %s" % (name, ", ".join(sorted(extra))))
    missing = detect_keys - set(detect)
    if missing:
        return fail("%s expected detect block is missing keys: %s" % (name, ", ".join(sorted(missing))))
    candidates = detect["candidates"]
    if not isinstance(candidates, list) or not candidates:
        return fail("%s expected detect block is missing candidates" % name)
    base_keys = set(DETECT_CANDIDATE_KEYS)
    pad_keys = set(DETECT_PADDING_KEYS)
    pt_keys = set(PAYLOAD_TYPE_KEYS)
    for index, row in enumerate(candidates):
        if not isinstance(row, dict):
            return fail("%s detect candidate %s must be a JSON object" % (name, index))
        row_keys = set(row)
        row_extra = row_keys - (base_keys | pad_keys)
        if row_extra:
            return fail(
                "%s detect candidate %s has unknown keys: %s" % (name, index, ", ".join(sorted(row_extra)))
            )
        row_missing = base_keys - row_keys
        if row_missing:
            return fail(
                "%s detect candidate %s is missing %s" % (name, index, ", ".join(sorted(row_missing)))
            )
        present_pad = row_keys & pad_keys
        if present_pad and present_pad != pad_keys:
            return fail(
                "%s detect candidate %s has partial padding keys: missing %s"
                % (name, index, ", ".join(sorted(pad_keys - present_pad)))
            )
        flags = row["flags"]
        if not isinstance(flags, list) or any(not isinstance(item, str) for item in flags):
            return fail("%s detect candidate %s flags must be a list of names" % (name, index))
        pts = row["payload_types"]
        if not isinstance(pts, list) or not pts:
            return fail("%s detect candidate %s payload_types must be a non-empty list" % (name, index))
        for pt_index, pt in enumerate(pts):
            if not isinstance(pt, dict) or set(pt) != pt_keys:
                return fail("%s detect candidate %s payload_types[%s] schema mismatch" % (name, index, pt_index))
    return 0


def check_expected_text(name, document, committed_text, committed_name, gen):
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
    if committed["scenario"] != document.get("name"):
        return fail(
            "%s expected scenario is %r, want %r" % (name, committed["scenario"], document.get("name"))
        ), None
    if (
        isinstance(committed["seed"], bool)
        or not isinstance(committed["seed"], int)
        or committed["seed"] != document.get("seed")
    ):
        return fail(
            "%s expected seed is %r, want %r" % (name, committed["seed"], document.get("seed"))
        ), None
    status = check_detect_schema(name, committed["detect"])
    if status:
        return status, None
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
    if committed_text != gen.dump_expected(committed):
        return fail(
            "%s expected file %s is not in canonical six-decimal format; "
            "run generate_scenario.py --update to refresh it" % (name, committed_name)
        ), None
    return 0, committed


def check_stacked_transforms(gen, hygiene, tool, wasm_js):
    """Stacked impairments and padding either compose cleanly or fail loudly."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))["scenarios"]

    def load_base(name):
        return json.loads((SCENARIOS / ("%s.json" % name)).read_text(encoding="utf-8"))

    def run_stacked(label, scenario, extra_check=None):
        name = scenario["name"]
        entry = manifest[name]
        pcap, sdp = gen.build(scenario, entry, scenario["seed"])
        media = iter_rtp(pcap, scenario_pts(scenario))
        status = check_padding(name, scenario, media, sdp)
        if status:
            return fail("%s: padding check failed" % label)
        status = check_impairments(name, scenario, media, sdp, gen)
        if status:
            return fail("%s: impairment check failed" % label)
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / entry["path"]
            capture.write_bytes(pcap)
            problems = hygiene.check_pcap(capture)
            if problems:
                return fail("%s: %s" % (label, "\n".join(problems)))
            native = run_json([tool, str(capture), "--json"])
            expected = gen.expected_from_detect(name, scenario["seed"], native)
            expected_text = gen.dump_expected(expected)
            parsed_expected = json.loads(expected_text)
            if gen.dump_expected(parsed_expected) != expected_text:
                return fail("%s stacked expected output is not in canonical six-decimal format" % label)
            status = check_detect_schema(label, parsed_expected["detect"])
            if status:
                return status
            for row in parsed_expected["detect"]["candidates"]:
                row["key"] = "udp|%s:%s|%s:%s|%s" % (
                    row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"], row["ssrc"],
                )
            if extra_check is not None:
                status = extra_check(parsed_expected, media)
                if status:
                    return status
            memory = run_json([tool, str(capture), "--memory", "--json"])
            status = compare_detect(label, "memory", memory, parsed_expected)
            if status:
                return status
            if wasm_js:
                wasm = run_json(["node", str(ROOT / "tests" / "wasm_detect.js"), wasm_js, str(capture)])
                status = compare_detect(label, "wasm", wasm, parsed_expected)
                if status:
                    return status
        return 0

    def expect_rejected(label, scenario, snippet):
        entry = manifest[scenario["name"]]
        try:
            gen.build(scenario, entry, scenario["seed"])
        except SystemExit as error:
            message = str(error)
            if snippet not in message:
                return fail("%s rejected with %r, want %r" % (label, message, snippet))
            return 0
        return fail("%s was accepted instead of failing with %r" % (label, snippet))

    # 1. probe + seq_wrap: preserves wrap through 65535 -> 0 without loss.
    s_probe_wrap = load_base("impair_seq_wrap")
    s_probe_wrap["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}

    def check_probe_wrap(exp, _media):
        stream = s_probe_wrap["streams"][0]
        cands = exp["detect"]["candidates"]
        if len(cands) != 1:
            return fail("probe+seq_wrap candidate count is %s, want 1" % len(cands))
        cand = cands[0]
        if cand["seq_first"] != 65530 or cand["packets_lost_estimate"] != 0 or cand["sequence_gaps"] != 0:
            return fail("probe+seq_wrap corrupted sequence metrics: %r" % (cand,))
        if cand["packet_count"] != 2 * stream["packets"] or cand["jitter_seconds"] != 0.0:
            return fail("probe+seq_wrap probe exclusion or count wrong: %r" % (cand,))
        if (
            cand["media_bytes"] != stream["packets"] * stream["payload_bytes"]
            or cand["probe_bytes"] != stream["packets"] * 16
            or cand["padding_bytes"] != 0
            or cand["flags"]
        ):
            return fail("probe+seq_wrap padding split or flags wrong: %r" % (cand,))
        return 0

    status = run_stacked("probe+seq_wrap", s_probe_wrap, check_probe_wrap)
    if status:
        return status

    # 2. probe + seq_wrap + random_loss + clock_drift + timestamp_jump + jitter.
    s_probe_stack = load_base("impair_random_loss")
    s_probe_stack["streams"][0]["impairment"].update({
        "seq_wrap": {"lead": 6},
        "clock_drift": {"ppm": 5000},
        "timestamp_jump": {"at_index": 12, "delta": 9600},
        "jitter": {"seed": 2, "spread_us": 4000},
    })
    s_probe_stack["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}

    def check_probe_stack(exp, _media):
        stream = s_probe_stack["streams"][0]
        cand = exp["detect"]["candidates"][0]
        dropped = dropped_indexes(gen, stream)
        delivered = stream["packets"] - len(dropped)
        if cand["seq_first"] != 65530 or cand["packets_lost_estimate"] != 2 * len(dropped):
            return fail("probe+multi-impairment lost=%s want %s" % (cand["packets_lost_estimate"], 2 * len(dropped)))
        if (
            cand["packet_count"] != 2 * delivered
            or cand["media_bytes"] != delivered * stream["payload_bytes"]
            or cand["probe_bytes"] != delivered * 16
            or cand["padding_bytes"] != 0
            or cand["jitter_seconds"] is None
            or cand["jitter_seconds"] <= 0.0
        ):
            return fail("probe+multi-impairment padding/jitter metrics wrong: %r" % (cand,))
        return 0

    status = run_stacked("probe+multi-impairment", s_probe_stack, check_probe_stack)
    if status:
        return status

    # 3. probe + reorder + ssrc_change.
    s_probe_reorder = load_base("impair_reorder")
    s_probe_reorder["streams"][0]["impairment"]["ssrc_change"] = {"at_index": 12, "ssrc": 285278216}
    s_probe_reorder["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}

    def check_probe_reorder(exp, _media):
        stream = s_probe_reorder["streams"][0]
        cands = exp["detect"]["candidates"]
        if len(cands) != 2:
            return fail("probe+reorder+ssrc_change candidate count is %s, want 2" % len(cands))
        if sum(row["packet_count"] for row in cands) != 2 * stream["packets"]:
            return fail("probe+reorder+ssrc_change total packet_count mismatch")
        for row in cands:
            media_pkts = row["packet_count"] // 2
            if (
                row["packet_count"] % 2 != 0
                or row["media_bytes"] != media_pkts * stream["payload_bytes"]
                or row["probe_bytes"] != media_pkts * 16
                or row["padding_bytes"] != 0
            ):
                return fail("probe+reorder+ssrc_change padding split wrong: %r" % (row,))
        return 0

    status = run_stacked("probe+reorder+ssrc_change", s_probe_reorder, check_probe_reorder)
    if status:
        return status

    # 4. probe + drop: holes survive padding instead of silently renumbering.
    s_probe_drop = load_base("pad_probe")
    s_probe_drop["streams"][0]["drop"] = [2, 5]

    def check_probe_drop(exp, _media):
        stream = s_probe_drop["streams"][0]
        cand = exp["detect"]["candidates"][0]
        if cand["packet_count"] != 12 or cand["packets_lost_estimate"] != 4 or cand["sequence_gaps"] != 2:
            return fail("probe+drop corrupted loss metrics: %r" % (cand,))
        if (
            cand["jitter_seconds"] != 0.0
            or cand["media_bytes"] != 6 * stream["payload_bytes"]
            or cand["probe_bytes"] != 6 * 16
            or cand["padding_bytes"] != 0
            or cand["flags"]
        ):
            return fail("probe+drop padding or jitter exclusion wrong: %r" % (cand,))
        return 0

    status = run_stacked("probe+drop", s_probe_drop, check_probe_drop)
    if status:
        return status

    # 5. trailer + seq_wrap + gilbert_elliott + random_loss + RTX mitigation.
    s_trailer_rtx = load_base("impair_burst_rtx")
    s_trailer_rtx["streams"][0]["impairment"]["seq_wrap"] = {"lead": 6}
    s_trailer_rtx["streams"][0]["impairment"]["random_loss"] = {"seed": 2, "probability_ppm": 100000}
    s_trailer_rtx["streams"][0]["padding"] = {"kind": "trailer", "bytes": 8}

    def check_trailer_rtx(exp, _media):
        primary = s_trailer_rtx["streams"][0]
        dropped = dropped_indexes(gen, primary)
        delivered = primary["packets"] - len(dropped)
        cands = exp["detect"]["candidates"]
        if len(cands) != 2:
            return fail("trailer+seq_wrap+union_loss+rtx candidate count is %s, want 2" % len(cands))
        by_pt = {row["payload_types"][0]["pt"]: row for row in cands}
        prim = by_pt[primary["payload_type"]]
        rtx = by_pt[s_trailer_rtx["streams"][1]["payload_type"]]
        if (
            prim["seq_first"] != 65530
            or prim["packet_count"] != delivered
            or prim["packets_lost_estimate"] != len(dropped)
            or prim["media_bytes"] != delivered * primary["payload_bytes"]
            or prim["padding_bytes"] != delivered * 8
            or prim["probe_bytes"] != 0
            or prim["probe_bitrate_bps"] != 0.0
            or rtx["packet_count"] != len(dropped)
        ):
            return fail("trailer+seq_wrap+union_loss+rtx detect metrics wrong: %r" % (cands,))
        return 0

    status = run_stacked("trailer+seq_wrap+union_loss+rtx", s_trailer_rtx, check_trailer_rtx)
    if status:
        return status

    # 6. malformed + seq_wrap + duplicate + jitter.
    s_malformed_dup = load_base("impair_duplicate")
    s_malformed_dup["streams"][0]["impairment"]["seq_wrap"] = {"lead": 6}
    s_malformed_dup["streams"][0]["impairment"]["jitter"] = {"seed": 3, "spread_us": 4000}
    s_malformed_dup["streams"][0]["padding"] = {"kind": "malformed", "oversize": 200}

    def check_malformed_dup(exp, media):
        stream = s_malformed_dup["streams"][0]
        cand = exp["detect"]["candidates"][0]
        if "padding_malformed" not in cand["flags"] or not cand["suspicious"] or cand["selected_by_default"]:
            return fail("malformed+dup missing padding_malformed flag or suspicious state: %r" % (cand,))
        if (
            cand["seq_first"] != 65530
            or cand["packets_lost_estimate"] != 0
            or cand["sequence_gaps"] != 0
            or cand["probe_bytes"] != 0
            or cand["padding_bytes"] != 0
            or cand["media_bytes"] != cand["packet_count"] * (stream["payload_bytes"] + 1)
        ):
            return fail("malformed+dup padding accounting wrong: %r" % (cand,))
        by_seq = {}
        for pkt in media:
            by_seq.setdefault(pkt["seq"], []).append(pkt["payload"])
        for seq, bodies in by_seq.items():
            if len(bodies) > 1 and len(set(bodies)) != 1:
                return fail("malformed+dup gave duplicate seq %s mismatched payloads" % seq)
        return 0

    status = run_stacked("malformed+seq_wrap+dup+jitter", s_malformed_dup, check_malformed_dup)
    if status:
        return status

    # 7. only padding + seq_wrap + random_loss on RTX probes.
    s_only_wrap = load_base("pad_rtx_probe")
    s_only_wrap["streams"][1]["impairment"] = {
        "seq_wrap": {"lead": 4},
        "random_loss": {"seed": 2, "probability_ppm": 250000},
    }

    def check_only_wrap(exp, _media):
        rtx_stream = s_only_wrap["streams"][1]
        dropped = set(dropped_indexes(gen, rtx_stream))
        kept = [index for index in range(rtx_stream["packets"]) if index not in dropped]
        delivered = len(kept)
        span_lost = (kept[-1] - kept[0] + 1) - delivered
        cands = exp["detect"]["candidates"]
        if len(cands) != 2:
            return fail("only+seq_wrap+random_loss candidate count is %s, want 2" % len(cands))
        by_pt = {row["payload_types"][0]["pt"]: row for row in cands}
        rtx = by_pt[rtx_stream["payload_type"]]
        if (
            rtx["jitter_seconds"] is not None
            or rtx["packet_count"] != delivered
            or rtx["packets_lost_estimate"] != span_lost
            or rtx["media_bytes"] != 0
            or rtx["media_bitrate_bps"] != 0.0
            or rtx["padding_bytes"] != 0
            or rtx["probe_bytes"] != delivered * 16
            or rtx["probe_bitrate_bps"] <= 0.0
        ):
            return fail("only+seq_wrap+random_loss probe metrics wrong: %r" % (rtx,))
        return 0

    status = run_stacked("only+seq_wrap+random_loss", s_only_wrap, check_only_wrap)
    if status:
        return status

    # Rejected unsupported or self-contradictory combinations.
    bad_probe_dup = load_base("impair_duplicate")
    bad_probe_dup["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}
    status = expect_rejected(
        "reject probe+duplicate", bad_probe_dup, "probe padding cannot stack with duplicate impairment",
    )
    if status:
        return status

    bad_probe_jitter = load_base("impair_jitter")
    bad_probe_jitter["streams"][0]["impairment"]["jitter"]["spread_us"] = 9800
    bad_probe_jitter["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}
    status = expect_rejected(
        "reject probe+wide-jitter", bad_probe_jitter, "probe padding needs jitter.spread_us below (ptime_us - 500) / 2",
    )
    if status:
        return status

    bad_dup_jitter = load_base("impair_duplicate")
    bad_dup_jitter["streams"][0]["impairment"]["jitter"] = {"seed": 1, "spread_us": 9800}
    status = expect_rejected(
        "reject duplicate+wide-jitter", bad_dup_jitter, "duplicate and jitter need jitter.spread_us below (ptime_us - 500) / 2",
    )
    if status:
        return status

    bad_mitigation_probe = load_base("impair_burst_rtx")
    bad_mitigation_probe["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}
    status = expect_rejected(
        "reject mitigation+probe", bad_mitigation_probe, "mitigation cannot repair a primary stream with probe padding",
    )
    if status:
        return status

    bad_mitigation_only = load_base("impair_burst_rtx")
    bad_mitigation_only["streams"][0]["padding"] = {"kind": "only", "bytes": 16}
    status = expect_rejected(
        "reject mitigation+only", bad_mitigation_only, "mitigation cannot repair a primary stream with only padding",
    )
    if status:
        return status

    bad_mitigation_ssrc = load_base("impair_burst_rtx")
    bad_mitigation_ssrc["streams"][0]["impairment"]["ssrc_change"] = {"at_index": 12, "ssrc": 285278216}
    status = expect_rejected(
        "reject mitigation+ssrc_change", bad_mitigation_ssrc, "mitigation cannot repair a primary stream with ssrc_change",
    )
    if status:
        return status

    bad_malformed_parity = load_base("pad_malformed")
    bad_malformed_parity["streams"][0]["packets"] = 4
    bad_malformed_parity["streams"][0]["drop"] = [1, 3]
    status = expect_rejected(
        "reject malformed-only-zeros", bad_malformed_parity, "malformed padding needs both zero and oversized packets after loss",
    )
    if status:
        return status

    drop_only_first = {
        "seed": 1, "p_ppm": 1_000_000, "r_ppm": 0, "good_loss_ppm": 1_000_000, "bad_loss_ppm": 0,
    }
    bad_wrap_erased = load_base("impair_seq_wrap")
    bad_wrap_erased["streams"][0]["impairment"]["seq_wrap"]["lead"] = 1
    bad_wrap_erased["streams"][0]["impairment"]["gilbert_elliott"] = dict(drop_only_first)
    status = expect_rejected(
        "reject seq_wrap-erased-by-loss", bad_wrap_erased, "impairment dropped every packet on one side of seq_wrap",
    )
    if status:
        return status

    bad_probe_wrap_erased = load_base("impair_seq_wrap")
    bad_probe_wrap_erased["streams"][0]["impairment"]["seq_wrap"]["lead"] = 2
    bad_probe_wrap_erased["streams"][0]["impairment"]["gilbert_elliott"] = dict(drop_only_first)
    bad_probe_wrap_erased["streams"][0]["padding"] = {"kind": "probe", "bytes": 16}
    status = expect_rejected(
        "reject probe+seq_wrap-erased-by-loss", bad_probe_wrap_erased, "impairment dropped every packet on one side of seq_wrap",
    )
    if status:
        return status

    bad_ssrc_erased = load_base("impair_ssrc_change")
    bad_ssrc_erased["streams"][0]["impairment"]["ssrc_change"]["at_index"] = 1
    bad_ssrc_erased["streams"][0]["impairment"]["gilbert_elliott"] = dict(drop_only_first)
    status = expect_rejected(
        "reject ssrc_change-erased-by-loss", bad_ssrc_erased, "impairment dropped every packet on one side of ssrc_change",
    )
    if status:
        return status

    return 0


BANNED_DETECT_FUNCTIONS = (
    "sequence_metrics",
    "jitter_seconds",
    "padding_totals",
    "flag_names",
    "backward_timestamps",
    "uint32_delta",
    "capture_seconds",
    "candidate_for",
    "candidates_for_sent",
)
BANNED_DETECT_LITERALS = (
    "rtcp_reserved_pt",
    "few_packets",
    "seq_non_monotonic",
    "seq_erratic",
    "ts_non_monotonic",
    "padding_malformed",
    "packets_lost_estimate",
    "sequence_gaps",
    "jitter_seconds",
    "media_bitrate_bps",
    "probe_bitrate_bps",
    "selected_by_default",
    "padding_bytes",
    "probe_bytes",
    "media_bytes",
)
BANNED_DETECT_REFS = ("detect.cpp", "note_sequence", "note_jitter", "finish_rtp")


def check_generator_source_has_no_detect_duplication(source_text, label="tests/data/generate_scenario.py"):
    """Guard against re-introducing a Python re-implementation of engine/detect.cpp."""
    tree = ast.parse(source_text, filename=label)
    defined = set()
    literals = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            literals.add(node.value)
    bad_funcs = sorted(defined & set(BANNED_DETECT_FUNCTIONS))
    if bad_funcs:
        return fail(
            "%s must not duplicate engine/detect.cpp logic (found %s); "
            "derive detect metrics from rtp_detect instead" % (label, ", ".join(bad_funcs))
        )
    bad_literals = sorted(literals & set(BANNED_DETECT_LITERALS))
    if bad_literals:
        return fail(
            "%s must not hard-code detect.cpp flags or metric keys (found %s); "
            "rtp_detect is the single source of truth" % (label, ", ".join(bad_literals))
        )
    for token in BANNED_DETECT_REFS:
        if token in source_text:
            return fail(
                "%s references %s; do not mirror C++ detect logic in Python" % (label, token)
            )
    return 0


def check_no_duplicate_detect_logic(gen):
    source = GENERATOR.read_text(encoding="utf-8")
    status = check_generator_source_has_no_detect_duplication(source)
    if status:
        return status
    if not hasattr(gen, "run_rtp_detect") or not hasattr(gen, "normalize_detect"):
        return fail("generate_scenario.py must derive detect metrics via run_rtp_detect / normalize_detect")
    sample = gen.generate(SCENARIOS / "pcmu_clean.json")
    if "expected" in sample or "expected_text" in sample:
        return fail("generate_scenario.generate() must not synthesize detect metrics in Python")
    return 0


def check_update_format(tool):
    """generate_scenario.py --update derives detect from rtp_detect and keeps canonical six-decimal format."""
    cases = (
        ("pcmu_clean.json", "pcmu-clean.expected.json"),
        ("pad_probe.json", "pad-probe.expected.json"),
        ("pad_malformed.json", "pad-malformed.expected.json"),
    )
    for scenario_name, expected_name in cases:
        scenario_src = SCENARIOS / scenario_name
        expected_src = SCENARIOS / expected_name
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
                [
                    sys.executable, str(GENERATOR), str(scenario_copy),
                    "--out", str(out_dir), "--rtp-detect", str(tool), "--update",
                ],
                check=False, capture_output=True, text=True,
            )
            if result.returncode != 0:
                return fail("generate_scenario.py --update failed for %s: %s" % (scenario_name, result.stderr or result.stdout))
            if expected_copy.read_text(encoding="utf-8") != want_text:
                return fail("generate_scenario.py --update did not reproduce %s in canonical six-decimal format" % expected_name)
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
        rtcp = stream.get("rtcp") or {}
        quality = stream.get("quality") or {}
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
            "rtcp_packets": rtcp.get("packets"),
            "rtcp_sender_reports": rtcp.get("sender_reports"),
            "rtcp_receiver_reports": rtcp.get("receiver_reports"),
            "rtcp_pli": rtcp.get("pli"),
            "rtcp_fir": rtcp.get("fir"),
            "rtcp_nack": rtcp.get("nack"),
            "rtcp_rtt_count": rtcp.get("rtt_count"),
            "rtcp_have_rtt": rtcp.get("have_rtt"),
            "rtcp_rtt_last_seconds": rtcp.get("rtt_last_seconds"),
            "rtcp_have_receiver_report": rtcp.get("have_receiver_report"),
            "rtcp_fraction_lost": rtcp.get("fraction_lost"),
            "rtcp_cumulative_lost": rtcp.get("cumulative_lost"),
            "rtcp_reported_jitter": rtcp.get("reported_jitter"),
            "rtcp_reported_jitter_ms": rtcp.get("reported_jitter_ms"),
            "quality_available": quality.get("available"),
            "quality_r_factor": quality.get("r_factor"),
            "quality_mos": quality.get("mos"),
            "quality_rtt_source": quality.get("rtt_source"),
            "quality_loss_source": quality.get("loss_source"),
            "quality_ppl_percent": quality.get("ppl_percent"),
            "quality_burst_r": quality.get("burst_r"),
        })
    rows.sort(key=lambda row: (row["ssrc"], row["network_jitter_seconds"], row["packets"]))
    return rows


def rtp_csv_ssrcs(path):
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    header = [cell.strip() for cell in lines[0].split(",")]
    ssrc_at = header.index("SSRC")
    seq_at = header.index("Sequence Number")
    rows = []
    for line in lines[1:]:
        cells = line.split(",")
        rows.append((cells[ssrc_at].strip(), int(cells[seq_at].strip())))
    return rows


def process_both(tool, capture, keys, out):
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    out.mkdir(parents=True, exist_ok=True)
    selection = out / "select.json"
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
    processed = subprocess.run(
        [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out / "csv")],
        check=False, capture_output=True, text=True,
    )
    if processed.returncode != 0:
        raise RuntimeError(processed.stderr or processed.stdout or "rtp_process failed")
    csvs = sorted(path for path in (out / "csv").glob("*.csv") if path.name not in ("mitigation.csv", "rtcp.csv", "quality.csv"))
    return document.get("streams") or [], csvs


def check_ssrc_regressions(gen, tool):
    """Neighbouring simulcast sequences stay split; an SSRC handover stays one CSV."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scenario = json.loads((SCENARIOS / "vp8_simulcast.json").read_text(encoding="utf-8"))
        for stream, seq in zip(scenario["streams"], (1000, 1002, 1008)):
            stream["seq_start"] = seq
        scenario_path = root / "vp8_simulcast.json"
        scenario_path.write_text(json.dumps(scenario), encoding="utf-8")
        generated = gen.generate(scenario_path)
        capture = root / "simulcast.pcap"
        capture.write_bytes(generated["pcap"])
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        keys = list(manifest["scenarios"]["vp8_simulcast"]["keys"].values())
        streams, csvs = process_both(tool, capture, keys, root / "simulcast")
        if len(streams) != 3 or len(csvs) != 3:
            return fail(
                "neighbouring simulcast sequences: stream_json %s streams, rtp_process %s CSVs"
                % (len(streams), len(csvs))
            )
        for path in csvs:
            ssrcs = {ssrc for ssrc, _seq in rtp_csv_ssrcs(path)}
            if len(ssrcs) != 1:
                return fail("neighbouring simulcast CSV %s mixed %s" % (path.name, sorted(ssrcs)))
        reported = {(stream.get("key") or "").rsplit("|", 1)[-1] for stream in streams}
        if reported != {"0x51c00001", "0x51c00002", "0x51c00003"}:
            return fail("neighbouring simulcast stream_json SSRCs %s" % sorted(reported))

        changed = gen.generate(SCENARIOS / "impair_ssrc_change.json")
        change_path = root / "ssrc-change.pcap"
        change_path.write_bytes(changed["pcap"])
        detect = json.loads(subprocess.check_output([tool, str(change_path), "--json"]))
        change_keys = [row["key"] for row in detect["candidates"] if row.get("kind") == "rtp"]
        if len(change_keys) != 2:
            return fail("ssrc change detect keys: %s" % change_keys)

        dropped = pcap_helpers.rewrite_classic_pcap_rtp(changed["pcap"], lambda ssrc, seq: None if ssrc == 0x11010007 and seq == 1011 else seq)
        drop_path = root / "ssrc-gap.pcap"
        drop_path.write_bytes(dropped)
        _streams, csvs = process_both(tool, drop_path, change_keys, root / "gap")
        if len(csvs) != 1:
            return fail("SSRC change with a lost switch packet wrote %s CSVs" % len(csvs))
        rows = rtp_csv_ssrcs(csvs[0])
        if len(rows) != 23:
            return fail("SSRC change with a lost switch packet wrote %s rows" % len(rows))

        restarted = pcap_helpers.rewrite_classic_pcap_rtp(
            changed["pcap"],
            lambda ssrc, seq: (40000 + (seq - 1012)) if ssrc == 0x11010008 else seq,
        )
        restart_path = root / "ssrc-restart.pcap"
        restart_path.write_bytes(restarted)
        _streams, csvs = process_both(tool, restart_path, change_keys, root / "restart")
        if len(csvs) != 1:
            return fail("SSRC change with a restarted sequence wrote %s CSVs" % len(csvs))
        rows = rtp_csv_ssrcs(csvs[0])
        if len(rows) != 24:
            return fail("SSRC change with a restarted sequence wrote %s rows" % len(rows))

        for pair in ([11, 12], [10, 12]):
            reordered = json.loads((SCENARIOS / "impair_ssrc_change.json").read_text(encoding="utf-8"))
            reordered["streams"][0]["impairment"]["reorder"] = {"pairs": [pair]}
            reorder_scenario = root / ("ssrc-reorder-%s-%s.json" % (pair[0], pair[1]))
            reorder_scenario.write_text(json.dumps(reordered), encoding="utf-8")
            generated_reorder = gen.generate(reorder_scenario)
            reorder_path = root / ("ssrc-reorder-%s-%s.pcap" % (pair[0], pair[1]))
            reorder_path.write_bytes(generated_reorder["pcap"])
            streams, csvs = process_both(tool, reorder_path, change_keys, root / ("reorder-%s-%s" % (pair[0], pair[1])))
            if len(streams) != 1 or len(csvs) != 1:
                return fail(
                    "SSRC change with reorder %s: stream_json %s streams, rtp_process %s CSVs"
                    % (pair, len(streams), len(csvs))
                )
            rows = rtp_csv_ssrcs(csvs[0])
            if len(rows) != 24:
                return fail("SSRC change with reorder %s wrote %s rows" % (pair, len(rows)))
    return 0


def check_simulcast_csv(name, capture, tool, committed):
    """Each simulcast SSRC is its own CSV, with that layer's packet count."""
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    keys = list(manifest["scenarios"][name]["keys"].values())
    want = {row["ssrc"]: row["packets"] for row in committed["process"]}
    with tempfile.TemporaryDirectory() as tmp:
        selection = Path(tmp) / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        result = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail("%s stream_json failed: %s" % (name, result.stderr or result.stdout))
        document = json.loads(result.stdout)
        streams = document.get("streams") or []
        if len(streams) != len(keys):
            return fail("%s CSV stream count: got %s want %s" % (name, len(streams), len(keys)))
        seen = set()
        for stream in streams:
            key = stream.get("key") or ""
            ssrc = key.rsplit("|", 1)[-1]
            csv_text = stream.get("csv") or ""
            rows = [line for line in csv_text.splitlines() if line.strip()]
            if len(rows) < 2:
                return fail("%s %s CSV has no packet rows" % (name, ssrc))
            header = [cell.strip() for cell in rows[0].split(",")]
            ssrc_at = header.index("SSRC")
            ssrcs = {line.split(",")[ssrc_at].strip() for line in rows[1:]}
            if ssrcs != {ssrc}:
                return fail("%s CSV for %s mixed SSRCs %s" % (name, ssrc, ", ".join(sorted(ssrcs))))
            if stream.get("packets") != want.get(ssrc):
                return fail("%s %s packets %s want %s" % (name, ssrc, stream.get("packets"), want.get(ssrc)))
            seen.add(ssrc)
        if seen != set(want):
            return fail("%s CSV SSRCs %s want %s" % (name, sorted(seen), sorted(want)))
        out = Path(tmp) / "out"
        processed = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if processed.returncode != 0:
            return fail("%s rtp_process failed: %s" % (name, processed.stderr or processed.stdout))
        csvs = [path for path in out.glob("*.csv") if path.name not in ("mitigation.csv", "rtcp.csv", "quality.csv")]
        if len(csvs) != len(keys):
            return fail("%s rtp_process CSV count: got %s want %s" % (name, len(csvs), len(keys)))
        for path in csvs:
            lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            header = [cell.strip() for cell in lines[0].split(",")]
            ssrc_at = header.index("SSRC")
            ssrcs = {line.split(",")[ssrc_at].strip() for line in lines[1:]}
            if len(ssrcs) != 1:
                return fail("%s %s mixed SSRCs %s" % (name, path.name, ", ".join(sorted(ssrcs))))
    return 0


def goertzel_power(samples, freq, rate):
    omega = 2.0 * math.pi * freq / rate
    coeff = 2.0 * math.cos(omega)
    s1 = 0.0
    s2 = 0.0
    for sample in samples:
        s0 = sample + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return s1 * s1 + s2 * s2 - coeff * s1 * s2


def pcm_samples(blob):
    if len(blob) < 2 or len(blob) % 2:
        return None
    count = len(blob) // 2
    return list(struct.unpack("<" + "h" * count, blob))


def telephone_segments(document):
    found = []
    for stream in document.get("streams", []):
        for segment in stream.get("segments", []):
            if segment.get("type") == "telephone-event":
                found.append((stream, segment))
    return found


def check_tone_window(name, samples, start, duration, previous):
    if start < 0 or start + duration > len(samples):
        return fail("%s PCM is %s samples, tone window %s+%s is outside it" % (name, len(samples), start, duration))
    tone = samples[start:start + duration]
    if previous and tone == (previous * ((duration // len(previous)) + 1))[:duration]:
        return fail("%s DTMF region repeats the previous speech frame" % name)
    # Digit 5 is 770 Hz and 1336 Hz. A 40 ms window is enough for those peaks.
    window = tone[: min(len(tone), 320)]
    low = goertzel_power(window, 770, 8000)
    high = goertzel_power(window, 1336, 8000)
    other = goertzel_power(window, 697, 8000)
    if not (low > other * 8 and high > other * 8):
        return fail("%s DTMF region is missing the digit 5 tones" % name)
    return 0


def check_dtmf_audio(name, document, capture, tool):
    """Synthesized DTMF is a dual tone, and repeated end packets do not lengthen it."""
    segments = telephone_segments(document)
    if not segments:
        return 0
    if document["streams"][0].get("codec") == "opus":
        return check_opus_dtmf_audio(name, document, capture, tool)
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    if not stream_json.is_file() or not rtp_process.is_file():
        return fail("%s needs stream_json and rtp_process next to %s" % (name, tool))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    keys = list(manifest["scenarios"][name]["keys"].values())
    with tempfile.TemporaryDirectory() as tmp:
        selection = Path(tmp) / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        result = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail("%s stream_json failed: %s" % (name, result.stderr or result.stdout))
        payload = json.loads(result.stdout)
        if payload.get("error"):
            return fail("%s stream_json: %s" % (name, payload["error"]))
        streams = payload.get("streams") or []
        if len(streams) != 1:
            return fail("%s DTMF process stream count is %s" % (name, len(streams)))
        processed = streams[0]
        events = processed.get("dtmf_events")
        if not isinstance(events, list) or len(events) != len(segments):
            return fail("%s dtmf_events is %r" % (name, events))
        media = base64.b64decode(processed.get("media_base64") or "")
        samples = pcm_samples(media)
        if samples is None:
            return fail("%s browser PCM is missing" % name)
        csv_text = processed.get("csv") or ""
        speech_before = 0
        for stream, segment in segments:
            want_duration = segment["updates"] * segment["timestamp_step"]
            # Speech packets before this event, counting earlier segments only.
            speech_before = 0
            for earlier in stream["segments"]:
                if earlier is segment:
                    break
                if earlier.get("type", "media") == "media":
                    speech_before += earlier["count"] * (earlier["payload_bytes"])
            event = events[segments.index((stream, segment))]
            if event.get("event") != segment["event"] or event.get("duration") != want_duration or not event.get("end"):
                return fail("%s DTMF event is %r, want event %s duration %s ended" % (name, event, segment["event"], want_duration))
            if event.get("volume") != segment["volume"]:
                return fail("%s DTMF volume is %r" % (name, event.get("volume")))
            previous = samples[speech_before - 160:speech_before] if speech_before >= 160 else []
            status = check_tone_window(name, samples, speech_before, want_duration, previous)
            if status:
                return status
            if "DTMF 5" not in csv_text or ",1,%s,%s," % (want_duration, segment["volume"]) not in csv_text:
                return fail("%s CSV does not show the ended DTMF event" % name)
        out = Path(tmp) / "native"
        native = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            return fail("%s rtp_process failed: %s" % (name, native.stderr or native.stdout))
        pcms = list(out.glob("*.pcm"))
        if len(pcms) != 1:
            return fail("%s rtp_process wrote %s PCM files" % (name, len(pcms)))
        native_samples = pcm_samples(pcms[0].read_bytes())
        if native_samples is None:
            return fail("%s native PCM is missing" % name)
        speech_before = 0
        for stream, segment in segments:
            for earlier in stream["segments"]:
                if earlier is segment:
                    break
                if earlier.get("type", "media") == "media":
                    speech_before += earlier["count"] * earlier["payload_bytes"]
            want_duration = segment["updates"] * segment["timestamp_step"]
            previous = native_samples[speech_before - 160:speech_before] if speech_before >= 160 else []
            status = check_tone_window(name + " native", native_samples, speech_before, want_duration, previous)
            if status:
                return status
            # End repeats must not extend the tone into the speech that follows.
            after = speech_before + want_duration
            if after + 160 <= len(native_samples):
                tail = native_samples[after:after + 160]
                low = goertzel_power(tail, 770, 8000)
                other = goertzel_power(tail, 697, 8000)
                if low > other * 8 and goertzel_power(tail, 1336, 8000) > other * 8:
                    return fail("%s tone continues after the event duration" % name)
    return 0


def check_opus_dtmf_audio(name, document, capture, tool):
    """Opus DTMF is synthesized at 48 kHz, including when the digit arrives first."""
    stream = document["streams"][0]
    segment = next(item for item in stream["segments"] if item.get("type") == "telephone-event")
    event_clock = 8000
    for fmt in stream.get("formats", []):
        if fmt.get("payload_type") == segment["payload_type"]:
            event_clock = fmt["clock_rate"]
    tone_samples = segment["updates"] * segment["timestamp_step"] * 48000 // event_clock
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    key = manifest["scenarios"][name]["keys"]["audio"]
    with tempfile.TemporaryDirectory() as tmp:
        selection = Path(tmp) / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key}]}), encoding="utf-8")
        result = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail("%s stream_json failed: %s" % (name, result.stderr or result.stdout))
        processed = json.loads(result.stdout)["streams"][0]
        if processed.get("clock_rate") != 48000:
            return fail("%s browser clock is %s, want 48000" % (name, processed.get("clock_rate")))
        browser = pcm_samples(base64.b64decode(processed.get("media_base64") or ""))
        out = Path(tmp) / "native"
        native = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            return fail("%s rtp_process failed: %s" % (name, native.stderr or native.stdout))
        pcms = list(out.glob("*.opus-48000-1*.pcm"))
        if len(pcms) != 1:
            names = ", ".join(path.name for path in out.glob("*.pcm")) or "none"
            return fail("%s native PCM is not opus-48000-1: %s" % (name, names))
        native_samples = pcm_samples(pcms[0].read_bytes())
        if native_samples is None or browser is None:
            return fail("%s PCM is missing" % name)
        if len(browser) < tone_samples:
            return fail("%s browser PCM has no %s-sample 48 kHz tone" % (name, tone_samples))
        tone_at = max(
            range(0, len(browser) - tone_samples + 1),
            key=lambda index: sum(sample * sample for sample in browser[index:index + tone_samples]),
        )
        browser_tone = browser[tone_at:tone_at + tone_samples]
        native_at = None
        for index in range(0, len(native_samples) - tone_samples + 1):
            if native_samples[index:index + tone_samples] == browser_tone:
                native_at = index
                break
        if native_at is None:
            return fail("%s native PCM does not contain the browser 48 kHz DTMF samples" % name)
        native_tone = native_samples[native_at:native_at + tone_samples]
        window = native_tone[:1920]
        low = goertzel_power(window, 770, 48000)
        high = goertzel_power(window, 1336, 48000)
        other = goertzel_power(window, 697, 48000)
        if not (low > other * 8 and high > other * 8):
            return fail("%s 48 kHz DTMF region is missing the digit 5 tones" % name)
        events = processed.get("dtmf_events") or []
        if len(events) != 1 or events[0].get("duration") != segment["updates"] * segment["timestamp_step"]:
            return fail("%s dtmf_events is %r" % (name, events))
        if native_at + tone_samples > len(native_samples):
            return fail("%s native tone is not a full %s samples" % (name, tone_samples))
        if name != "opus_dtmf" and len(native_samples) != native_at + tone_samples + 3840:
            return fail(
                "%s native PCM is %s samples, want the 3840-sample tone plus 3840 speech samples"
                % (name, len(native_samples))
            )
    return 0


def check_opus_dtmf_only(capture, tool):
    """SDP may offer Opus, but a telephone-event-only stream stays at 8 kHz."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    key = manifest["scenarios"]["opus_dtmf_lead"]["keys"]["audio"]
    header, records = pcap_helpers.classic_pcap_records(Path(capture).read_bytes())
    kept = [(item, frame) for item, frame in records if pcap_helpers.rtp_payload_type(frame) in (None, 101)]
    blob = pcap_helpers.rebuild_classic_pcap(header, kept)
    browser, native, events = process_pcm_samples(tool, blob, key)
    if browser != 640 or native != 640:
        return fail("opus DTMF-only stream: browser %s native %s samples, want 640" % (browser, native))
    if len(events) != 1:
        return fail("opus DTMF-only stream reported %s DTMF events" % len(events))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "dtmf-only.pcap"
        path.write_bytes(blob)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key}]}), encoding="utf-8")
        out = root / "native"
        result = subprocess.run(
            [str(Path(tool).with_name("rtp_process")), "--select", str(selection), str(path), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail("opus DTMF-only rtp_process failed: %s" % (result.stderr or result.stdout))
        names = [item.name for item in out.glob("*.pcm")]
        if len(names) != 1 or "telephone-event-8000-1" not in names[0]:
            return fail("opus DTMF-only native output is %s, want telephone-event-8000-1" % names)
    return 0


def process_pcm_samples(tool, capture_bytes, key):
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "case.pcap"
        capture.write_bytes(capture_bytes)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key}]}), encoding="utf-8")
        browser = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if browser.returncode != 0:
            raise RuntimeError(browser.stderr or browser.stdout or "stream_json failed")
        document = json.loads(browser.stdout)
        media = base64.b64decode(document["streams"][0].get("media_base64") or "")
        out = root / "native"
        native = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            raise RuntimeError(native.stderr or native.stdout or "rtp_process failed")
        pcms = list(out.glob("*.pcm"))
        native_media = pcms[0].read_bytes() if pcms else b""
        return len(media) // 2, len(native_media) // 2, document["streams"][0].get("dtmf_events") or []


def check_dtmf_regressions(capture, tool):
    """Leading digits, a shorter duration, and a repeated marker packet."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    key = manifest["scenarios"]["g711_dtmf"]["keys"]["audio"]
    blob = Path(capture).read_bytes()
    header, records = pcap_helpers.classic_pcap_records(blob)

    seen_event = False
    leading = []
    for item, frame in records:
        pt = pcap_helpers.rtp_payload_type(frame)
        if pt == 101:
            seen_event = True
        if pt == 0 and not seen_event:
            continue
        leading.append((item, frame))
    browser, native, _events = process_pcm_samples(
        tool, pcap_helpers.rebuild_classic_pcap(header, leading), key
    )
    if browser != 1920 or native != 1920:
        return fail("g711_dtmf without leading speech: browser %s native %s samples, want 1920" % (browser, native))

    only_events = [
        (item, frame) for item, frame in records if pcap_helpers.rtp_payload_type(frame) in (None, 101)
    ]
    browser, native, _events = process_pcm_samples(
        tool, pcap_helpers.rebuild_classic_pcap(header, only_events), key
    )
    if browser != 640 or native != 640:
        return fail("g711_dtmf digits only: browser %s native %s samples, want 640" % (browser, native))

    rewound = []
    updates = 0
    for item, frame in records:
        if pcap_helpers.rtp_payload_type(frame) == 101:
            updates += 1
            if updates == 3:
                frame = bytearray(frame)
                rtp_at = pcap_helpers.rtp_frame_offset(frame)
                duration_at = rtp_at + 12 + 2
                frame[duration_at:duration_at + 2] = struct.pack(">H", 160)
                frame = bytes(frame)
        rewound.append((item, frame))
    browser, native, _events = process_pcm_samples(
        tool, pcap_helpers.rebuild_classic_pcap(header, rewound), key
    )
    if browser != 3200 or native != 3200:
        return fail("g711_dtmf shorter duration rewound the tone: browser %s native %s samples, want 3200" % (browser, native))

    duplicated = []
    inserted = False
    for item, frame in records:
        duplicated.append((item, frame))
        if not inserted and pcap_helpers.rtp_payload_type(frame) == 101:
            duplicated.append((item, frame))
            inserted = True
    browser, native, events = process_pcm_samples(
        tool, pcap_helpers.rebuild_classic_pcap(header, duplicated), key
    )
    if browser != 3200 or native != 3200:
        return fail("g711_dtmf repeated marker packet: browser %s native %s samples, want 3200" % (browser, native))
    if len(events) != 1:
        return fail("g711_dtmf repeated marker packet reported %s DTMF events" % len(events))
    return 0


def check_rtcp_outputs(name, capture, tool, wasm_js):
    """Native rtp_process, stream_json, and WASM agree on the RTCP report."""
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    keys = list(manifest["scenarios"][name]["keys"].values())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        native = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            return fail("%s stream_json failed: %s" % (name, native.stderr or native.stdout))
        document = json.loads(native.stdout)
        if document.get("error"):
            return fail("%s stream_json: %s" % (name, document["error"]))
        out = root / "native"
        processed = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if processed.returncode != 0:
            return fail("%s rtp_process failed: %s" % (name, processed.stderr or processed.stdout))
        report_path = out / "rtcp.json"
        csv_path = out / "rtcp.csv"
        if not report_path.is_file() or not csv_path.is_file():
            return fail("%s rtp_process did not write rtcp.json and rtcp.csv" % name)
        native_reports = json.loads(report_path.read_text(encoding="utf-8"))
        by_key = {item["key"]: item["rtcp"] for item in native_reports}
        for stream in document.get("streams", []):
            report = stream.get("rtcp")
            if not isinstance(report, dict):
                return fail("%s stream_json is missing the RTCP report" % name)
            if by_key.get(stream.get("key")) != report:
                return fail("%s rtp_process RTCP JSON differs from stream_json" % name)
            if stream.get("rtcp_csv") and not str(stream.get("rtcp_csv")).startswith("Stream Key,"):
                return fail("%s RTCP CSV header is missing" % name)
        csv_text = csv_path.read_text(encoding="utf-8")
        if not csv_text.startswith("Stream Key, Time (s), Kind,"):
            return fail("%s rtcp.csv header is wrong" % name)
        if name in ("rtcp_rtt", "rtcp_rtt_skew"):
            report = document["streams"][0]["rtcp"]
            kinds = [marker["kind"] for marker in report.get("markers", [])]
            if kinds != ["sr", "rr", "rtt"]:
                return fail("%s RTCP markers: %s" % (name, kinds))
            if not report.get("have_rtt") or report.get("rtt_count") != 1:
                return fail("%s did not compute one RTT sample" % name)
            if abs(float(report.get("rtt_last_seconds")) - 0.064375) > 0.000001:
                return fail("%s RTT is %r, want 0.064375" % (name, report.get("rtt_last_seconds")))
            if report.get("cumulative_lost") != 2 or report.get("reported_jitter") != 16:
                return fail("%s receiver report fields are wrong" % name)
        if name == "rtcp_feedback":
            report = document["streams"][0]["rtcp"]
            kinds = [marker["kind"] for marker in report.get("markers", [])]
            if kinds != ["pli", "fir", "nack"]:
                return fail("%s RTCP markers: %s" % (name, kinds))
        if wasm_js:
            wasm = subprocess.run(
                ["node", str(ROOT / "tests" / "wasm_process.js"), str(wasm_js), str(capture), str(selection)],
                check=False, capture_output=True, text=True,
            )
            if wasm.returncode != 0:
                return fail("%s wasm process failed: %s" % (name, wasm.stderr or wasm.stdout))
            wasm_doc = json.loads(wasm.stdout)
            if wasm_doc.get("error"):
                return fail("%s wasm process: %s" % (name, wasm_doc["error"]))
            native_rtcp = [stream.get("rtcp") for stream in document.get("streams", [])]
            wasm_rtcp = [stream.get("rtcp") for stream in wasm_doc.get("streams", [])]
            if native_rtcp != wasm_rtcp:
                return fail("%s WASM RTCP report differs from stream_json" % name)
    return 0


def check_gsm_quality_names(capture, key, stream_json, rtp_process, wasm_js):
    """GSM/8000 and GSM-FR/8000 both score with the GSM planning value."""
    for codec in ("GSM/8000", "GSM-FR/8000"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            selection = root / "select.json"
            selection.write_text(json.dumps({"streams": [{"key": key, "codec": codec}]}), encoding="utf-8")
            native = subprocess.run(
                [str(stream_json), str(capture), str(selection)],
                check=False, capture_output=True, text=True,
            )
            if native.returncode != 0:
                return fail("%s stream_json failed: %s" % (codec, native.stderr or native.stdout))
            document = json.loads(native.stdout)
            if document.get("error") or len(document.get("streams", [])) != 1:
                return fail("%s stream_json: %s" % (codec, document.get("error") or document))
            quality = document["streams"][0].get("quality") or {}
            if document["streams"][0].get("codec") != codec:
                return fail("%s process codec is %r" % (codec, document["streams"][0].get("codec")))
            if not quality.get("available") or abs(float(quality.get("ie")) - 20.0) > 0.000001:
                return fail("%s quality is %r, want available GSM Ie 20" % (codec, quality))
            out = root / "native"
            processed = subprocess.run(
                [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
                check=False, capture_output=True, text=True,
            )
            if processed.returncode != 0:
                return fail("%s rtp_process failed: %s" % (codec, processed.stderr or processed.stdout))
            written = json.loads((out / "quality.json").read_text(encoding="utf-8"))
            if not written or written[0].get("quality") != quality:
                return fail("%s rtp_process quality JSON differs from stream_json" % codec)
            if wasm_js:
                wasm = subprocess.run(
                    ["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js, str(capture), str(selection)],
                    check=False, capture_output=True, text=True,
                )
                if wasm.returncode != 0:
                    return fail("%s WASM process failed: %s" % (codec, wasm.stderr or wasm.stdout))
                wasm_doc = json.loads(wasm.stdout)
                wasm_quality = (wasm_doc.get("streams") or [{}])[0].get("quality")
                if wasm_quality != quality:
                    return fail("%s WASM quality score differs from stream_json" % codec)
    return 0


def check_leftover_csv_quality(capture, keys, stream_json, rtp_process):
    """A CSV left in the output directory must not change the native quality score."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        document = json.loads(subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=True, capture_output=True, text=True,
        ).stdout)
        out = root / "native"
        out.mkdir()
        ssrc = keys[0].rsplit("|", 1)[-1]
        (out / "0000_leftover.csv").write_text(
            "No., SSRC, Network Jitter (s)\n1, %s, 0.090000\n" % ssrc,
            encoding="utf-8",
        )
        processed = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if processed.returncode != 0:
            return fail("leftover CSV rtp_process failed: %s" % (processed.stderr or processed.stdout))
        written = {row.get("key"): row.get("quality") for row in json.loads((out / "quality.json").read_text(encoding="utf-8"))}
        for stream in document.get("streams", []):
            if written.get(stream.get("key")) != stream.get("quality"):
                return fail("leftover CSV changed the native quality score for %s" % stream.get("key"))
    return 0


def check_quality_outputs(name, capture, tool, wasm_js):
    """Native rtp_process, stream_json, and WASM agree on the quality score."""
    stream_json = Path(tool).with_name("stream_json")
    rtp_process = Path(tool).with_name("rtp_process")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    keys = list(manifest["scenarios"][name]["keys"].values())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        selection = root / "select.json"
        selection.write_text(json.dumps({"streams": [{"key": key} for key in keys]}), encoding="utf-8")
        native = subprocess.run(
            [str(stream_json), str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if native.returncode != 0:
            return fail("%s stream_json failed: %s" % (name, native.stderr or native.stdout))
        document = json.loads(native.stdout)
        if document.get("error"):
            return fail("%s stream_json: %s" % (name, document["error"]))
        out = root / "native"
        processed = subprocess.run(
            [str(rtp_process), "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if processed.returncode != 0:
            return fail("%s rtp_process failed: %s" % (name, processed.stderr or processed.stdout))
        report_path = out / "quality.json"
        csv_path = out / "quality.csv"
        if not report_path.is_file() or not csv_path.is_file():
            return fail("%s rtp_process did not write quality.json and quality.csv" % name)
        written = json.loads(report_path.read_text(encoding="utf-8"))
        by_key = {row.get("key"): row.get("quality") for row in written}
        scores = {}
        for stream in document.get("streams", []):
            quality = stream.get("quality")
            if not isinstance(quality, dict):
                return fail("%s stream_json is missing the quality score" % name)
            if by_key.get(stream.get("key")) != quality:
                return fail("%s rtp_process quality JSON differs from stream_json" % name)
            scores[stream.get("codec")] = quality
        if name == "pcmu_clean":
            quality = document["streams"][0]["quality"]
            if not quality.get("available") or quality.get("rtt_source") != "assumed":
                return fail("pcmu_clean quality should be available with assumed RTT")
            if abs(float(quality.get("r_factor")) - 93.2) > 0.000001:
                return fail("pcmu_clean R-factor is %r, want 93.2" % quality.get("r_factor"))
            status = check_gsm_quality_names(capture, keys[0], stream_json, rtp_process, wasm_js)
            if status:
                return status
        if name == "pcmu_shared_ssrc":
            qualities = [stream.get("quality") or {} for stream in document.get("streams", [])]
            jitters = [float(quality.get("jitter_ms") or 0) for quality in qualities]
            scores = [float(quality.get("r_factor") or 0) for quality in qualities]
            if len(qualities) != 2 or jitters[0] == jitters[1]:
                return fail("pcmu_shared_ssrc streams should keep separate jitter values")
            status = check_leftover_csv_quality(capture, keys, stream_json, rtp_process)
            if status:
                return status
        if name == "rtcp_rtt":
            quality = document["streams"][0]["quality"]
            if quality.get("rtt_source") != "measured":
                return fail("rtcp_rtt quality RTT source is %r, want measured" % quality.get("rtt_source"))
        if name == "opus_audio":
            quality = document["streams"][0]["quality"]
            if quality.get("available"):
                return fail("opus_audio should not invent an E-model score")
        if name in ("pcmu_random_loss", "pcmu_burst_loss"):
            quality = document["streams"][0]["quality"]
            if not quality.get("available") or float(quality.get("r_factor")) >= 93.2:
                return fail("%s R-factor %r is not below the clean PCMU score" % (name, quality.get("r_factor")))
            if name == "pcmu_burst_loss" and float(quality.get("burst_r")) <= 1.0:
                return fail("pcmu_burst_loss burst ratio is %r, want above 1" % quality.get("burst_r"))
        if wasm_js:
            wasm = subprocess.run(
                ["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js, str(capture), str(selection)],
                check=False, capture_output=True, text=True,
            )
            if wasm.returncode != 0:
                return fail("%s WASM process failed: %s" % (name, wasm.stderr or wasm.stdout))
            wasm_doc = json.loads(wasm.stdout)
            wasm_quality = [stream.get("quality") for stream in wasm_doc.get("streams", [])]
            native_quality = [stream.get("quality") for stream in document.get("streams", [])]
            if native_quality != wasm_quality:
                return fail("%s WASM quality score differs from stream_json" % name)
    return 0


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
        csvs = [path for path in out.glob("*.csv") if path.name not in ("mitigation.csv", "rtcp.csv", "quality.csv")] if out.is_dir() else []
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


def expect_check_fails(label, fn, snippet):
    """Run a check expecting a non-zero return and a matching stderr message (never an exception)."""
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        status = fn()
    message = buf.getvalue().strip()
    if status == 0:
        return fail("%s unexpectedly passed; want failure containing %r" % (label, snippet))
    if snippet not in message:
        return fail("%s failed with %r, want %r" % (label, message, snippet))
    return 0


def check_hardening_self_tests(gen):
    """Focused positive and negative tests for tightened padding, RTX SDP, and extension checks."""
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))["scenarios"]

    def load_base(name):
        return json.loads((SCENARIOS / ("%s.json" % name)).read_text(encoding="utf-8"))

    # 1. Capture-order vs sequence-set invariants in check_padding.
    probe_sc = load_base("pad_probe")
    probe_sc["streams"][0]["impairment"] = {"reorder": {"pairs": [[0, 1]]}}
    probe_gen = gen.generate(SCENARIOS / "pad_probe.json")
    probe_media = iter_rtp(probe_gen["pcap"], scenario_pts(probe_sc))
    # Reorder in capture order so a probe precedes its media packet and pairs are scrambled.
    reordered_probe = [dict(p) for p in probe_media]
    reordered_probe[0], reordered_probe[1] = reordered_probe[1], reordered_probe[0]
    reordered_probe[2], reordered_probe[5] = reordered_probe[5], reordered_probe[2]
    if check_padding("pad_probe", probe_sc, reordered_probe, probe_gen["sdp"]) != 0:
        return fail("reordered probe stream with intact sequence pairing should pass check_padding")

    # Probe + seq_wrap + reorder across the 65535 -> 0 boundary.
    wrap_probe_sc = load_base("pad_probe")
    wrap_probe_sc["streams"][0]["impairment"] = {
        "seq_wrap": {"lead": 2},
        "reorder": {"pairs": [[0, 1]]},
    }
    wrap_pcap, wrap_sdp = gen.build(wrap_probe_sc, manifest["pad_probe"], wrap_probe_sc["seed"])
    wrap_media = [dict(p) for p in iter_rtp(wrap_pcap, scenario_pts(wrap_probe_sc))]
    # Swap the (65535, 0) boundary pair in capture order.
    idx_65535 = next(i for i, p in enumerate(wrap_media) if p["seq"] == 65535)
    idx_0 = next(i for i, p in enumerate(wrap_media) if p["seq"] == 0)
    wrap_media[idx_65535], wrap_media[idx_0] = wrap_media[idx_0], wrap_media[idx_65535]
    if check_padding("pad_probe", wrap_probe_sc, wrap_media, wrap_sdp) != 0:
        return fail("wrapped+reordered probe stream across 65535->0 should pass check_padding")

    # Reordered trailer stream: valid permutation passes; broken sequence set fails.
    tr_sc = load_base("pad_media")
    tr_gen = gen.generate(SCENARIOS / "pad_media.json")
    tr_media = iter_rtp(tr_gen["pcap"], scenario_pts(tr_sc))
    tr_reorder_sc = load_base("pad_media")
    tr_reorder_sc["streams"][0]["impairment"] = {"reorder": {"pairs": [[0, 1]]}}
    tr_swapped = [dict(p) for p in tr_media]
    tr_swapped[0], tr_swapped[1] = tr_swapped[1], tr_swapped[0]
    if check_padding("pad_media", tr_reorder_sc, tr_swapped, tr_gen["sdp"]) != 0:
        return fail("reordered trailer stream with intact sequence set should pass check_padding")

    tr_broken_seq = [dict(p) for p in tr_swapped]
    tr_broken_seq[3]["seq"] = (tr_broken_seq[3]["seq"] + 5) & 0xFFFF
    status = expect_check_fails(
        "reorder+trailer broken seq set",
        lambda: check_padding("pad_media", tr_reorder_sc, tr_broken_seq, tr_gen["sdp"]),
        "padding broke the sequence set",
    )
    if status:
        return status

    # Unexpected reorder without reorder impairment still fails.
    status = expect_check_fails(
        "unreordered trailer with swapped seqs",
        lambda: check_padding("pad_media", tr_sc, tr_swapped, tr_gen["sdp"]),
        "padding broke the sequence",
    )
    if status:
        return status

    # Probe with mismatched probe sequence (under loss so sequence-set check is skipped) fails pairing.
    probe_loss_sc = load_base("pad_probe")
    probe_loss_sc["streams"][0]["impairment"] = {
        "random_loss": {"seed": 1, "probability_ppm": 250000},
        "reorder": {"pairs": [[0, 1]]},
    }
    bad_probe_seq = [dict(p) for p in reordered_probe]
    first_probe = next(i for i, p in enumerate(bad_probe_seq) if p["p_bit"])
    bad_probe_seq[first_probe]["seq"] = (bad_probe_seq[first_probe]["seq"] + 100) & 0xFFFF
    status = expect_check_fails(
        "probe mismatched sequence",
        lambda: check_padding("pad_probe", probe_loss_sc, bad_probe_seq, probe_gen["sdp"]),
        "probe sequence does not follow its media packet",
    )
    if status:
        return status

    # Probe with duplicate probe sequence fails pairing cleanly.
    dup_probe_seq = [dict(p) for p in reordered_probe]
    probe_indices = [i for i, p in enumerate(dup_probe_seq) if p["p_bit"]]
    dup_probe_seq[probe_indices[0]]["seq"] = dup_probe_seq[probe_indices[1]]["seq"]
    status = expect_check_fails(
        "probe duplicate sequence",
        lambda: check_padding("pad_probe", probe_loss_sc, dup_probe_seq, probe_gen["sdp"]),
        "has duplicate probe sequence",
    )
    if status:
        return status

    # Probe with mismatched timestamp fails pairing.
    bad_probe_ts = [dict(p) for p in reordered_probe]
    first_probe = next(i for i, p in enumerate(bad_probe_ts) if p["p_bit"])
    bad_probe_ts[first_probe]["timestamp"] = (bad_probe_ts[first_probe]["timestamp"] + 1) & 0xFFFFFFFF
    status = expect_check_fails(
        "probe mismatched timestamp",
        lambda: check_padding("pad_probe", probe_sc, bad_probe_ts, probe_gen["sdp"]),
        "probe does not share timestamp and SSRC",
    )
    if status:
        return status

    # 2. Empty payload with P=1 must fail cleanly without IndexError across all padding kinds.
    tr_empty = [dict(p) for p in tr_media]
    tr_empty[0]["p_bit"] = True
    tr_empty[0]["payload"] = b""
    status = expect_check_fails(
        "trailer empty padded payload",
        lambda: check_padding("pad_media", tr_sc, tr_empty, tr_gen["sdp"]),
        "trailer padding count is not inside the payload",
    )
    if status:
        return status

    mal_sc = load_base("pad_malformed")
    mal_gen = gen.generate(SCENARIOS / "pad_malformed.json")
    mal_media = iter_rtp(mal_gen["pcap"], scenario_pts(mal_sc))
    mal_empty = [dict(p) for p in mal_media]
    mal_empty[0]["p_bit"] = True
    mal_empty[0]["payload"] = b""
    status = expect_check_fails(
        "malformed empty padded payload",
        lambda: check_padding("pad_malformed", mal_sc, mal_empty, mal_gen["sdp"]),
        "malformed padding packet is missing P bit or payload",
    )
    if status:
        return status

    probe_empty = [dict(p) for p in probe_media]
    probe_empty[1]["p_bit"] = True
    probe_empty[1]["payload"] = b""
    status = expect_check_fails(
        "probe empty padded payload",
        lambda: check_padding("pad_probe", load_base("pad_probe"), probe_empty, probe_gen["sdp"]),
        "does not insert one padding-only probe per media packet",
    )
    if status:
        return status

    rtx_sc = load_base("pad_rtx_probe")
    rtx_gen = gen.generate(SCENARIOS / "pad_rtx_probe.json")
    rtx_media = iter_rtp(rtx_gen["pcap"], scenario_pts(rtx_sc))
    rtx_empty = [dict(p) for p in rtx_media]
    first_rtx = next(i for i, p in enumerate(rtx_empty) if p["pt"] == 112)
    rtx_empty[first_rtx]["p_bit"] = True
    rtx_empty[first_rtx]["payload"] = b""
    status = expect_check_fails(
        "only empty padded payload",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_empty, rtx_gen["sdp"]),
        "probe packet is not padding-only",
    )
    if status:
        return status

    # 3a. Malformed padding requires every packet to be malformed (plus both zero and oversized).
    mal_valid_trailer = [dict(p) for p in mal_media]
    mal_valid_trailer[2]["p_bit"] = True
    mal_valid_trailer[2]["payload"] = bytes(29) + bytes(3) + bytes((4,))
    status = expect_check_fails(
        "malformed with sneaked valid trailer packet",
        lambda: check_padding("pad_malformed", mal_sc, mal_valid_trailer, mal_gen["sdp"]),
        "malformed scenario contains a valid padded packet",
    )
    if status:
        return status

    mal_valid_probe = [dict(p) for p in mal_media]
    mal_valid_probe[2]["p_bit"] = True
    mal_valid_probe[2]["payload"] = bytes(15) + bytes((16,))
    status = expect_check_fails(
        "malformed with sneaked valid padding-only packet",
        lambda: check_padding("pad_malformed", mal_sc, mal_valid_probe, mal_gen["sdp"]),
        "malformed scenario contains a valid padded packet",
    )
    if status:
        return status

    mal_unpadded = [dict(p) for p in mal_media]
    mal_unpadded[2]["p_bit"] = False
    status = expect_check_fails(
        "malformed with unpadded packet",
        lambda: check_padding("pad_malformed", mal_sc, mal_unpadded, mal_gen["sdp"]),
        "malformed padding packet is missing P bit or payload",
    )
    if status:
        return status

    mal_all_zero = [dict(p, payload=p["payload"][:-1] + b"\x00", p_bit=True) for p in mal_media]
    status = expect_check_fails(
        "malformed with only zero counts",
        lambda: check_padding("pad_malformed", mal_sc, mal_all_zero, mal_gen["sdp"]),
        "missing a zero padding count or an oversized count",
    )
    if status:
        return status

    mal_all_over = [dict(p, payload=p["payload"][:-1] + bytes((200,)), p_bit=True) for p in mal_media]
    status = expect_check_fails(
        "malformed with only oversized counts",
        lambda: check_padding("pad_malformed", mal_sc, mal_all_over, mal_gen["sdp"]),
        "missing a zero padding count or an oversized count",
    )
    if status:
        return status

    # 3b. RTX SDP checks must bind rtpmap, apt=, and FID to the RTX stream's own m= section.
    rtx_bound = {item["stream"]["key"]: item for item in manifest_streams("pad_rtx_probe", rtx_sc)}
    prim_ssrc = rtx_bound["audio"]["ssrc"]
    rtx_ssrc = rtx_bound["rtx"]["ssrc"]
    sdp_head = (
        "v=0\r\no=- 1 1 IN IP4 192.0.2.94\r\ns=synthetic\r\nc=IN IP4 192.0.2.94\r\nt=0 0\r\n"
    )
    rtx_wrong_section_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "m=video 19999 RTP/AVP 96 97\r\n"
        + "a=rtpmap:96 VP8/90000\r\n"
        + "a=rtpmap:97 rtx/90000\r\n"
        + "a=fmtp:97 apt=96\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (prim_ssrc, rtx_ssrc)
    ).encode("ascii")
    status = expect_check_fails(
        "RTX apt=/FID on wrong SDP m-section",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_wrong_section_sdp),
        "RTX m-section is missing a=fmtp:112 apt=111",
    )
    if status:
        return status

    rtx_wrong_pt_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "a=fmtp:99 apt=111\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (prim_ssrc, rtx_ssrc)
    ).encode("ascii")
    status = expect_check_fails(
        "RTX apt= on wrong fmtp payload type",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_wrong_pt_sdp),
        "RTX m-section is missing a=fmtp:112 apt=111",
    )
    if status:
        return status

    rtx_prefix_trap_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "a=fmtp:112 apt=1110\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (prim_ssrc, rtx_ssrc)
    ).encode("ascii")
    status = expect_check_fails(
        "RTX apt= prefix trap (1110 vs 111)",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_prefix_trap_sdp),
        "RTX m-section is missing a=fmtp:112 apt=111",
    )
    if status:
        return status

    rtx_fid_other_section_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "a=fmtp:112 apt=111\r\n"
        + "m=video 19999 RTP/AVP 96\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (prim_ssrc, rtx_ssrc)
    ).encode("ascii")
    status = expect_check_fails(
        "RTX FID on wrong SDP m-section",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_fid_other_section_sdp),
        "RTX m-section is missing a=ssrc-group:FID",
    )
    if status:
        return status

    rtx_fid_reversed_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "a=fmtp:112 apt=111\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (rtx_ssrc, prim_ssrc)
    ).encode("ascii")
    status = expect_check_fails(
        "RTX FID with reversed SSRCs",
        lambda: check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_fid_reversed_sdp),
        "RTX m-section is missing a=ssrc-group:FID",
    )
    if status:
        return status

    rtx_extra_param_sdp = (
        sdp_head
        + "m=audio 18612 RTP/AVP 111 112\r\n"
        + "a=rtpmap:111 opus/48000/2\r\n"
        + "a=rtpmap:112 rtx/48000\r\n"
        + "a=fmtp:112 apt=111;rtx-time=3000\r\n"
        + "a=ssrc-group:FID %d %d\r\n" % (prim_ssrc, rtx_ssrc)
    ).encode("ascii")
    if check_padding("pad_rtx_probe", rtx_sc, rtx_media, rtx_extra_param_sdp) != 0:
        return fail("RTX fmtp with extra semicolon parameter should pass check_padding")

    # Mitigation and packaging RTX checks also reject wrong-section apt=/FID.
    burst_rtx_sc = load_base("impair_burst_rtx")
    burst_rtx_gen = gen.generate(SCENARIOS / "impair_burst_rtx.json")
    burst_rtx_media = iter_rtp(burst_rtx_gen["pcap"], scenario_pts(burst_rtx_sc))
    burst_wrong_sdp = (
        "v=0\r\no=- 1 1 IN IP4 192.0.2.89\r\ns=synthetic\r\nc=IN IP4 192.0.2.89\r\nt=0 0\r\n"
        "m=audio 18492 RTP/AVP 111 112\r\n"
        "a=rtpmap:111 opus/48000/2\r\n"
        "a=rtpmap:112 rtx/48000\r\n"
        "m=video 19999 RTP/AVP 96 97\r\n"
        "a=fmtp:97 apt=96\r\n"
        "a=ssrc-group:FID 1 2\r\n"
    ).encode("ascii")
    status = expect_check_fails(
        "mitigation RTX apt=/FID on wrong SDP m-section",
        lambda: check_impairments("impair_burst_rtx", burst_rtx_sc, burst_rtx_media, burst_wrong_sdp, gen),
        "RTX m-section is missing a=fmtp:112 apt=111",
    )
    if status:
        return status

    repair_sc = load_base("webrtc_repair")
    repair_gen = gen.generate(SCENARIOS / "webrtc_repair.json")
    repair_media = iter_rtp(repair_gen["pcap"], scenario_pts(repair_sc))
    repair_wrong_sdp = (
        repair_gen["sdp"]
        .replace(b"a=fmtp:112 apt=111\r\n", b"")
        + b"m=video 19999 RTP/AVP 96 97\r\na=fmtp:97 apt=96\r\n"
    )
    status = expect_check_fails(
        "packaging RTX apt= moved to decoy SDP m-section",
        lambda: check_packaging("webrtc_repair", repair_sc, repair_media, repair_wrong_sdp, repair_gen["pcap"], gen),
        "RTX m-section is missing a=fmtp:112 apt=111",
    )
    if status:
        return status

    # 4. RFC 8285 two-byte range 0x1000..0x100F, extmap scoping, and single-walk padding check.
    for profile_id in range(0x1000, 0x1010):
        # Include an inter-element 0 pad byte plus trailing 0 pad bytes -> 12 bytes (3 words).
        body = bytes((1, 2, 0xAA, 0xBB, 0, 2, 1, 0xCC, 0, 0, 0, 0))
        block = struct.pack(">HH", profile_id, len(body) // 4) + body
        parsed = extension_ids(block)
        if parsed != ("two-byte", [(1, b"\xaa\xbb"), (2, b"\xcc")], 5):
            return fail("extension_ids did not recognize two-byte profile 0x%04x: got %r" % (profile_id, parsed))
    for bad_id in (0x0FFF, 0x1010, 0x10FF, 0xBEEF):
        block = struct.pack(">HH", bad_id, 1) + bytes((1, 1, 0xAA, 0))
        if extension_ids(block) is not None:
            return fail("extension_ids accepted invalid profile 0x%04x" % bad_id)
    # One-byte 0xBEDE honors padding and ID 15 terminator.
    one_byte_block = struct.pack(">HH", 0xBEDE, 2) + bytes((0x10, 0x55, 0x00, 0xF0, 0x20, 0x66, 0x00, 0x00))
    if extension_ids(one_byte_block) != ("one-byte", [(1, b"\x55")], 1):
        return fail("extension_ids one-byte terminator/padding parse failed")

    # check_packaging accepts 0x100F two-byte profile on wire and rejects missing padding or wrong-section extmap.
    bundle_sc = load_base("webrtc_bundle")
    bundle_gen = gen.generate(SCENARIOS / "webrtc_bundle.json")
    bundle_media = iter_rtp(bundle_gen["pcap"], scenario_pts(bundle_sc))
    bundle_100f = []
    for pkt in bundle_media:
        copy = dict(pkt)
        if copy["extension"].startswith(b"\x10\x00"):
            copy["extension"] = b"\x10\x0f" + copy["extension"][2:]
        bundle_100f.append(copy)
    if check_packaging("webrtc_bundle", bundle_sc, bundle_100f, bundle_gen["sdp"], bundle_gen["pcap"], gen) != 0:
        return fail("check_packaging rejected valid RFC 8285 two-byte profile 0x100F")

    bundle_no_pad = []
    for pkt in bundle_media:
        copy = dict(pkt)
        if copy["extension"].startswith(b"\x10\x00"):
            # Strip trailing 4-byte zero word (body is 16 bytes of elements with 0 pad bytes).
            raw_elems = copy["extension"][4:20]
            copy["extension"] = struct.pack(">HH", 0x1000, len(raw_elems) // 4) + raw_elems
        bundle_no_pad.append(copy)
    status = expect_check_fails(
        "two-byte extension missing zero padding byte",
        lambda: check_packaging("webrtc_bundle", bundle_sc, bundle_no_pad, bundle_gen["sdp"], bundle_gen["pcap"], gen),
        "two-byte extension has no padding byte",
    )
    if status:
        return status

    ext_sc = load_base("webrtc_header_ext")
    ext_gen = gen.generate(SCENARIOS / "webrtc_header_ext.json")
    ext_media = iter_rtp(ext_gen["pcap"], scenario_pts(ext_sc))
    ext_lines = [line for line in ext_gen["sdp"].decode("ascii").splitlines() if not line.startswith("a=extmap:")]
    ext_lines.append("m=video 19999 RTP/AVP 96")
    for ext_id, uri in gen.EXTMAP:
        ext_lines.append("a=extmap:%d %s" % (ext_id, uri))
    ext_wrong_sdp = ("\r\n".join(ext_lines) + "\r\n").encode("ascii")
    status = expect_check_fails(
        "extmap moved to decoy SDP m-section",
        lambda: check_packaging("webrtc_header_ext", ext_sc, ext_media, ext_wrong_sdp, ext_gen["pcap"], gen),
        "SDP is missing extmap 1",
    )
    if status:
        return status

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
    status = check_no_duplicate_detect_logic(gen)
    if status:
        return status
    status = check_hardening_self_tests(gen)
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
    status = check_update_format(tool)
    if status:
        return status
    status = check_stacked_transforms(gen, hygiene, tool, wasm_js)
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
    try:
        status = check_ssrc_regressions(gen, tool)
    except (RuntimeError, OSError, ValueError, json.JSONDecodeError) as error:
        return fail("ssrc regression checks: %s" % error)
    if status:
        return status
    if wasm_js:
        print("scenario wasm detect matches")
    print("scenarios ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
