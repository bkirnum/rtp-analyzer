#!/usr/bin/env python3
"""Build each registered scenario and compare rtp_detect with its expected file.

The capture file name, keys, and ports come from tests/data/synthetic_call.json.
Captures are written in a temp directory. Nothing here is a real capture.

The expected JSON under tests/data/scenarios/ is committed. Analyzer numbers
are rounded to six decimal places and compared with that file. A fresh
generation must match it; regenerate with generate_scenario.py --update.

    check_scenarios.py <rtp_detect> [rtp_detect.js]

With rtp_detect.js, the WebAssembly detect build has to report the same metrics.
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
        if len(payload) < 12 or (payload[0] & 0xC0) != 0x80:
            continue
        if payload[0] & 0x3F:
            continue
        pt = payload[1] & 0x7F
        if pt not in payload_types:
            continue
        seq, timestamp = struct.unpack_from(">HI", payload, 2)
        found.append({
            "seq": seq,
            "timestamp": timestamp,
            "pt": pt,
            "marker": bool(payload[1] & 0x80),
            "payload": payload[12:],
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


def check_sender_reports(name, scenario, pcap):
    expected = []
    for stream in scenario["streams"]:
        if not stream.get("rtcp_sr"):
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
        if len(document["streams"]) == 1:
            status = check_uniform_clock(name, document["streams"][0], media)
            if status:
                return status
            status = check_schedule(name, document, media)
            if status:
                return status
            if document["streams"][0].get("payload") == "opus_fec" and b"useinbandfec=1" not in library["sdp"]:
                return fail("%s SDP does not offer useinbandfec=1" % name)
        committed_path = SCENARIOS / library["expected_name"]
        if not committed_path.is_file():
            return fail("missing committed expected file %s" % committed_path.name)
        committed_text = committed_path.read_text(encoding="utf-8")
        if library["expected_text"] != committed_text:
            return fail(
                "%s regenerated expected differs from %s; "
                "run generate_scenario.py --update to refresh it" % (name, committed_path.name)
            )
        committed = json.loads(committed_text)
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
        memory = run_json([tool, str(capture), "--memory", "--json"])
        status = compare_detect(name, "memory", memory, committed)
        if status:
            return status
        if wasm_js:
            wasm = run_json(["node", str(ROOT / "tests" / "wasm_detect.js"), wasm_js, str(capture)])
            status = compare_detect(name, "wasm", wasm, committed)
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
    if wasm_js:
        print("scenario wasm detect matches")
    print("scenarios ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
