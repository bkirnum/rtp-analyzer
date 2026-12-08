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
