#!/usr/bin/env python3
"""Synthetic loss-mitigation captures. Never a real or Vonage capture.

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
            return fail(name + " via " + label + " did not describe FlexFEC as detected only")
        if report.get("flexfec_decoded") or report.get("opus_inband_fec_counted"):
            return fail(name + " via " + label + " counted a detected-only technique")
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
