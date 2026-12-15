#!/usr/bin/env python3
"""Seeded cases for the hygiene scan and the manifest port scan.

The check plants '::' in an RTP payload. Those bytes are not an IPv6 address.
The hygiene fix scans SIP and SDP text only, skips binary RTP and RTCP,
and still checks every IP header against RFC 5737 and RFC 3849.
A generated scenario capture does not have to contain that marker.

A manifest port written as a whole number inside a list or a tuple has to
fail. A longer number that only contains those digits has to pass. The same
port after a colon and whitespace has to fail, except in
tests/data/scenarios/*.expected.json. The fix is to read ports from
tests/data/synthetic_call.json.
"""

import importlib.util
import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SEED = 42
BAD_V6 = "2001:4860:4860::8888"
DOC_V6 = "2001:db8::1"
DOC_SRC = "192.0.2.10"
DOC_DST = "198.51.100.20"
PUBLIC = "8.8.8.8"
MANIFEST_FIX = "Read path, keys, and ports from tests/data/synthetic_call.json"
HYGIENE_FIX = (
    "The fix is to scan SIP and SDP text only, skip binary RTP and RTCP payloads, "
    "and still check every IP header against RFC 5737 and RFC 3849."
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def seeded_payload(seed, size):
    """Opaque RTP bytes from `seed`, with address-shaped text laid over them."""
    state = seed & 0xFFFFFFFF
    data = bytearray()
    for _ in range(size):
        state = (1664525 * state + 1013904223) & 0xFFFFFFFF
        data.append((state >> 24) & 0xFF)
    # '::' is the seed-42 false positive. The other tokens are the same class.
    # NUL separates them so each one is its own literal.
    marker = b"::\x00::1\x00ff02::1\x00" + BAD_V6.encode("ascii") + b"\x008.8.8.8"
    at = seed % (size - len(marker) + 1)
    data[at:at + len(marker)] = marker
    return bytes(data)


def ipv4(src, dst, proto, segment):
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, 20 + len(segment), 1, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    eth = bytes.fromhex("001122334455aabbccddeeff0800")
    return eth + header + segment


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload):
    # Data offset 5 (20 bytes), PSH+ACK. The checker does not use the checksum.
    return struct.pack(">HHIIHHHH", sport, dport, 1, 1, (5 << 12) | 0x018, 65535, 0, 0) + payload


def rtp(payload):
    return struct.pack(">BBHII", 0x80, 0, 1, 0, 1) + payload


def rtcp_rr(extra):
    return struct.pack(">BBHI", 0x80, 201, 1, 1) + extra


def pcap(frames):
    chunks = [struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for index, frame in enumerate(frames):
        chunks.append(struct.pack("<IIII", 1_700_000_000, index, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)


def sip(body_text):
    body = body_text.encode("ascii")
    head = "\r\n".join([
        "INVITE sip:bob@example.invalid SIP/2.0",
        "Via: SIP/2.0/UDP %s:5060;branch=z9hG4bKseed" % DOC_SRC,
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.invalid>",
        "Call-ID: seed@example.com",
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: %d" % len(body),
        "",
    ])
    return (head + "\r\n").encode("ascii") + body


def sdp(address):
    return "\r\n".join([
        "v=0",
        "o=- %d 1 IN IP6 %s" % (SEED, address),
        "s=synthetic",
        "c=IN IP6 %s" % address,
        "t=0 0",
        "m=audio 4000 RTP/AVP 0",
        "a=rtpmap:0 PCMU/8000",
        "",
    ])


def problems_for(hygiene, blob):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "case.pcap"
        path.write_bytes(blob)
        return hygiene.check_pcap(path)


def binary_pcap():
    marker = seeded_payload(SEED, 160)
    rtp_frame = ipv4(DOC_SRC, DOC_DST, 17, udp(4000, 4002, rtp(marker)))
    rtcp_frame = ipv4(DOC_DST, DOC_SRC, 17, udp(4003, 4001, rtcp_rr(marker)))
    return pcap([rtp_frame, rtcp_frame])


def sip_pcap(address, proto):
    payload = sip(sdp(address))
    if proto == 6:
        segment = tcp(5060, 5060, payload)
    else:
        segment = udp(5060, 5060, payload)
    return pcap([ipv4(DOC_SRC, DOC_DST, proto, segment)])


def header_pcap():
    frame = ipv4(PUBLIC, DOC_DST, 17, udp(4000, 4002, rtp(b"\xff" * 16)))
    return pcap([frame])


def check_text(hygiene, blob, address):
    problems = problems_for(hygiene, blob)
    text = "\n".join(problems)
    if address not in text or hygiene.ADDRESS_FIX not in text:
        return fail(
            "SIP SDP with %s was accepted. The fix is to keep scanning SIP and SDP text. %s\n%s"
            % (address, hygiene.ADDRESS_FIX, text)
        )
    return 0


def check_hygiene(hygiene):
    leaked = problems_for(hygiene, binary_pcap())
    if leaked:
        return fail(
            "binary RTP/RTCP from seed %d was scanned for address literals. %s\n%s"
            % (SEED, HYGIENE_FIX, "\n".join(leaked))
        )
    status = check_text(hygiene, sip_pcap(BAD_V6, 17), BAD_V6)
    if status:
        return status
    status = check_text(hygiene, sip_pcap(BAD_V6, 6), BAD_V6)
    if status:
        return status
    allowed = problems_for(hygiene, sip_pcap(DOC_V6, 17))
    if allowed:
        return fail(
            "SIP SDP with an RFC 3849 address was rejected. "
            "The fix is to allow 2001:db8::/32 in SIP and SDP text.\n" + "\n".join(allowed)
        )
    header = problems_for(hygiene, header_pcap())
    header_text = "\n".join(header)
    if PUBLIC not in header_text or hygiene.ADDRESS_FIX not in header_text:
        return fail(
            "IP header %s was accepted. The fix is to check every packet header. %s\n%s"
            % (PUBLIC, hygiene.ADDRESS_FIX, header_text)
        )
    manifest = json.loads((ROOT / "tests" / "data" / "synthetic_call.json").read_text(encoding="utf-8"))
    status = check_committed(hygiene, manifest)
    if status:
        return status
    return check_seed(hygiene)


def check_committed(hygiene, manifest):
    path = ROOT / manifest["path"]
    saw_sip = False
    for link, frame in hygiene.parse_pcap(path.read_bytes()):
        _addresses, proto, body = hygiene.ip_packet(hygiene.l3_frame(link, frame))
        application = hygiene.transport_payload(proto, body)
        scanned = hygiene.sip_bytes(application) if application is not None else None
        if scanned and b"application/sdp" in scanned and b"c=IN IP4 192.0.2." in scanned:
            saw_sip = True
            break
    if not saw_sip:
        return fail(
            "the committed synthetic call's SIP and SDP were not scanned. "
            "The fix is to parse a UDP payload that is SIP, including the SDP body."
        )
    problems = hygiene.check_pcap(path)
    if problems:
        return fail(
            "the committed synthetic call was rejected. "
            "The fix is to allow RFC 5737 addresses in SIP and SDP text.\n" + "\n".join(problems)
        )
    return 0


def check_seed(hygiene):
    # Plant the false positive in the payload this check builds. A scenario
    # capture is not required to contain '::': loss can drop the only packet
    # whose opaque bytes happened to include that pair.
    marker = seeded_payload(SEED, 160)
    if b"::" not in marker or marker not in binary_pcap():
        return fail(
            "seed %d did not plant '::' in the RTP payload. "
            "The fix is to keep that false positive in the payload this check builds."
            % SEED
        )
    as_text = hygiene.payload_problems(marker)
    if not any(problem.startswith(":: is not a documentation address") for problem in as_text):
        return fail(
            "the planted '::' was not reported when the RTP payload was scanned as text. "
            "The fix is to keep those bytes a non-documentation IPv6 literal, "
            "so this check still fails if binary RTP is scanned.\n" + "\n".join(as_text)
        )
    gen = load(ROOT / "tests" / "data" / "generate_scenario.py", "generate_scenario_seed")
    folder = ROOT / "tests" / "data" / "scenarios"
    for path in sorted(folder.glob("*.json")):
        if path.name.endswith(".expected.json"):
            continue
        generated = gen.generate(path, SEED)
        problems = problems_for(hygiene, generated["pcap"])
        if problems:
            return fail(
                "%s seed %d still reports binary RTP as an address. %s\n%s"
                % (path.stem, SEED, HYGIENE_FIX, "\n".join(problems))
            )
    return 0


def forms(first, second):
    return "PORTS = %s\nRTCP = %s\n" % (list(first), tuple(second))


def run_manifest(body, relative="tests/listed_ports.py"):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dest = root / "tests" / "data" / "synthetic_call.json"
        dest.parent.mkdir(parents=True)
        source = ROOT / "tests" / "data" / "synthetic_call.json"
        dest.write_bytes(source.read_bytes())
        planted = root / relative
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text(body, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(ROOT / "tests" / "check_synthetic_call_manifest.py"), str(root)],
            check=False,
            capture_output=True,
            text=True,
        )


def check_ports():
    manifest = json.loads((ROOT / "tests" / "data" / "synthetic_call.json").read_text(encoding="utf-8"))
    try:
        ports = manifest["scenarios"]["opus_audio"]["ports"]
        audio = ports["audio"]
        rtcp = ports["rtcp"]
    except (KeyError, TypeError):
        return fail(
            "the opus_audio port lists are missing. "
            "The fix is to keep them in tests/data/synthetic_call.json."
        )
    if not (isinstance(audio, list) and isinstance(rtcp, list) and len(audio) == 2 and len(rtcp) == 2):
        return fail(
            "the opus_audio ports are not two pairs. "
            "The fix is to keep those lists in tests/data/synthetic_call.json."
        )
    bad = forms(audio, rtcp)
    result = run_manifest(bad)
    if result.returncode == 0:
        return fail(
            "a port inside a list or tuple was accepted (%s). "
            "The fix is to match that whole number. %s"
            % (" ".join(bad.splitlines()), MANIFEST_FIX)
        )
    if MANIFEST_FIX not in result.stderr:
        return fail("the manifest failure did not name the fix. " + MANIFEST_FIX + "\n" + result.stderr)
    for port in list(audio) + list(rtcp):
        if "ports %d" % port not in result.stderr:
            return fail(
                "port %d inside a list or tuple was not reported. "
                "The fix is to match that whole number. %s\n%s"
                % (port, MANIFEST_FIX, result.stderr)
            )
    longer = forms(
        [audio[0] * 10, int("1%d" % audio[1])],
        [rtcp[0] * 10, int("1%d" % rtcp[1])],
    )
    quiet = run_manifest(longer)
    if quiet.returncode != 0:
        return fail(
            "a longer number that only contains a port was reported (%s). "
            "The fix is word-boundary matching so the longer number does not count.\n%s"
            % (" ".join(longer.splitlines()), quiet.stderr)
        )
    legacy = "audio = %d\nhost:%d\n" % (audio[0], rtcp[0])
    still = run_manifest(legacy)
    if still.returncode == 0 or ("ports %d" % audio[0]) not in still.stderr or ("ports %d" % rtcp[0]) not in still.stderr:
        return fail(
            "an assigned port or a host:port was accepted. "
            "The fix is to keep those matches and %s\n%s" % (MANIFEST_FIX, still.stderr)
        )
    return check_spaced(audio[0], rtcp[0])


def check_spaced(audio, rtcp):
    spaced = '{\n  "dst_port": %d,\n  "src_port": %d\n}\n' % (audio, rtcp)
    bad = run_manifest(spaced, "tests/spaced_ports.json")
    if bad.returncode == 0:
        return fail(
            "a port in the spaced JSON form was accepted (%s). "
            "The fix is to match optional whitespace after the colon. %s"
            % (" ".join(spaced.splitlines()), MANIFEST_FIX)
        )
    if MANIFEST_FIX not in bad.stderr:
        return fail("the manifest failure did not name the fix. " + MANIFEST_FIX + "\n" + bad.stderr)
    for port in (audio, rtcp):
        if ("ports %d" % port) not in bad.stderr:
            return fail(
                "port %d in the spaced JSON form was not reported. "
                "The fix is to match optional whitespace after the colon. %s\n%s"
                % (port, MANIFEST_FIX, bad.stderr)
            )
    exempt = run_manifest(spaced, "tests/data/scenarios/spaced.expected.json")
    if exempt.returncode != 0:
        return fail(
            "tests/data/scenarios/*.expected.json was scanned. "
            "Those files are regenerated and compared byte for byte by tests/check_scenarios.py.\n%s"
            % exempt.stderr
        )
    other = run_manifest(spaced, "tests/data/scenarios/spaced.json")
    if other.returncode == 0 or MANIFEST_FIX not in other.stderr:
        return fail(
            "a scenario file that is not *.expected.json was exempt. "
            "The fix is to exempt only those expected files. %s\n%s"
            % (MANIFEST_FIX, other.stderr)
        )
    longer = '{\n  "dst_port": %d,\n  "extra": 181920\n}\n' % int("%d0" % audio)
    quiet = run_manifest(longer, "tests/longer_spaced.json")
    if quiet.returncode != 0:
        return fail(
            "a longer number in the spaced JSON form was reported (%s). "
            "The fix is word-boundary matching so 181920 does not count.\n%s"
            % (" ".join(longer.splitlines()), quiet.stderr)
        )
    folder = ROOT / "tests" / "data" / "scenarios"
    committed = sorted(folder.glob("*.expected.json"))
    if not committed:
        return fail(
            "no committed tests/data/scenarios/*.expected.json. "
            "The fix is to keep those files, which tests/check_scenarios.py compares byte for byte."
        )
    for path in committed:
        text = path.read_text(encoding="utf-8")
        kept = run_manifest(text, "tests/data/scenarios/" + path.name)
        if kept.returncode != 0:
            return fail(
                "%s was flagged. It is exempt because tests/check_scenarios.py "
                "regenerates it and compares the bytes.\n%s" % (path.name, kept.stderr)
            )
        leaked = run_manifest(text, "tests/" + path.name)
        if leaked.returncode == 0 or MANIFEST_FIX not in leaked.stderr or "ports " not in leaked.stderr:
            return fail(
                "%s passed outside tests/data/scenarios/. "
                "The exemption is why the committed copy passes. %s\n%s"
                % (path.name, MANIFEST_FIX, leaked.stderr)
            )
    return 0


def main() -> int:
    hygiene = load(ROOT / "tests" / "check_pcap_hygiene.py", "check_pcap_hygiene_gaps")
    status = check_hygiene(hygiene)
    if status:
        return status
    status = check_ports()
    if status:
        return status
    print("enforcement gaps ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
