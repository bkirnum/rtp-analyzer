#!/usr/bin/env python3
"""Every tests/data/*.pcap uses documentation addresses only.

Parse IPv4 and IPv6 headers (including options and extension headers).
Addresses in those headers must be RFC 5737 (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) or RFC 3849 (2001:db8::/32). A public address in an IP
header is how a real capture leaked into tests/data. SIP messages, including
an SDP body, are the text this check scans. They must not contain a cookie,
a non-documentation address, or an email address outside RFC 2606
documentation names (example.com, example.net, example.org, example.invalid).
RTP and RTCP payloads are binary. A colon pair in those bytes is not an
IPv6 address, so they are not scanned.
"""

import ipaddress
import re
import struct
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
DOTTED = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
COLONED = re.compile(r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}")
COOKIE = re.compile(rb"(?i)set-cookie|\bcookie\b")
DOC_EMAIL = ("@example.com", "@example.net", "@example.org", "@example.invalid")
PROTO_TCP = 6
PROTO_UDP = 17
# SIP methods are tokens. The response form is the status line from RFC 3261.
SIP_REQUEST = re.compile(r"^[A-Za-z][A-Za-z0-9.!%*+_`'~-]*[ \t]+\S+[ \t]+SIP/2\.0$")
SIP_RESPONSE = re.compile(r"^SIP/2\.0[ \t]+[1-6][0-9][0-9](?:[ \t]+\S.*)?$")
ADDRESS_FIX = (
    "Use an RFC 5737 address (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) "
    "or an RFC 3849 address (2001:db8::/32)."
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def documentation_v4(raw):
    if len(raw) != 4:
        return False
    a, b, c, _d = raw
    return (a, b, c) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}


def documentation_v6(raw):
    return len(raw) == 16 and raw[:4] == b"\x20\x01\x0d\xb8"


def address_problem(raw, version):
    if version == 4:
        if documentation_v4(raw):
            return None
        return ".".join(str(byte) for byte in raw)
    if documentation_v6(raw):
        return None
    return str(ipaddress.IPv6Address(raw))


def parse_pcap(blob):
    if len(blob) < 24:
        raise ValueError("file is shorter than a pcap header")
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic == 0xA1B2C3D4:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    elif magic in (0xA1B23C4D, 0x4D3CB2A1):
        endian = "<" if magic == 0xA1B23C4D else ">"
    else:
        raise ValueError("not a classic pcap (pcapng is not accepted)")
    link = struct.unpack_from(endian + "I", blob, 20)[0]
    offset = 24
    packets = []
    while offset < len(blob):
        if offset + 16 > len(blob):
            raise ValueError("truncated packet header")
        _sec, _frac, included, _original = struct.unpack_from(endian + "IIII", blob, offset)
        offset += 16
        frame = blob[offset:offset + included]
        offset += included
        if len(frame) != included:
            raise ValueError("truncated packet")
        packets.append((link, frame))
    return packets


def l3_frame(link, frame):
    if link == 1:
        if len(frame) < 14:
            raise ValueError("truncated Ethernet header")
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        payload = frame[14:]
        if ethertype == 0x8100:
            if len(payload) < 4:
                raise ValueError("truncated VLAN header")
            ethertype = struct.unpack_from(">H", payload, 2)[0]
            payload = payload[4:]
        if ethertype not in (0x0800, 0x86DD):
            raise ValueError("Ethernet type 0x%04x is not IPv4 or IPv6" % ethertype)
        return payload
    if link in (101, 228):
        return frame
    if link == 113:
        if len(frame) < 16:
            raise ValueError("truncated Linux cooked header")
        return frame[16:]
    if link == 276:
        if len(frame) < 20:
            raise ValueError("truncated Linux cooked v2 header")
        return frame[20:]
    raise ValueError("unparsed link type %d" % link)


def ipv4_option_addresses(options):
    found = []
    index = 0
    while index < len(options):
        kind = options[index]
        if kind == 0:
            break
        if kind == 1:
            index += 1
            continue
        if index + 1 >= len(options):
            raise ValueError("truncated IPv4 option")
        length = options[index + 1]
        if length < 2 or index + length > len(options):
            raise ValueError("truncated IPv4 option")
        if kind in (7, 131, 137):
            cursor = index + 3
            while cursor + 4 <= index + length:
                found.append(options[cursor:cursor + 4])
                cursor += 4
        index += length
    return found


def walk_ipv6(packet):
    if len(packet) < 40:
        raise ValueError("truncated IPv6 header")
    addresses = [(6, packet[8:24]), (6, packet[24:40])]
    nxt = packet[6]
    body = packet[40:]
    while nxt in (0, 43, 44, 51, 60):
        if len(body) < 2:
            raise ValueError("truncated IPv6 extension header")
        if nxt == 44:
            if len(body) < 8:
                raise ValueError("truncated IPv6 fragment header")
            nxt = body[0]
            body = body[8:]
            continue
        if nxt == 51:
            header_len = (body[1] + 2) * 4
        else:
            header_len = (body[1] + 1) * 8
        if len(body) < header_len:
            raise ValueError("truncated IPv6 extension header")
        if nxt == 43:
            kind = body[2]
            if kind == 0:
                for cursor in range(8, header_len, 16):
                    addresses.append((6, body[cursor:cursor + 16]))
            elif kind == 2 and header_len >= 24:
                addresses.append((6, body[8:24]))
        nxt = body[0]
        body = body[header_len:]
    if nxt in (4, 41):
        nested, proto, payload = ip_packet(body)
        return addresses + nested, proto, payload
    return addresses, nxt, body


def ip_packet(packet):
    if not packet:
        raise ValueError("missing IP header")
    version = packet[0] >> 4
    if version == 4:
        ihl = (packet[0] & 0x0F) * 4
        if ihl < 20 or len(packet) < ihl:
            raise ValueError("truncated IPv4 header")
        addresses = [(4, packet[12:16]), (4, packet[16:20])]
        addresses.extend((4, raw) for raw in ipv4_option_addresses(packet[20:ihl]))
        proto = packet[9]
        body = packet[ihl:]
        if proto in (4, 41):
            nested, proto, payload = ip_packet(body)
            return addresses + nested, proto, payload
        return addresses, proto, body
    if version == 6:
        return walk_ipv6(packet)
    raise ValueError("IP version %d is not 4 or 6" % version)


def transport_payload(proto, body):
    """UDP or TCP payload. None when this is not a complete UDP or TCP segment."""
    if proto == PROTO_UDP:
        if len(body) < 8:
            return None
        length = struct.unpack_from(">H", body, 4)[0]
        if length < 8 or length > len(body):
            return None
        return body[8:length]
    if proto == PROTO_TCP:
        if len(body) < 20:
            return None
        offset = (body[12] >> 4) * 4
        if offset < 20 or len(body) < offset:
            return None
        return body[offset:]
    return None


def has_sdp_body(lines):
    for raw in lines:
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "content-type":
            return value.split(";", 1)[0].strip().lower() == "application/sdp"
    return False


def sip_bytes(payload):
    """SIP headers, plus the body when it is SDP. None when this is not SIP."""
    if not payload or not (payload[:1].isalpha() and payload[:1].isupper()):
        return None
    if b"\r\n\r\n" in payload:
        sep = b"\r\n\r\n"
    elif b"\n\n" in payload:
        sep = b"\n\n"
    else:
        sep = None
    head = payload if sep is None else payload.split(sep, 1)[0]
    body = b"" if sep is None else payload.split(sep, 1)[1]
    newline = b"\r\n" if b"\r\n" in head else b"\n"
    lines = head.split(newline)
    if not lines or not lines[0]:
        return None
    try:
        start = lines[0].decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not (SIP_REQUEST.match(start) or SIP_RESPONSE.match(start)):
        return None
    if body and sep is not None and has_sdp_body(lines):
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            return head
        return head + sep + body
    return head


def payload_problems(payload):
    problems = []
    if COOKIE.search(payload):
        problems.append(
            "payload looks like a cookie. Remove Cookie and Set-Cookie headers from the capture."
        )
    text = payload.decode("latin-1")
    for email in sorted(set(EMAIL.findall(text))):
        if not email.endswith(DOC_EMAIL):
            problems.append(
                "payload looks like an email address (%s). Remove it, or use an RFC 2606 "
                "documentation name (example.com, example.net, example.org, example.invalid)."
                % email
            )
    for literal in sorted(set(DOTTED.findall(text))):
        try:
            raw = ipaddress.IPv4Address(literal).packed
        except ipaddress.AddressValueError:
            continue
        shown = address_problem(raw, 4)
        if shown:
            problems.append(shown + " is not a documentation address. " + ADDRESS_FIX)
    for token in sorted(set(COLONED.findall(text))):
        try:
            raw = ipaddress.IPv6Address(token).packed
        except ipaddress.AddressValueError:
            continue
        shown = address_problem(raw, 6)
        if shown:
            problems.append(shown + " is not a documentation address. " + ADDRESS_FIX)
    return problems


def check_pcap(path):
    problems = []
    try:
        packets = parse_pcap(path.read_bytes())
    except ValueError as error:
        return [str(path) + ": " + str(error)]
    if not packets:
        return [str(path) + ": pcap has no packets to check"]
    for index, (link, frame) in enumerate(packets):
        try:
            addresses, proto, payload = ip_packet(l3_frame(link, frame))
        except ValueError as error:
            problems.append("%s packet %d: %s" % (path, index, error))
            continue
        for version, raw in addresses:
            shown = address_problem(raw, version)
            if shown:
                problems.append(
                    "%s packet %d: %s is not a documentation address. %s"
                    % (path, index, shown, ADDRESS_FIX)
                )
        # Binary RTP and RTCP stay unscanned. Opaque bytes can look like an
        # IPv6 literal. SIP headers and an SDP body are the text protocols.
        application = transport_payload(proto, payload)
        scanned = sip_bytes(application) if application is not None else None
        if scanned is not None:
            for problem in payload_problems(scanned):
                problems.append("%s packet %d: %s" % (path, index, problem))
    return problems


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_pcap_hygiene.py [repo-root]", file=sys.stderr)
        return 2
    folder = root / "tests" / "data"
    captures = sorted(folder.glob("*.pcap")) if folder.is_dir() else []
    if not captures:
        return fail("tests/data has no .pcap files to check")
    problems = []
    for capture in captures:
        problems.extend(check_pcap(capture))
    if problems:
        return fail("\n".join(problems))
    print("pcap hygiene ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
