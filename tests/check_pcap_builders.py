#!/usr/bin/env python3
"""Python test pcap and packet builders live in tests/pcap_helpers.py.

Test scripts used to each hand-roll Ethernet, IPv4, UDP, RTP, and classic pcap
headers. Duplicated builders drift silently (for example, truncating instead of
rounding microsecond timestamps). Import from tests/pcap_helpers.py instead.

tests/data/scenario_writer.py is the dedicated seeded scenario writer used by
tests/data/generate_scenario.py. tests/check_pcap_hygiene.py parses pcap files
and checks magic numbers without writing captures.
"""

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SELF = "tests/check_pcap_builders.py"
HELPER = "tests/pcap_helpers.py"
ALLOWED_WRITERS = {
    HELPER,
    "tests/data/scenario_writer.py",
}
ALLOWED_READERS = {
    "tests/check_pcap_hygiene.py",
}
REQUIRED_HELPER_DEFS = (
    "PCAP_GLOBAL_HEADER",
    "def ipv4_udp(",
    "def rtp_packet(",
    "def pcap_from_frames(",
    "def pcap_from_timed_frames(",
    "def pcap_from_timed_frames_us(",
)

PCAP_MAGIC_RE = re.compile(
    r"(?i)(?:0x)?(?:a1b2c3d4|d4c3b2a1|a1b23c4d|4d3cb2a1)"
    r"|\\xd4\\xc3\\xb2\\xa1|\\xa1\\xb2\\xc3\\xd4"
)
PCAP_HEADER_PACK_RE = re.compile(r"""["'][<>!=@]?IHH[iI]III["']""")
IPV4_HEADER_PACK_RE = re.compile(r"""["']>?BBHHHBBH4s4s["']""")
ETHERNET_LITERAL_RE = re.compile(r"(?i)001122334455aabbccddeeff0800")


def fail(message):
    print(message, file=sys.stderr)
    return 1


def check_helper(root):
    path = root / HELPER
    if not path.is_file():
        return ["missing %s (shared Python pcap/packet builder module)" % HELPER]
    text = path.read_text(encoding="utf-8", errors="replace")
    problems = []
    for symbol in REQUIRED_HELPER_DEFS:
        if symbol not in text:
            problems.append("%s must define %s" % (HELPER, symbol))
    if not PCAP_MAGIC_RE.search(text) or not PCAP_HEADER_PACK_RE.search(text):
        problems.append("%s must build PCAP_GLOBAL_HEADER" % HELPER)
    return problems


def scan_file(path, root):
    relative = path.relative_to(root).as_posix()
    if relative == SELF or relative in ALLOWED_WRITERS:
        return []
    is_reader = relative in ALLOWED_READERS
    text = path.read_text(encoding="utf-8", errors="replace")
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        if PCAP_HEADER_PACK_RE.search(line):
            hits.append(
                "%s:%d: raw pcap global-header packer (%s). Use %s."
                % (relative, number, line.strip(), HELPER)
            )
        elif not is_reader and PCAP_MAGIC_RE.search(line):
            hits.append(
                "%s:%d: raw pcap magic constant (%s). Use %s."
                % (relative, number, line.strip(), HELPER)
            )
        elif IPV4_HEADER_PACK_RE.search(line) or ETHERNET_LITERAL_RE.search(line):
            hits.append(
                "%s:%d: hand-rolled Ethernet/IPv4 builder (%s). Use %s."
                % (relative, number, line.strip(), HELPER)
            )
    return hits


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_pcap_builders.py [repo-root]", file=sys.stderr)
        return 2
    hits = check_helper(root)
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return fail("missing tests/ directory under %s" % root)
    for path in sorted(tests_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        hits.extend(scan_file(path, root))
    if hits:
        return fail(
            "Duplicate Python pcap/packet builders belong in %s.\n%s"
            % (HELPER, "\n".join(hits))
        )
    print("pcap builders ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
