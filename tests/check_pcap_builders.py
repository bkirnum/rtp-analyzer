#!/usr/bin/env python3
"""Python test pcap and packet builders and classic-pcap walkers live in tests/pcap_helpers.py.

Test scripts used to each hand-roll Ethernet, IPv4, UDP, RTP, and classic pcap
headers and record walkers. Duplicated builders and walkers drift silently
(for example, truncating instead of rounding microsecond timestamps, or
forgetting the IPv4 UDP protocol check). Import from tests/pcap_helpers.py
instead.

tests/data/scenario_writer.py is the dedicated seeded scenario writer used by
tests/data/generate_scenario.py. tests/check_pcap_hygiene.py parses pcap files
and checks magic numbers without writing captures.
"""

import ast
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
    "def classic_pcap_records(",
    "def iter_classic_pcap_frames(",
    "def rebuild_classic_pcap(",
    "def ipv4_udp_payload(",
    "def rtp_frame_offset(",
    "def rtp_payload_type(",
)

PCAP_MAGIC_RE = re.compile(
    r"(?i)(?:0x)?(?:a1b2c3d4|d4c3b2a1|a1b23c4d|4d3cb2a1)"
    r"|\\xd4\\xc3\\xb2\\xa1|\\xa1\\xb2\\xc3\\xd4"
)
PCAP_HEADER_PACK_RE = re.compile(r"""["'][<>!=@]?IHH[iI]III["']""")
IPV4_HEADER_PACK_RE = re.compile(r"""["']>?BBHHHBBH4s4s["']""")
ETHERNET_LITERAL_RE = re.compile(r"(?i)001122334455aabbccddeeff0800")
BANNED_WALKER_DEFS = {
    "pcap_records",
    "classic_pcap_records",
    "iter_classic_pcap_frames",
    "rtp_payload_type",
    "rtp_frame_offset",
}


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


def is_const_int(node, value):
    return isinstance(node, ast.Constant) and type(node.value) is int and node.value == value


def is_const_str(node, value):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value == value


def is_const_bytes(node, value):
    return isinstance(node, ast.Constant) and isinstance(node.value, bytes) and node.value == value


def is_unpack_from_call(node):
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "unpack_from":
        return True
    if isinstance(func, ast.Name) and func.id == "unpack_from":
        return True
    return False


def while_checks_record_header(node):
    """True when a while test compares `<expr> + 16 <= len(...)` (classic-pcap record loop)."""
    if not isinstance(node.test, ast.Compare):
        return False
    for side in [node.test.left, *node.test.comparators]:
        if isinstance(side, ast.BinOp) and isinstance(side.op, ast.Add):
            if is_const_int(side.left, 16) or is_const_int(side.right, 16):
                return True
    return False


def scan_ast(text, relative):
    hits = []
    try:
        tree = ast.parse(text, filename=relative)
    except SyntaxError as error:
        return ["%s:%s: syntax error: %s" % (relative, error.lineno or 1, error.msg)]

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in BANNED_WALKER_DEFS:
            hits.append(
                "%s:%d: duplicate classic-pcap / RTP helper `def %s`. Import it from %s."
                % (relative, node.lineno, node.name, HELPER)
            )
        if isinstance(node, ast.While) and while_checks_record_header(node):
            hits.append(
                "%s:%d: hand-rolled classic-pcap record loop (+ 16). "
                "Use classic_pcap_records() or iter_classic_pcap_frames() from %s."
                % (relative, node.lineno, HELPER)
            )
        if is_unpack_from_call(node) and node.args:
            fmt = node.args[0]
            if is_const_str(fmt, "<IIII") or is_const_str(fmt, ">IIII"):
                hits.append(
                    "%s:%d: raw classic-pcap record-header unpack (%r). Use %s."
                    % (relative, node.lineno, fmt.value, HELPER)
                )
            elif (
                (is_const_str(fmt, "<I") or is_const_str(fmt, ">I"))
                and len(node.args) >= 3
                and is_const_int(node.args[2], 8)
            ):
                hits.append(
                    "%s:%d: raw classic-pcap incl_len unpack at offset 8. Use %s."
                    % (relative, node.lineno, HELPER)
                )
        if isinstance(node, ast.Compare):
            if any(is_const_bytes(part, b"\x08\x00") for part in [node.left, *node.comparators]):
                hits.append(
                    "%s:%d: hand-rolled Ethernet IPv4 EtherType check (b'\\x08\\x00'). "
                    "Use ipv4_udp_payload() or rtp_payload_type() from %s."
                    % (relative, node.lineno, HELPER)
                )
    return hits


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
    if not is_reader:
        hits.extend(scan_ast(text, relative))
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
            "Duplicate Python pcap/packet builders and classic-pcap walkers belong in %s.\n%s"
            % (HELPER, "\n".join(hits))
        )
    print("pcap builders ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
