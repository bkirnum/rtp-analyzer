#!/usr/bin/env python3
"""One manifest for the synthetic call path, keys, and ports.

tests/data/synthetic_call.json is the only file that may contain that path,
those stream keys, or those ports. The same rule covers each entry under
"scenarios": its capture file name, stream keys, and ports. Tests, CI,
CMake, docs, and web read the manifest. A second copy is how
check_process.py and the engine workflow drifted from the generator. Read
tests/data/synthetic_call.json (or tests/data/synthetic_call_manifest.py)
instead of pasting the values. A port also counts as a whole number inside
a list or tuple of integers, and after a colon with optional whitespace.
A longer number that only contains those digits does not.
tests/data/scenarios/*.expected.json is exempt: those files are regenerated
and compared byte for byte by tests/check_scenarios.py, so drift there is
already caught.
"""

import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("tests/data/synthetic_call.json")
SKIP_DIRS = {".git", "build", "node_modules", "__pycache__"}
TEXT_SUFFIXES = {
    ".py", ".md", ".yml", ".yaml", ".txt", ".js", ".html", ".css",
    ".hpp", ".h", ".cpp", ".c", ".mm", ".sh", ".cmake", ".json",
}


def fail(message):
    print(message, file=sys.stderr)
    return 1


def port_list(ports):
    found = []
    if not isinstance(ports, dict) or not ports:
        return None
    for value in ports.values():
        if isinstance(value, int):
            found.append(value)
        elif isinstance(value, list) and value and all(isinstance(item, int) for item in value):
            found.extend(value)
        else:
            return None
    return found


def take(node, prefix, banned, ports):
    path = node.get("path")
    keys = node.get("keys")
    found = port_list(node.get("ports"))
    if not isinstance(path, str) or not path or not isinstance(keys, dict) or not keys or found is None:
        return False
    if not all(isinstance(name, str) and name and isinstance(value, str) and value for name, value in keys.items()):
        return False
    label = prefix + "path"
    banned.append((label, path))
    banned.append((label, Path(path).name))
    for name, value in keys.items():
        banned.append((prefix + "keys." + name, value))
    ports.extend(found)
    return True


def port_pattern(port):
    """Match one hard-coded manifest port.

    Quoted, assigned, or host:port. Whitespace after the colon counts, so
    the spaced JSON form matches too. Also a whole number in a list or
    tuple of integers. A word boundary keeps a longer number from matching.
    The brackets have to contain only integers, so a call argument equal
    to a port is left alone.
    """
    return re.compile(
        rf'(?:"{port}"|\'{port}\'|=\s*{port}\b|:\s*{port}\b|'
        rf'[\[\(](?:\s*\d+\s*,)*\s*{port}\b\s*(?:,\s*\d+\s*)*,?\s*[\]\)])'
    )


def literals(data):
    if not isinstance(data, dict):
        return None
    banned = []
    ports = []
    if not take(data, "", banned, ports):
        return None
    scenarios = data.get("scenarios", {})
    if scenarios is None:
        scenarios = {}
    if not isinstance(scenarios, dict):
        return None
    for name, scenario in scenarios.items():
        if not isinstance(name, str) or not name or not isinstance(scenario, dict):
            return None
        if not take(scenario, "scenarios." + name + ".", banned, ports):
            return None
    unique = []
    seen = set()
    for port in ports:
        if port not in seen:
            seen.add(port)
            unique.append(port)
    port_res = [(port, port_pattern(port)) for port in unique]
    return banned, port_res


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_synthetic_call_manifest.py [repo-root]", file=sys.stderr)
        return 2
    manifest_path = root / MANIFEST
    if not manifest_path.is_file():
        return fail("missing tests/data/synthetic_call.json (path, keys, and ports)")
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        return fail("tests/data/synthetic_call.json is not valid JSON: " + str(error))
    parsed = literals(data)
    if parsed is None:
        return fail(
            "tests/data/synthetic_call.json must contain path, keys, and ports. "
            "Each scenarios entry needs the same three fields."
        )
    banned, port_res = parsed
    hits = []
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
            continue
        relative = path.relative_to(root).as_posix()
        if relative == MANIFEST.as_posix() or path.suffix == ".pcap":
            continue
        # tests/data/scenarios/*.expected.json is regenerated and compared
        # byte for byte by tests/check_scenarios.py, so drift there is already caught.
        prefix = "tests/data/scenarios/"
        name = relative[len(prefix):] if relative.startswith(prefix) else ""
        if name.endswith(".expected.json") and "/" not in name:
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name != "CMakeLists.txt":
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            labels = []
            for label, value in banned:
                if value and value in line and label not in labels:
                    labels.append(label)
            labels.extend(f"ports {port}" for port, pattern in port_res if pattern.search(line))
            if labels:
                hits.append(
                    f"{relative}:{number}: hard-coded {', '.join(labels)}. "
                    "Read path, keys, and ports from tests/data/synthetic_call.json"
                )
    if hits:
        return fail(
            "The synthetic call path, keys, and ports belong only in tests/data/synthetic_call.json.\n"
            + "\n".join(hits)
        )
    print("synthetic call manifest ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
