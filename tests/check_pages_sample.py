#!/usr/bin/env python3
"""Verify the GitHub Pages site serves the exact sample paths web/app.js fetches.

Parses the `#sample` click handler in web/app.js to extract:
- the relative manifest URL passed to `fetch("...")`, and
- the relative capture prefix + manifest property passed to `fetch("<prefix>" + manifest.<field>)`.

With `--site <dir>`, verifies that the assembled Pages site contains:
- `index.html`, `web/index.html`, `web/app.js`, and `.nojekyll`,
- the valid JSON manifest at the exact path resolved from `web/`, and
- the non-empty, valid pcap/pcapng capture file at the exact path resolved from `web/`.

Without `--site`, checks the repository checkout (resolving from `web/`) and
verifies `.github/workflows/pages.yml` invokes this check with `--site site`.
"""

import argparse
import json
import posixpath
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_helpers import PCAP_MAGICS


ROOT = Path(__file__).resolve().parents[1]

SAMPLE_HANDLER_RE = re.compile(
    r"""querySelector\(\s*["']#sample["']\s*\)\.addEventListener\(\s*["']click["']\s*,([\s\S]*?)\}\s*\)\s*;"""
)
MANIFEST_FETCH_RE = re.compile(r"""fetch\(\s*["']([^"']+\.json)["']\s*\)""")
CAPTURE_FETCH_RE = re.compile(
    r"""fetch\(\s*["']([^"']*)["']\s*\+\s*([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\)"""
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def parse_sample_fetches(app_js_text):
    """Return `(manifest_rel_url, capture_prefix, manifest_field)` from web/app.js."""
    match = SAMPLE_HANDLER_RE.search(app_js_text)
    if not match:
        raise ValueError("could not find #sample click handler in web/app.js")
    body = match.group(1)
    manifest_match = MANIFEST_FETCH_RE.search(body)
    if not manifest_match:
        raise ValueError("could not find manifest fetch(\"...json\") inside #sample handler")
    capture_match = CAPTURE_FETCH_RE.search(body)
    if not capture_match:
        raise ValueError("could not find capture fetch(\"<prefix>\" + manifest.<field>) inside #sample handler")
    return manifest_match.group(1), capture_match.group(1), capture_match.group(3)


def resolve_site_path(site_root, base_rel, url_path):
    """Resolve a relative URL from `base_rel` (e.g. 'web') inside `site_root`."""
    if url_path.startswith("/") or "://" in url_path:
        raise ValueError("sample fetch URL must be relative, got %r" % url_path)
    joined = posixpath.normpath(posixpath.join(base_rel, url_path))
    if joined == ".." or joined.startswith("../"):
        raise ValueError("sample fetch URL %r escapes site root (resolved %r)" % (url_path, joined))
    resolved = (site_root / joined).resolve()
    root_resolved = site_root.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("sample fetch URL %r escapes site root" % url_path) from exc
    return resolved, joined


def verify_capture_magic(path):
    data = path.read_bytes()
    if len(data) < 24:
        return "capture %s is too short (%d bytes)" % (path, len(data))
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in PCAP_MAGICS:
        return "capture %s has unrecognized pcap magic 0x%08x" % (path, magic)
    return None


def verify_tree(root, require_pages_files):
    problems = []
    app_js = root / "web" / "app.js"
    if not app_js.is_file():
        return ["missing %s" % app_js]
    if require_pages_files:
        for rel in ("index.html", "web/index.html", ".nojekyll"):
            if not (root / rel).is_file():
                problems.append("missing assembled Pages file %s" % rel)
    try:
        manifest_url, capture_prefix, manifest_field = parse_sample_fetches(
            app_js.read_text(encoding="utf-8", errors="replace")
        )
    except ValueError as error:
        return problems + [str(error)]

    try:
        manifest_path, manifest_rel = resolve_site_path(root, "web", manifest_url)
    except ValueError as error:
        return problems + [str(error)]
    if not manifest_path.is_file():
        problems.append(
            "sample manifest fetched by web/app.js (%r -> %s) is missing"
            % (manifest_url, manifest_rel)
        )
        return problems

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        problems.append("sample manifest %s is not valid JSON: %s" % (manifest_rel, error))
        return problems

    if not isinstance(manifest, dict) or not isinstance(manifest.get(manifest_field), str) or not manifest[manifest_field]:
        problems.append(
            "sample manifest %s must contain a non-empty string %r" % (manifest_rel, manifest_field)
        )
        return problems

    capture_url = capture_prefix + manifest[manifest_field]
    try:
        capture_path, capture_rel = resolve_site_path(root, "web", capture_url)
    except ValueError as error:
        return problems + [str(error)]
    if not capture_path.is_file():
        problems.append(
            "sample capture fetched by web/app.js (%r -> %s) is missing"
            % (capture_url, capture_rel)
        )
        return problems

    magic_error = verify_capture_magic(capture_path)
    if magic_error:
        problems.append(magic_error)
    return problems


def verify_pages_workflow(root):
    workflow = root / ".github" / "workflows" / "pages.yml"
    if not workflow.is_file():
        return ["missing .github/workflows/pages.yml"]
    text = workflow.read_text(encoding="utf-8", errors="replace")
    if "tests/check_pages_sample.py" not in text or "--site site" not in text:
        return [
            ".github/workflows/pages.yml must run `python3 tests/check_pages_sample.py --site site` "
            "after assembling site/ and before uploading the Pages artifact."
        ]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo_root", nargs="?", default=None, help="Optional repo root (default: this repo)")
    parser.add_argument("--site", default=None, help="Verify an assembled Pages site directory")
    args = parser.parse_args()

    if args.site is not None:
        site_dir = Path(args.site).resolve()
        problems = verify_tree(site_dir, require_pages_files=True)
    else:
        root = Path(args.repo_root).resolve() if args.repo_root else ROOT
        problems = verify_tree(root, require_pages_files=False)
        problems.extend(verify_pages_workflow(root))

    if problems:
        return fail("\n".join(problems))
    print("pages sample ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
