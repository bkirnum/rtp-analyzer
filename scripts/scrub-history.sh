#!/bin/bash
# Rewrite local history so the old lab capture and the values copied out of it
# are gone. This script does not push. Run it only after the cleanup commit
# and the recovery pull request are both merged, on a fresh mirror clone.
#
#   git clone --mirror https://github.com/bkirnum/rtp-analyzer.git rtp-analyzer-scrub.git
#   cd rtp-analyzer-scrub.git
#   git show main:scripts/scrub-history.sh > /tmp/scrub-history.sh
#   chmod +x /tmp/scrub-history.sh
#   /tmp/scrub-history.sh --plan
#   SCRUB_HISTORY_CONFIRM=yes /tmp/scrub-history.sh --rewrite
#
# --plan only reads history. It writes the replacement list to a temporary
# file outside the repository, prints counts, and deletes that file. The list
# is not committed. --rewrite applies it locally with git filter-repo and then
# checks the result. It still does not push.
#
# After --rewrite succeeds, and only when you mean to publish the rewritten
# history:
#
#   git remote add origin https://github.com/bkirnum/rtp-analyzer.git
#   git push --force origin 'refs/heads/*:refs/heads/*' 'refs/tags/*:refs/tags/*'
#
# Do not use git push --mirror. A mirror push can delete remote refs that this
# clone does not have.
#
# GitHub keeps the pre-rewrite commits reachable after that push. refs/pull/*
# (pull request heads and merge commits) are owned by GitHub and are not
# updated when branch heads are force-pushed. Cached pull-request diffs,
# Actions caches, and dangling objects can also keep the old blobs. Forks and
# other clones keep their own copies. Ask GitHub Support to purge those refs
# and run garbage collection before the repository is made public. An earlier
# revision of the pre-publication pull request description also listed the
# values; edit history on GitHub does not promise that notification mail or
# cached page views dropped them. Mention that when you contact Support.
#
# Needs git-filter-repo, and gitleaks plus trufflehog for the verification
# step (https://github.com/newren/git-filter-repo). A typical install is
# `pip install git-filter-repo` with ~/.local/bin on PATH.

set -euo pipefail

usage() {
  echo "usage: $0 --plan | --rewrite" >&2
  echo "  --plan     extract replacements from history, print counts, delete the list" >&2
  echo "  --rewrite  rewrite this local clone, then verify. Requires a bare mirror" >&2
  echo "             and SCRUB_HISTORY_CONFIRM=yes. Does not push." >&2
  exit 2
}

mode=""
case "${1:-}" in
  --plan) mode=plan ;;
  --rewrite) mode=rewrite ;;
  *) usage ;;
esac

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1 && ! git rev-parse --is-bare-repository >/dev/null 2>&1; then
  echo "not a git repository" >&2
  exit 2
fi

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  cd "$(git rev-parse --show-toplevel)"
else
  cd "$(git rev-parse --absolute-git-dir)"
fi

expr_file="$(mktemp "${TMPDIR:-/tmp}/scrub-replacements.XXXXXX")"
chmod 600 "$expr_file"
cleanup() {
  rm -f "$expr_file"
}
trap cleanup EXIT

python3 - "$expr_file" <<'PY'
import hashlib
import re
import subprocess
import sys

destination = sys.argv[1]
PCAP_PATH = "tests/data/linphone_small.pcap"
ALLOW_EMAIL_DOMAINS = {
    "example.com",
    "example.invalid",
    "github.com",
    "noreply.github.com",
    "users.noreply.github.com",
    "cursor.com",
    "ffmpeg.org",
    "gnu.org",
    "ietf.org",
    "apple.com",
    "videolan.org",
    "googleapis.com",
    "webmproject.org",
}

def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)

def classify_ip(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return "bad"
    try:
        a, b, c, d = (int(part) for part in parts)
    except ValueError:
        return "bad"
    if not all(0 <= part <= 255 for part in (a, b, c, d)):
        return "bad"
    if ip in ("0.0.0.0", "255.255.255.255"):
        return "ignore"
    if a == 127 or a >= 224:
        return "ignore"
    if (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
        return "ignore"
    if a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254):
        return "private"
    return "public"

def org_domain(domain):
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return domain.lower()

def pcap_blobs():
    found = set()
    commits = git("rev-list", "--all").decode().split()
    for commit in commits:
        try:
            blob = git("rev-parse", "%s:%s" % (commit, PCAP_PATH)).decode().strip()
        except subprocess.CalledProcessError:
            continue
        found.add(blob)
    return found

def parse_header_ips(blob):
    data = git("cat-file", "blob", blob)
    if len(data) < 24:
        return set()
    magic = int.from_bytes(data[0:4], "little")
    if magic == 0xA1B2C3D4:
        endian = "little"
    elif magic == 0xD4C3B2A1:
        endian = "big"
    else:
        return set()
    network = int.from_bytes(data[20:24], endian)
    offset = 24
    found = set()
    while offset + 16 <= len(data):
        included = int.from_bytes(data[offset + 8:offset + 12], endian)
        offset += 16
        frame = data[offset:offset + included]
        offset += included
        if network == 1:
            if len(frame) < 14:
                continue
            ethertype = int.from_bytes(frame[12:14], "big")
            payload = frame[14:]
            if ethertype == 0x8100 and len(payload) >= 4:
                ethertype = int.from_bytes(payload[2:4], "big")
                payload = payload[4:]
            if ethertype != 0x0800 or len(payload) < 20:
                continue
        elif network == 101 or network == 12 or network == 0:
            payload = frame
            if len(payload) < 20 or payload[0] >> 4 != 4:
                continue
        else:
            continue
        if payload[0] >> 4 != 4:
            continue
        src = ".".join(str(byte) for byte in payload[12:16])
        dst = ".".join(str(byte) for byte in payload[16:20])
        found.add(src)
        found.add(dst)
    return found

def printable_strings(blob):
    data = git("cat-file", "blob", blob)
    return [match.decode("ascii") for match in re.findall(rb"[\x20-\x7e]{6,}", data)]

def main():
    blobs = pcap_blobs()
    if not blobs:
        raise SystemExit("no historical blob for tests/data/linphone_small.pcap")
    header_ips = set()
    texts = []
    for blob in blobs:
        header_ips |= parse_header_ips(blob)
        texts.extend(printable_strings(blob))
    text = "\n".join(texts)
    ip_re = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?![\d.])")
    ascii_ips = set()
    for line in texts:
        if not re.search(r"[A-Za-z]", line):
            continue
        ascii_ips.update(ip_re.findall(line))
    ips = set()
    public = 0
    private = 0
    for ip in header_ips | ascii_ips:
        kind = classify_ip(ip)
        if kind == "public":
            public += 1
            ips.add(ip)
        elif kind == "private":
            private += 1
            ips.add(ip)
    email_re = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    emails = set()
    org_domains = set()
    for email in email_re.findall(text):
        domain = email.split("@", 1)[1].lower().rstrip(".")
        if domain in ALLOW_EMAIL_DOMAINS or org_domain(domain) in ALLOW_EMAIL_DOMAINS:
            continue
        emails.add(email)
        org_domains.add(org_domain(domain))
    host_re = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
    hostnames = set()
    for match in host_re.findall(text):
        lowered = match.lower().rstrip(".")
        if any(lowered == domain or lowered.endswith("." + domain) for domain in org_domains):
            hostnames.add(match)
    directory_names = set()
    for domain in org_domains:
        labels = domain.split(".")
        if len(labels) != 2:
            continue
        pattern = re.compile(r"DC=" + re.escape(labels[0]) + r"\s*,\s*DC=" + re.escape(labels[1]), re.IGNORECASE)
        directory_names.update(pattern.findall(text))
    if public < 8 or private < 1 or len(emails) < 1 or len(hostnames) < 1:
        raise SystemExit(
            "extraction looks incomplete: public=%d private=%d emails=%d hostnames=%d"
            % (public, private, len(emails), len(hostnames))
        )
    if public > 100 or private > 30 or len(emails) > 5 or len(hostnames) > 50:
        raise SystemExit("extraction looks too broad; refusing to build a replacement list")

    def doc_ip(index):
        blocks = [(203, 0, 113), (198, 51, 100), (192, 0, 2)]
        block, host = divmod(index, 254)
        if block >= len(blocks):
            raise SystemExit("too many addresses for documentation ranges")
        first, second, third = blocks[block]
        return "%d.%d.%d.%d" % (first, second, third, host + 1)

    replacements = []
    for index, value in enumerate(sorted(ips)):
        replacements.append((value, doc_ip(index)))
    for index, value in enumerate(sorted(emails)):
        replacements.append((value, "user%d@example.com" % (index + 1)))
    for index, value in enumerate(sorted(hostnames, key=lambda item: (-len(item), item.lower()))):
        replacements.append((value, "h%d.example.invalid" % (index + 1)))
    for value in sorted(directory_names):
        replacements.append((value, "DC=example,DC=invalid"))
    # Longer literals first so a hostname is replaced before its parent domain.
    replacements.sort(key=lambda item: len(item[0]), reverse=True)
    seen = set()
    lines = []
    for old, new in replacements:
        if old in seen or "==>" in old or "\n" in old or "\r" in old:
            raise SystemExit("refusing an unsafe replacement literal")
        if classify_ip(new) not in ("ignore", "bad") and "@" not in new and not new.endswith(".example.invalid") and new != "DC=example,DC=invalid":
            raise SystemExit("replacement target is not documentation data")
        if "@" in new and not new.endswith("@example.com"):
            raise SystemExit("email replacement is not example.com")
        seen.add(old)
        lines.append("%s==>%s\n" % (old, new))
    with open(destination, "w", encoding="utf-8") as handle:
        handle.writelines(lines)
    digest = hashlib.sha256(("\n".join(sorted(seen))).encode("utf-8")).hexdigest()[:16]
    print("pcap_blobs=%d" % len(blobs))
    print("public_ips=%d" % public)
    print("private_ips=%d" % private)
    print("emails=%d" % len(emails))
    print("hostnames=%d" % len(hostnames))
    print("directory_names=%d" % len(directory_names))
    print("expressions=%d" % len(lines))
    print("set_sha256_16=%s" % digest)

if __name__ == "__main__":
    main()
PY

# Counts were printed above. The replacement file stays out of the log.
echo "expressions_bytes=$(wc -c < "$expr_file")"

if [[ "$mode" == "plan" ]]; then
  echo "plan only; replacement list deleted. No history was rewritten and nothing was pushed."
  exit 0
fi

if [[ "${SCRUB_HISTORY_CONFIRM:-}" != "yes" ]]; then
  echo "refusing to rewrite without SCRUB_HISTORY_CONFIRM=yes" >&2
  exit 2
fi
if [[ "$(git rev-parse --is-bare-repository)" != "true" ]]; then
  echo "refusing to rewrite a work tree. Use a fresh mirror clone." >&2
  exit 2
fi

head_commit="$(git rev-parse HEAD)"
capture_path="$(git show "$head_commit:tests/data/synthetic_call.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["path"])')"
if git cat-file -e "$head_commit:tests/data/linphone_small.pcap" 2>/dev/null; then
  echo "HEAD still contains tests/data/linphone_small.pcap. Merge the cleanup commit first." >&2
  exit 2
fi
if ! git cat-file -e "$head_commit:$capture_path" 2>/dev/null; then
  echo "HEAD is missing the capture named by tests/data/synthetic_call.json. Merge the cleanup commit first." >&2
  exit 2
fi

if ! command -v git-filter-repo >/dev/null 2>&1 && ! git filter-repo -h >/dev/null 2>&1; then
  echo "git-filter-repo is not on PATH" >&2
  exit 2
fi

filter_repo=(git filter-repo)
if ! git filter-repo -h >/dev/null 2>&1; then
  filter_repo=(git-filter-repo)
fi

echo "rewriting local history. This does not push."
"${filter_repo[@]}" --force \
  --path tests/data/linphone_small.pcap \
  --invert-paths \
  --replace-text "$expr_file" \
  --replace-message "$expr_file"

python3 - "$expr_file" <<'PY'
import subprocess
import sys

expressions = []
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if not line or line.startswith("#") or "==>" not in line:
            continue
        old, _new = line.split("==>", 1)
        expressions.append(old)
if not expressions:
    raise SystemExit("replacement list is empty during verification")

remaining = []
commits = subprocess.check_output(["git", "rev-list", "--all"], text=True).split()
blobs = set()
for commit in commits:
    listing = subprocess.check_output(["git", "ls-tree", "-r", "-z", commit])
    parts = listing.split(b"\0")
    for part in parts:
        if not part:
            continue
        meta, _path = part.split(b"\t", 1)
        blob = meta.split()[2].decode()
        blobs.add(blob)
for blob in blobs:
    data = subprocess.check_output(["git", "cat-file", "blob", blob])
    for old in expressions:
        if old.encode("utf-8") in data:
            remaining.append(old)
            break
if remaining:
    raise SystemExit("verification failed: %d replacement literals are still in history" % len(set(remaining)))
messages = subprocess.check_output(["git", "log", "--all", "--format=%B"], text=True, errors="replace")
for old in expressions:
    if old in messages:
        raise SystemExit("verification failed: a replacement literal is still in a commit message")
print("history_grep=clean literals=%d blobs=%d" % (len(expressions), len(blobs)))
PY

if git rev-list --all --objects | grep -F "tests/data/linphone_small.pcap"; then
  echo "pcap path is still reachable" >&2
  exit 1
fi
echo "pcap_path=gone"

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source . --log-opts="--all" --redact=100 --exit-code 1
  echo "gitleaks=clean"
else
  echo "gitleaks=skipped (not installed)" >&2
  exit 1
fi

if command -v trufflehog >/dev/null 2>&1; then
  trufflehog git "file://$(pwd)" --no-update --results=verified,unknown,unverified --fail > /tmp/scrub-trufflehog.txt
  if [[ -s /tmp/scrub-trufflehog.txt ]]; then
    echo "trufflehog reported findings" >&2
    rm -f /tmp/scrub-trufflehog.txt
    exit 1
  fi
  rm -f /tmp/scrub-trufflehog.txt
  echo "trufflehog=clean"
else
  echo "trufflehog=skipped (not installed)" >&2
  exit 1
fi

echo "local rewrite verified. Nothing was pushed."
echo "Re-add origin yourself (the URL is not printed; it may contain a credential),"
echo "then force-push branch and tag refs. See the comment at the top of this script"
echo "for the GitHub refs/pull/* and Support purge step."
