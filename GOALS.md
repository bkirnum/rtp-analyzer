# rtp-analyzer project goals

How we know the project, and each part of it, is succeeding.

## Overall
Make it fast and easy to find out why a call sounds bad: drop in a capture, see where the media went wrong, and trust the answer.

Success looks like:
- Someone can load the public site (https://bkirnum.github.io/rtp-analyzer/), open the synthetic sample, and understand the results without reading code.
- Results are correct: every supported behavior is covered by a synthetic scenario with expected output, and CI is green on `main`.
- The project stays safe to keep public: zero real captures committed.
- It stays cheap to maintain as a hobby: most features land in one PR with at most one round of review fixes.

## Subsystems

### Engine (C++, native)
- Correctly parses pcap captures and separates RTP streams (SSRC, simulcast layers, handovers).
- Reports jitter, loss, and timing per stream.
- Decodes and resynthesizes DTMF (RFC 2833/4733) at the right clock rate for the stream, including 48 kHz Opus.
- Measure: CTest and all `tests/check_*.py` guards pass; clean build with zero warnings.

### Web app (WebAssembly + Pages)
- Gives the same answers as the native engine.
- The sample capture always loads on the live site.
- Measure: `rtp_detect.wasm` matches a fresh rebuild; Pages build passes; the sample loads.

### Test fixtures
- Cover every supported feature with synthetic scenarios only.
- Measure: every scenario is in the manifest; no non-documentation IP addresses appear in fixtures.

## Roadmap (open backlog, in no set order)
- #11 RTCP and RTT analysis
- #12 E-model R-factor and estimated MOS
- #13 Interactive jitter-buffer simulator in the web app
- #14 Video frame and keyframe diagnostics
- #15 Drag-and-drop, synced chart zoom, and report export
- #16 SRTP header-only mode and optional local SDES decrypt
- Bob picks the order; Engineering Lead starts the next one only when usage is under the pacing line or Bob OKs going over.
