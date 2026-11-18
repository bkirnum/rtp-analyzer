# RTP Analyzer

Post-processes Wireshark and other pcap captures. It finds RTP streams, splits them, and writes a CSV per stream from capture timestamps and RTP header fields (used mainly for jitter) plus a media file when the payload is not encrypted.

The tree is the July 2025 macOS app ("RTP Analyzer App") and its C++ engine. The engine sources match that drop, plus the standard headers required to compile with GCC and Apple Clang.

## Layout

- `engine/` — C++ core: pcap parsing, RTP/SIP packet decode, sessions, jitter buffer, WAV/IVF containers, and the codec objects. `engine/CMakeLists.txt` builds the full library (needs FFmpeg) and `rtp_detect`, a detection tool that does not.
- `tools/rtp_detect.cpp` — CLI for the detection pass: `rtp_detect <file.pcap> [--json]`.
- `tools/rtp_process.cpp` — CLI harness for processing a selection: `rtp_process --select selection.json capture.pcap -o outdir`.
- `web/` — browser page that runs detection and the FFmpeg-free stats pass in WebAssembly. The pcap stays on the machine. FFmpeg decoding is not in this page yet.

## Browser page

The page is static. GitHub Pages is not set up: a private repository needs a paid plan for that. To try it locally, build the WebAssembly module once (Emscripten’s `emcc` must be on your PATH), then serve the repo root:

```sh
# Emscripten on PATH. Builds FFmpeg n6.1.1 (LGPL, audio decoders only) once.
sh web/build-ffmpeg.sh
sh web/build.sh
python3 -m http.server 8000
```

Open http://localhost:8000/web/ . Use **Open .pcap**, or **Load Linphone sample** when the server’s root is this repository. Tick the streams to keep and pick a codec when SDP did not supply one. **Process** runs only those streams and shows packet, loss, sequence, duplicate, out-of-order, duration, and jitter figures. Audio streams also play and download a WAV. G.711 WAV samples match the linear PCM `rtp_process` writes. EVS and EVRC show “decoding not supported yet”. Video stays a CSV and raw payload. **Export selection JSON** is still the `rtp_process --select` input. Unticked rows are left out. `web/NOTICE` and `web/relink-ffmpeg.sh` cover the LGPL FFmpeg link.
- `apps/macos/` — SwiftUI front end, Objective-C++ wrapper, unit/UI test targets, and the Xcode project. The app target synchronizes `engine/` so those sources stay in the Mac build. `detect.cpp` is excluded from that target so it is not linked with the app.
- `docs/portability.md` — Linux build result, Mac-only pieces, third-party libraries, leftover Dialogic/IPP comments, and how detection and processing fit together.
- `tests/data/linphone_small.pcap` — first 776 packets of a 2012 Linphone lab capture, used by `tests/check_linphone_small.py`. Keep committed captures to one or two small files.

There is no license file yet.
