# RTP Analyzer

Post-processes Wireshark and other pcap captures. It finds RTP streams, splits them, and writes a CSV per stream from capture timestamps and RTP header fields (used mainly for jitter) plus a media file when the payload is not encrypted.

## Why use RTP Analyzer

Use it to analyze and debug network problems that degrade media quality in WebRTC and SIP/VoIP calls.

Choppy, robotic, or dropped audio and video often come from packet loss, jitter, reordering, duplicates, or clock drift. Take a Wireshark or tcpdump capture. The tool finds the RTP streams, reading codecs from SIP/SDP when the capture has it. Well-known payload types such as PCMU are recognized without SDP, and you can assign a codec to any stream SDP did not name. Keep the streams that are the call, and leave the rest out.

For each selected stream it reports packets, loss, sequence errors, duplicates, out-of-order packets, jitter (the browser summary includes an RFC 3550 estimate), clock drift, duration, and bitrate. It writes a CSV of the per-packet capture timestamps and RTP header fields for graphing. When the payload is unencrypted and the codec is supported, it also produces decoded audio you can play.

The packet stats and the decoded audio answer different questions. Loss, jitter, reordering, and drift describe the network. A clean timeline with bad audio points at the endpoint or the codec. Run both directions of a call as separate streams, or run the same check on a capture from before a network change and one from after.

The browser page does this in WebAssembly. The capture is read locally and is not uploaded.

Limits today: SRTP-encrypted media cannot be decoded. EVS and EVRC decoding is not supported yet. Video streams get stats, a CSV, and the raw payload only.

Opus streams whose payload is in the clear add five columns to each per-packet CSV row, taken from that packet's TOC byte (RFC 6716 section 3.1). They sit after Average Bitrate (kbps) and before the RFC2833 columns. The values can change from packet to packet:

- **Opus Coding Mode** — `SILK`, `hybrid`, or `CELT`.
- **Opus Bandwidth** — `NB`, `MB`, `WB`, `SWB`, or `FB`.
- **Opus Sample Rate (Hz)** — `8000`, `12000`, `16000`, `24000`, or `48000`, the effective audio bandwidth from the TOC. The RTP timestamp clock stays 48 kHz.
- **Opus Frame Duration (ms)** — `2.5`, `5`, `10`, `20`, `40`, or `60`, the duration of one frame from the TOC configuration. A packet that carries several frames still reports that frame size.
- **Opus Channels** — `1` or `2`, from the TOC stereo bit.

A payload is in the clear when SDP did not mark the media port as SRTP. An `m=` line with `RTP/SAVP` or `RTP/SAVPF` (including `UDP/TLS/RTP/SAVPF`) is encrypted. `RTP/AVP` and `RTP/AVPF` are clear, and so is a stream with no SDP. The tool does not decrypt SRTP, so an encrypted Opus stream keeps the ordinary audio CSV and these columns are omitted. Other codecs are unchanged. The native tool and the browser module use the same columns.

Every CSV column, the detect and process JSON fields (`clock_rate`, `encoding_parameters`, and the rest), and how to read each in-app chart are in [docs/csv-and-charts.md](docs/csv-and-charts.md).

The tree is the July 2025 macOS app ("RTP Analyzer App") and its C++ engine. The engine sources match that drop, plus the standard headers required to compile with GCC and Apple Clang.

## Layout

- `engine/` — C++ core: pcap parsing, RTP/SIP packet decode, sessions, jitter buffer, WAV/IVF containers, and the codec objects. `engine/CMakeLists.txt` builds the full library (needs FFmpeg) and `rtp_detect`, a detection tool that does not.
- `tools/rtp_detect.cpp` — CLI for the detection pass: `rtp_detect <file.pcap> [--json]`.
- `tools/rtp_process.cpp` — CLI harness for processing a selection: `rtp_process --select selection.json capture.pcap -o outdir`.
- `web/` — browser page that runs detection, per-stream stats, and audio decode in WebAssembly. The pcap stays on the machine.

## Browser page

The page is static. GitHub Pages is not set up: a private repository needs a paid plan for that. To try it locally, build the WebAssembly module once (Emscripten’s `emcc` must be on your PATH), then serve the repo root:

```sh
# Emscripten on PATH. Builds FFmpeg n6.1.1 (LGPL, audio decoders only) once.
sh web/build-ffmpeg.sh
sh web/build.sh
python3 -m http.server 8000
```

Open http://localhost:8000/web/ . Use **Open .pcap**, or **Load Linphone sample** when the server’s root is this repository. Tick the streams to keep and pick a codec when SDP did not supply one. **Process** runs only those streams and shows packet, loss, sequence, duplicate, out-of-order, duration, and jitter figures, plus charts of RTP time against capture time, sequence gaps, and inter-arrival jitter. Video jitter also has a per-frame view. Congestion and loss bursts are shaded on those charts, and a list above the tabs zooms to the event you click. The charts read the same per-packet columns as the CSV. [docs/csv-and-charts.md](docs/csv-and-charts.md) is the column list and the chart guide. Audio streams also play and download a WAV. G.711 WAV samples match the linear PCM `rtp_process` writes. EVS and EVRC show “decoding not supported yet”. Video stays charts, a CSV, and a raw payload. **Export selection JSON** is still the `rtp_process --select` input. Unticked rows are left out. `web/NOTICE` and `web/relink-ffmpeg.sh` cover the LGPL FFmpeg link.
- `apps/macos/` — SwiftUI front end, Objective-C++ wrapper, unit/UI test targets, and the Xcode project. The app target synchronizes `engine/` so those sources stay in the Mac build. `detect.cpp` is excluded from that target so it is not linked with the app.
- `docs/csv-and-charts.md` — every CSV column, the detect and process JSON fields, how to read the in-app charts, and how to register another chart.
- `docs/portability.md` — Linux build result, Mac-only pieces, third-party libraries, leftover Dialogic/IPP comments, and how detection and processing fit together.
- `tests/data/linphone_small.pcap` — first 776 packets of a 2012 Linphone lab capture, used by `tests/check_linphone_small.py`. Keep committed captures to one or two small files.

There is no license file yet.
