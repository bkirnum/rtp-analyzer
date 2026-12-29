# RTP Analyzer

RTP Analyzer is an interactive RTP stream analyzer. The browser page is a WebAssembly build of a C++ engine: open a packet capture, and the page finds the RTP streams, charts them, and shows how loss was mitigated.

It detects congestion and loss bursts, and it measures how NACK, RTX, RED, ULPFEC, and FlexFEC reduce residual loss. Audio that is not encrypted can be decoded and played. Video streams get the same stats and charts.

![RTP Analyzer in the browser, loaded with a synthetic capture. The page shows a PCMU stream, NACK and RTX recovery, and charts with a congestion event and a loss burst.](docs/images/analyzer.png)

The capture in that screenshot is synthetic. The addresses are the documentation range from RFC 5737 (`192.0.2.0/24`). It is not from a call.

## Privacy

Detection, stats, charts, and audio decode all run locally in the browser. The capture is not uploaded.

## Run it locally

Emscripten’s `emcc` has to be on your `PATH`. The first command builds a small LGPL FFmpeg (audio decoders only) once. The second builds the WebAssembly module.

```sh
sh web/build-ffmpeg.sh
sh web/build.sh
python3 -m http.server 8000
```

Open http://localhost:8000/web/ and use **Open .pcap**.

**Load synthetic sample** reads the capture path from `../tests/data/synthetic_call.json`, so the page has to be served from `web/` with `tests/data` beside it. The generator `tests/data/make_synthetic_call.py` reads that same manifest. `tests/data/generate_scenario.py` reads a scenario under `tests/data/scenarios` and the matching manifest entry, then writes a pcap and the SDP (and, with `--update` or `--rtp-detect`, expected detect metrics from `rtp_detect`).

[`.github/workflows/pages.yml`](.github/workflows/pages.yml) builds the WebAssembly app, generates the synthetic capture, and deploys the site with `actions/deploy-pages` on every push to `main`, and when the workflow is run by hand. Pull requests build the same site artifact and do not deploy. The published app is under `web/`, and the generated manifest and capture are under `tests/data/`, so the sample button’s relative requests stay inside the project site. `/rtp-analyzer/` redirects to `web/`. Asset URLs are relative, so the project site works from the `/rtp-analyzer/` subpath. In the repository settings, set Pages → Source to **GitHub Actions**. On a private repository, GitHub Pages may require a paid plan.

## Tests

The native tools need CMake, a C++20 compiler, libpcap, and FFmpeg (`libavcodec`, `libavutil`, `libswresample`). On Ubuntu:

```sh
sudo apt-get install cmake pkg-config g++ ffmpeg libpcap-dev libavcodec-dev libavutil-dev libswresample-dev
CC=gcc CXX=g++ cmake -S engine -B build
cmake --build build --parallel
```

`rtp_detect` does not link FFmpeg. `rtp_process` does. [docs/portability.md](docs/portability.md) is the Linux and macOS build note.

Then, from the repository root, the same checks as [`.github/workflows/engine.yml`](.github/workflows/engine.yml):

```sh
capture=$(python3 tests/data/synthetic_call_manifest.py)
python3 tests/check_static_payload_table.py
python3 tests/check_rtpmap_clock.py
python3 tests/check_fixture_names.py
python3 tests/check_synthetic_call_manifest.py
python3 tests/check_pcap_hygiene.py
python3 tests/check_pcap_builders.py
python3 tests/check_enforcement_gaps.py
python3 tests/check_timing_constants.py
python3 tests/check_nack_loop.py
python3 tests/check_attempt_recording.py
python3 tests/check_synthetic_call.py build/rtp_detect "$capture"
python3 tests/check_synthetic_rtp.py build/rtp_detect
python3 tests/check_scenarios.py build/rtp_detect
python3 tests/check_sdp_parse.py build/rtp_detect
python3 tests/check_process.py build/rtp_process "$capture"
python3 tests/check_process_robust.py build/rtp_process
python3 tests/check_opus_stereo.py build/rtp_process build/stream_json
python3 tests/check_opus_csv.py build/rtp_process
python3 tests/check_chart_csv.py build/rtp_process
python3 tests/check_clock_rate.py build/rtp_detect build/stream_json
python3 tests/check_mitigation.py build/stream_json build/rtp_process
node tests/check_charts.js
node tests/check_reopen_capture.js
```

`node tests/check_charts.js` uses synthetic rows only. The WebAssembly job in that workflow rebuilds `web/rtp_detect.js` and checks it against the native tools, including `tests/check_chart_wasm.py` and `tests/check_mitigation.py`.

## What you get

For each stream you keep, the page reports packets, loss, sequence errors, duplicates, out-of-order packets, jitter (including an RFC 3550 estimate), clock drift, duration, and bitrate. Simulcast layers on the same port are separate streams, so those stats stay per layer. Charts plot RTP time against capture time, sequence gaps, and inter-arrival jitter, and they shade congestion and loss bursts. A mitigation chart shows wire loss against what NACK, RTX, RED, ULPFEC, and FlexFEC still leave behind. An RTCP chart shows round-trip time and keyframe requests from sender reports, receiver reports, PLI, FIR, and NACK.

SRTP payloads are not decrypted. EVS and EVRC decoding is not supported yet. Video is stats, charts, a CSV, and the raw payload.

Column-by-column CSV and JSON documentation, and how to read each chart, is in [docs/csv-and-charts.md](docs/csv-and-charts.md).

## Layout

- `engine/` — C++ core. `engine/CMakeLists.txt` builds the library, `rtp_detect`, and `rtp_process`.
- `tools/` — CLI entry points for detection and for processing a selection.
- `web/` — the browser page. `web/NOTICE` and `web/build-ffmpeg.sh` cover the LGPL FFmpeg link.
- `apps/macos/` — SwiftUI front end and the Xcode project.
- `tests/` — native, WebAssembly, and chart checks.
- `docs/csv-and-charts.md` — CSV columns, JSON fields, and the charts.
- `docs/portability.md` — compilers, third-party libraries, and what is Mac-only.

## License

[MIT](LICENSE). Copyright 2026 Robert Kirnum.

The WebAssembly build links [FFmpeg](https://ffmpeg.org/) under the LGPL. See [web/NOTICE](web/NOTICE).
