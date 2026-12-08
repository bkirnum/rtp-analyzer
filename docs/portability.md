# Portability notes

The Xcode project has not been opened here; there is no Mac toolchain in this environment. The engine sources now include the headers GCC requires, which Apple Clang accepts as well.

## Linux build

`engine/CMakeLists.txt` builds a static library, `rtp_analyzer`, with C++20 (GNU dialect, matching the Xcode `gnu++20` setting). It links libpcap, libavcodec, libavutil, and libswresample. Configure out of source (`cmake -S engine -B build`) so generated files do not appear inside `engine/`, which the Xcode project synchronizes. `.github/workflows/engine.yml` runs that build on `ubuntu-latest`.

A clean configure, with no extra compiler flags, compiles all 31 translation units and produces `librtp_analyzer.a`. Host used for the GCC check: g++ 13.3.0, CMake 3.28, libpcap 1.10.4, FFmpeg 6.1.1 (`LIBAVCODEC_VERSION_MAJOR` 60). Set `CC=gcc` and `CXX=g++` when the default `c++` is Clang and the matching `libstdc++` development files are not installed. The same sources also compile with Clang 18 and libc++, the standard library Apple Clang uses. The Xcode project itself was not built.

The includes that make that build succeed on both GCC and Apple Clang:

- `bitstream.h` includes `<cstddef>` and `<cstdint>` (`size_t`, `uint8_t`).
- `audio_utils.h` includes `<cstdint>` (`int16_t`).
- `Container.cpp`, `ContainerIVF.cpp`, and `ContainerWAV.cpp` include `<cstring>` (`memset`, `memcpy`).
- `SessionObj.cpp` includes `<arpa/inet.h>` for `ntohs` in the `RFC3833_DURATION` macro. That header is present on Linux and macOS.

`pcap_parser.hpp` no longer declares `static codec_info& codec_info()`. The method was never defined or called, and the declaration was a GCC `-Wchanges-meaning` error because it reused the `codec_info` type name.

`SessionObj.cpp` still warns that `NULL` is used in arithmetic (`NULL != (NULL != media_extractor_video_)`). That warning is unchanged.

`MediaExtractor.cpp` defines `FFMPEG_5` itself when `LIBAVCODEC_VERSION_MAJOR >= 59`, so FFmpeg 5 and newer use the channel-layout API (`av_opt_set_chlayout`) without an extra `-D`. The destructor frees the codec with `avcodec_free_context()` only. `avcodec_close()` is not declared in FFmpeg 8 (libavcodec 62), which is what `ubuntu-latest` provides. `avcodec_free_context()` already closes the codec on older FFmpeg as well.

## What is Mac-only

The C++ engine does not call AppKit, Foundation, SwiftUI, or CoreAudio.

Mac-only pieces:

- `apps/macos/RTP Analyzer App/SwiftUI/` — SwiftUI, `NSOpenPanel`, `DispatchQueue`, and the `@_cdecl` callbacks the parser calls back into.
- `pcap_parser_wrapper.mm` / `pcap_parser_wrapper.h` — Objective-C, Foundation, `NSString`.
- The bridging header, entitlements (app sandbox, user-selected read-only files, library-validation disabled), asset catalog, and the two test targets (Swift Testing and XCTest).
- The Xcode project: `SDKROOT = macosx`, deployment target 15.4, Swift 5, hardened runtime, development team `LMQ4N7AAZH`, bundle id `com.kirnum.RTPAnalyzer`. The unit-test bundle id is `com.kirnum.RTPAnalyzerTests` and the UI-test bundle id is `com.kirnum.RTPAnalyzerUITests`. It links `SwiftUI.framework` and the Homebrew FFmpeg 7.1.1 dylibs listed below, and passes `-lpcap`.

`parser_callbacks.c` is portable C. The symbols it calls are defined by the Swift file, so a Linux executable has to provide `CallbackUpdatePacketsParsed`, `CallbackFoundNewStream`, and `CallbackQueryForCodec`. The static library does not.

`engine/headers.h` is not included by any translation unit. Under `USE_GTK` it includes GTK, Pango/Cairo, and a `gtkapi.h` that is not in the tree. It also includes the FFmpeg headers unconditionally. Nothing defines `USE_GTK` in the Xcode project.

## Third-party dependencies

- **libpcap** — `pcap_open_offline` / `pcap_next_ex` in `pcap_parser.cpp`, and `pcap.h` from `Packet.cpp`. Homebrew search paths in the Xcode project are `/opt/homebrew/include` and `/opt/homebrew/opt/libpcap`.
- **FFmpeg** — `libavcodec`, `libavutil`, and `libswresample` are included by `MediaExtractor.h`. Decode goes through `avcodec_find_decoder_by_name` for `pcm_alaw`, `pcm_mulaw`, `g723_1`, `g722`, `g729`, `opus`, `evrc`, `gsm`, `amrnb`, `amrwb`, `g726`, and `ilbc`. The Xcode project also links `libavformat`, `libavdevice`, `libavfilter`, `libpostproc`, and `libswscale`, and references these Homebrew Cellar dylibs from FFmpeg 7.1.1_3: `libavcodec.61.19.101`, `libavutil.59.39.100`, `libavformat.61.7.100`, `libavdevice.61.3.100`, `libavfilter.10.4.100`. Those dylib paths are absolute `/opt/homebrew/Cellar/ffmpeg/7.1.1_3/lib/...` so they still resolve after the project moved under `apps/macos/`. The old paths were `../../../../opt/homebrew/...`, which only worked when the `.xcodeproj` directory was four levels below the filesystem root.
- **Opus and Speex** — no `libopus` or `libspeex`. Opus is the FFmpeg decoder named `opus`. Speex has a depacketizer object and no entry in the FFmpeg name map, so it does not open a decoder.
- **G.711** — `G711Obj.cpp` has its own µ-law/A-law tables and does not need a library for that path. The FFmpeg map still lists `pcm_alaw` / `pcm_mulaw`.

FFmpeg's `evrc` name is not a stock libavcodec decoder. That shows up at runtime (`avcodec_find_decoder_by_name` returns null), not at compile time.

## Dialogic DSP framework

No Dialogic headers or libraries are in the tree (nothing like `g723api.h`, `gsmamrapi.h`, `ilbcapi.h`, or `usc.h`), and nothing is linked against a Dialogic DSP framework. The live decode path is FFmpeg plus the G.711 tables. The following disabled remnants were left in place:

- `G723Obj.cpp`, inside `#if 0`: `g723Params`, `G723_VADON`, and a comment `G723_FRM_VOICE`. That is the shape of the old Dialogic/Intel G.723.1 codec API.
- `iLBCObj.cpp`, inside `#if 0`: `params_.bitRate` with `ILBC_BITRATE_13300` and `ILBC_BITRATE_15200`.
- `G711Obj.cpp`: commented `ippsMuLawToLin_8u16s` / `ippsALawToLin_8u16s`.
- `SessionObj.cpp`, inside `#if 0`: `IppStatus`, `ippsAbs_16s`, `ippsMean_16s_Sfs`.
- `ContainerWAV.cpp`: commented `ippsInterleave_16s` and `ippsSwapBytes_16u_I`.

Those `ipps*` calls are Intel IPP, which the Dialogic media stack was built on. They are comments or `#if 0`, not compiled, and the IPP headers are not present.

`GSMAMRObj.cpp` has a large `#if 0` block of AMR frame-size and bit-reordering tables. That is disabled 3GPP-style reordering data, not a Dialogic header.

`pcap_parser.hpp` comments that mention `dialog.sample_rate_value_` are a UI dialog, not Dialogic Corporation. A commented `WaitForSingleObject` in `pcap_parser.cpp` is a Windows leftover.

## Xcode project after the move

Checked without opening Xcode:

- The app, tests, entitlements, and bridging header stayed next to `RTP Analyzer App.xcodeproj`, so `CODE_SIGN_ENTITLEMENTS` and `SWIFT_OBJC_BRIDGING_HEADER` still point at `RTP Analyzer App/...`.
- The bridging header now imports `pcap_parser_wrapper.h` from the same directory. It used to import `C++ Sources/pcap_parser_wrapper.h`.
- `engine/` is a `PBXFileSystemSynchronizedRootGroup` with `sourceTree = SOURCE_ROOT` and `path = "../../engine"`. From `apps/macos` that is the repo `engine/` directory. The app target's `fileSystemSynchronizedGroups` includes it, and `HEADER_SEARCH_PATHS` includes `$(SRCROOT)/../../engine` so the wrapper's `#import "pcap_parser.hpp"` resolves. Sibling `#include "Packet.h"` style includes still resolve from the including file's directory.
- `CMakeLists.txt` is a membership exception so it is not copied into the app bundle.
- The shared scheme's `ReferencedContainer` is `container:RTP Analyzer App.xcodeproj`, which is relative to the scheme inside the project bundle.

`xcuserdata`, `.DS_Store`, `__MACOSX`, and the `.idea` CLion project were not imported.

## Detection pass

`detect_rtp_streams` in `engine/detect.hpp` scans a capture and returns candidate rows. It does not construct `media_stream`, open output files, or call the codec UI callback. The `rtp_detect` executable links `Packet.cpp`, `Options.cpp`, and libpcap only. It does not link FFmpeg. The Xcode app target excludes `detect.cpp` because that file defines its own copies of the globals `Packet.cpp` expects from `SessionObj.cpp`.

Each row has a stable `key` a later process pass can accept:

- RTP: `udp|<src_ip>:<src_port>|<dst_ip>:<dst_port>|<ssrc>`
- STUN, DTLS, or other non-RTP the packet parser still labeled as RTP: the same form with `stun`, `dtls`, or `other` in place of the SSRC

RTP rows are one per 4-tuple plus SSRC. Codec text comes from SIP/SDP (`codec_source` `sdp`) when the destination port matches an `m=` port, otherwise from the same static payload-type map the process path uses (`static_pt`), otherwise `unknown`. `selected_by_default` is false when `suspicious` is set. Flags include `few_packets`, `seq_non_monotonic`, `seq_erratic`, `ts_non_monotonic`, `rtcp_reserved_pt`, `stun`, `dtls`, `rtp_version`, and `not_rtp`.

The existing `pcap_parser::parse` process path is unchanged.

`process_selected_streams` takes that key list plus an optional codec override (`name/clock` or `name/clock/channels`, for example `opus/48000/2`). Only selected RTP streams are written. A key that was not detected is an error. A selected stream with no SDP codec and no override is an error. The CLI is `rtp_process --select selection.json capture.pcap -o outdir`. JSON selection is `{"streams":[{"key":"...","codec":"PCMU/8000"}]}`. `codec` may be omitted when SDP already names the stream.

The path, stream keys, and ports are `tests/data/synthetic_call.json`. `tests/data/make_synthetic_call.py` reads that manifest and generates the capture. It is two SIP messages plus two PCMU streams on payload type 0, two H.264 streams on payload type 102, and three RTCP receiver reports. Addresses are the RFC 5737 documentation ranges. Detection labels all four streams from SIP SDP. `tests/check_synthetic_call.py` checks those four keys and packet counts, and checks that the committed file matches the generator. Keep committed captures synthetic.

The browser page in `web/` compiles this detect library with Emscripten and reads the capture with `pcap_file.cpp` (classic pcap and a basic pcapng reader) instead of libpcap. `rtp_detect --memory` uses that same reader. The native default path still calls libpcap.

`process_selected_streams_buffer` in `engine/stream_stats.cpp` reuses `parse_selection_json` and writes the same CSV rows as `media_stream::GetStatistics`. For a clear Opus stream both paths append the TOC columns from `engine/opus_toc.hpp` (coding mode, bandwidth, effective sample rate, frame duration, and channel count). A port SDP marked `RTP/SAVP` or `RTP/SAVPF` is encrypted. The tool has no SRTP decryptor, so that stream's CSV does not gain those columns. G.711 linear PCM uses `g711_tables.hpp`, the same tables `CG711Obj` uses when FFmpeg has no parser. The browser module also links a slim LGPL FFmpeg (see `web/NOTICE`) and `engine/audio_decode.cpp` turns audio payloads into WAV. PCMU and PCMA WAV files are those table samples in a WAV header, so they match native `rtp_process`. Video objects are not in the WebAssembly link. Native `rtp_process` writes the same TOC columns. Its scan now keeps the SDP encryption flag and applies it before the first packet, so an encrypted stream skips those columns and skips decode, matching the macOS parse path.

## Detecting streams vs processing them

`pcap_parser::parse` is still one pass and is unchanged. `detect_rtp_streams` is the separate detect API.

For each packet the process path parses the link, IP, and UDP/TCP layers (`packet`), reassembles IP fragments and SIP-port TCP segments, then:

1. SIP with SDP creates or updates a `session` and records payload-type to codec mappings.
2. RTP (version 2, and not on a filtered address or port) looks up a session. The codec comes from the SDP map, the static payload-type map, or a blocking `invokeSwiftCallbackQueryForCodec` on the parse thread. `session::insert` then runs `media_stream::Process` immediately: jitter/CSV rows and, unless generation is disabled, decode and WAV/IVF output.
3. RTCP is attached to an existing stream as feedback.

A new stream is reported with `invokeSwiftCallbackFoundNewStream` only after that stream object has been created and the first packet has been processed. `media_stream::GetInfo` already has the fields a candidate list needs (source and destination IP and port, payload type; SSRC is on the packet and stored on the stream but omitted from `GetInfo`). Packet counts and duration are accumulated while writing the CSV, not returned first.

Splitting this is a structural change to `pcap_parser::parse` and to session construction, not a rewrite of the codec objects.

- Detection reuses `packet` parsing and the same port rules (both ports above 1023, not 1985, unless `ignore_port_rules_`). It groups RTP by source IP, source port, destination IP, destination port, and SSRC. The process path's `belongs_to` still has the quirk that a stream matches when only one of SSRC or payload type changes.
- Native `rtp_process` is still the `insert` / `Process` / `get_media` path, and it accepts the detection keys. The WebAssembly stats path accepts the same keys without constructing `media_stream`.
- `media_stream`'s constructor and `Process` open the output directory, the CSV, and the decoder as soon as the first packet is accepted. Detection does not construct `media_stream`. `disable_media_generation` and `disable_csv_generation` skip the file writes on the process path but still build session and extractor state.
- Codec choice, filter maps, and `global_options_` are process-wide globals, so two passes currently share and then clear that state (`session_manager::reset`).
- The detect pass and the stats/CSV pass do not need FFmpeg. G.711 PCM uses the built-in tables. Every other codec still needs FFmpeg to produce the decoded media file. libpcap's offline reader, `std::filesystem` output, and the Swift callback boundary are explicit inputs and result objects on the WebAssembly stats path.
