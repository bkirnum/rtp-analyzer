# Portability notes (July 2025 sources)

Assessment only. The C++ sources were not edited to make this build pass. The Xcode project was not opened; there is no Mac toolchain in this environment.

## Linux build

`engine/CMakeLists.txt` builds a static library, `rtp_analyzer`, with C++20 (GNU dialect, matching the Xcode `gnu++20` setting). It links libpcap, libavcodec, libavutil, and libswresample. Configure out of source (`cmake -S engine -B build`) so generated files do not appear inside `engine/`, which the Xcode project synchronizes.

Host used for the check: g++ 13.3.0, CMake 3.28, libpcap 1.10.4, FFmpeg 6.1.1 (`LIBAVCODEC_VERSION_MAJOR` 60). The default `c++` on that host is Clang 18, which could not link because `libstdc++` for the GCC 14 candidate it selects is not installed. The build used `g++` / `gcc` instead.

### Default configure

Seven translation units fail. The other 24 object files compile, including every codec object, `Packet.cpp`, `MediaExtractor.cpp`, `Options.cpp`, and `parser_callbacks.c`. No static library is produced.

| File | Error |
| --- | --- |
| `bitstream.h` / `bitstream.cpp` | `uint8_t` is used with no `<cstdint>` / `<stdint.h>` |
| `audio_utils.h` / `audio_utils.cpp` | `int16_t` is used with no `<cstdint>` |
| `Container.cpp`, `ContainerWAV.cpp` | `memset` with no `<cstring>` |
| `ContainerIVF.cpp`, `ContainerWAV.cpp` | `memcpy` with no `<cstring>` |
| `SessionObj.cpp` | `ntohs` in the `RFC3833_DURATION` macro with no `<arpa/inet.h>` |
| `pcap_parser.hpp` | `static codec_info& codec_info();` is a GCC `-Wchanges-meaning` error. The method is declared and never defined or called |

These are missing standard headers and one GCC name-lookup rule. They are not Apple APIs. libc++ (what Xcode uses) often exposes `uint8_t`, `int16_t`, `memcpy`, and `memset` through other standard headers, and Apple Clang does not reject the `codec_info` declaration, which is why the same files can still compile in the Mac project.

The only diagnostic from a file that does compile is in `SessionObj.cpp`: `NULL` used in arithmetic (`NULL != (NULL != media_extractor_video_)`).

### With compiler-flag workarounds

`-DRTP_ANALYZER_GCC_WORKAROUNDS=ON` forces `#include <cstdint>`, `<cstring>`, and `<arpa/inet.h>`, and passes `-Wno-changes-meaning`. It does not change the sources. With that flag all 31 translation units compile and `librtp_analyzer.a` links together with libpcap, the three FFmpeg libraries, and stubs for the three Swift callbacks (`CallbackUpdatePacketsParsed`, `CallbackFoundNewStream`, `CallbackQueryForCodec`).

`MediaExtractor.cpp` defines `FFMPEG_5` itself when `LIBAVCODEC_VERSION_MAJOR >= 59`, so FFmpeg 6 uses the channel-layout API (`av_opt_set_chlayout`) without an extra `-D`.

## What is Mac-only

The C++ engine does not call AppKit, Foundation, SwiftUI, or CoreAudio.

Mac-only pieces:

- `apps/macos/RTP Analyzer App/SwiftUI/` — SwiftUI, `NSOpenPanel`, `DispatchQueue`, and the `@_cdecl` callbacks the parser calls back into.
- `pcap_parser_wrapper.mm` / `pcap_parser_wrapper.h` — Objective-C, Foundation, `NSString`.
- The bridging header, entitlements (app sandbox, user-selected read-only files, library-validation disabled), asset catalog, and the two test targets (Swift Testing and XCTest).
- The Xcode project: `SDKROOT = macosx`, deployment target 15.4, Swift 5, hardened runtime, development team `LMQ4N7AAZH`, bundle id `Vonage.RTP-Analyzer-App`. It links `SwiftUI.framework` and the Homebrew FFmpeg 7.1.1 dylibs listed below, and passes `-lpcap`.

`parser_callbacks.c` is portable C. The symbols it calls are defined by the Swift file, so a Linux executable has to provide them (the link check above used stubs).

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

## Detecting streams vs processing them

`pcap_parser::parse` is one pass. There is no separate detect API.

For each packet it parses the link, IP, and UDP/TCP layers (`packet`), reassembles IP fragments and SIP-port TCP segments, then:

1. SIP with SDP creates or updates a `session` and records payload-type to codec mappings.
2. RTP (version 2, and not on a filtered address or port) looks up a session. The codec comes from the SDP map, the static payload-type map, or a blocking `invokeSwiftCallbackQueryForCodec` on the parse thread. `session::insert` then runs `media_stream::Process` immediately: jitter/CSV rows and, unless generation is disabled, decode and WAV/IVF output.
3. RTCP is attached to an existing stream as feedback.

A new stream is reported with `invokeSwiftCallbackFoundNewStream` only after that stream object has been created and the first packet has been processed. `media_stream::GetInfo` already has the fields a candidate list needs (source and destination IP and port, payload type; SSRC is on the packet and stored on the stream but omitted from `GetInfo`). Packet counts and duration are accumulated while writing the CSV, not returned first.

Splitting this is a structural change to `pcap_parser::parse` and to session construction, not a rewrite of the codec objects.

- A detect pass can reuse `packet` parsing and the match rules in `session::belongs_to` and `media_stream::belongs_to`. Stream identity for RTP is source IP, source port, destination IP, destination port, and SSRC, with the existing quirk that a stream still matches when only one of SSRC or payload type changes. There is no suspicious or false-positive flag today. The only RTP gate is version 2 plus the port rules in `Packet.cpp` (both ports above 1023, not 1985, unless `ignore_port_rules_`).
- A process pass is the current `insert` / `Process` / `get_media` path, limited to the keys the user kept, with a codec map filled in before the pass so the parser does not block on `invokeSwiftCallbackQueryForCodec`.
- The awkward part is that `media_stream`'s constructor and `Process` open the output directory, the CSV, and the decoder as soon as the first packet is accepted. A detect-only pass must not construct `media_stream`. `disable_media_generation` and `disable_csv_generation` skip the file writes but still build session and extractor state.
- Codec choice, filter maps, and `global_options_` are process-wide globals, so two passes currently share and then clear that state (`session_manager::reset`).
- For a later WebAssembly UI, the detect pass does not need FFmpeg. The process pass does, for every codec that is not the built-in G.711 tables. libpcap's offline reader, `std::filesystem` output, and the Swift callback boundary all have to become explicit inputs and result objects; the parse loop itself is ordinary C++.
