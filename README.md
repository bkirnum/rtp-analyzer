# RTP Analyzer

Post-processes Wireshark and other pcap captures. It finds RTP streams, splits them, and writes a CSV per stream from capture timestamps and RTP header fields (used mainly for jitter) plus a media file when the payload is not encrypted.

The tree is the July 2025 macOS app ("RTP Analyzer App") and its C++ engine. The engine sources match that drop, plus the standard headers required to compile with GCC and Apple Clang.

## Layout

- `engine/` — C++ core: pcap parsing, RTP/SIP packet decode, sessions, jitter buffer, WAV/IVF containers, and the codec objects. `engine/CMakeLists.txt` is a Linux static-library build.
- `apps/macos/` — SwiftUI front end, Objective-C++ wrapper, unit/UI test targets, and the Xcode project. The app target synchronizes `engine/` so those sources stay in the Mac build.
- `docs/portability.md` — Linux build result, Mac-only pieces, third-party libraries, leftover Dialogic/IPP comments, and how detection and processing are coupled today.

There is no license file yet.
