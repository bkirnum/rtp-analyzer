cmake_minimum_required(VERSION 3.16)

# Linux (and other non-Apple) build of the portable C++ core.
# The Xcode app is separate; this target is a static library because the
# Swift @_cdecl callbacks live in the macOS UI.
#
# Configure out of source so build files do not land in this directory
# (the Xcode project synchronizes engine/ and would otherwise see them):
#   cmake -S engine -B build
#   cmake --build build

project(rtp_analyzer_engine LANGUAGES C CXX)

if(CMAKE_BINARY_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  message(FATAL_ERROR
    "Out-of-source build required. Example: cmake -S engine -B build && cmake --build build")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON) # gnu++20, same language mode as the Xcode project
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(AVCODEC REQUIRED IMPORTED_TARGET libavcodec)
pkg_check_modules(AVUTIL REQUIRED IMPORTED_TARGET libavutil)
pkg_check_modules(SWRESAMPLE REQUIRED IMPORTED_TARGET libswresample)
find_package(Threads REQUIRED)

# A default build of the unmodified sources stops in seven translation units
# on GCC/libstdc++ (missing <cstdint>, <cstring>, and <arpa/inet.h>, plus a
# GCC -Wchanges-meaning error on pcap_parser::codec_info). Details are in
# docs/portability.md. The option below applies C++ compiler flags only, so
# the static library can be produced without editing those sources:
#   cmake -S engine -B build -DRTP_ANALYZER_GCC_WORKAROUNDS=ON
option(RTP_ANALYZER_GCC_WORKAROUNDS
  "Force <cstdint>, <cstring>, <arpa/inet.h> and -Wno-changes-meaning so GCC can compile the unmodified sources"
  OFF)
if(RTP_ANALYZER_GCC_WORKAROUNDS)
  string(APPEND CMAKE_CXX_FLAGS " -include cstdint -include cstring -include arpa/inet.h -Wno-changes-meaning")
endif()

add_library(rtp_analyzer STATIC
  AMRWBObj.cpp
  audio_utils.cpp
  av1obj.cpp
  bitstream.cpp
  Container.cpp
  ContainerIVF.cpp
  ContainerWAV.cpp
  EVRCObj.cpp
  G711Obj.cpp
  G722Obj.cpp
  G723Obj.cpp
  G726Obj.cpp
  G729Obj.cpp
  GSMAMRObj.cpp
  GSMFRObj.cpp
  H261Obj.cpp
  H263Obj.cpp
  H264Obj.cpp
  iLBCObj.cpp
  MediaExtractor.cpp
  MPEG4VideoObj.cpp
  Options.cpp
  OpusObj.cpp
  Packet.cpp
  parser_callbacks.c
  pcap_parser.cpp
  RedObj.cpp
  SessionObj.cpp
  SpeexObj.cpp
  VP8Obj.cpp
  VP9Obj.cpp
)

target_include_directories(rtp_analyzer PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

target_link_libraries(rtp_analyzer PUBLIC
  PkgConfig::PCAP
  PkgConfig::AVCODEC
  PkgConfig::AVUTIL
  PkgConfig::SWRESAMPLE
  Threads::Threads
)

# MediaExtractor.cpp selects the FFmpeg 5+ channel-layout API itself when
# LIBAVCODEC_VERSION_MAJOR >= 59. No extra compile definition is required.
