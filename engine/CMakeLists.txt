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

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(
    $<$<COMPILE_LANGUAGE:CXX>:-Werror=switch>
    $<$<COMPILE_LANGUAGE:CXX>:-Werror=unused-const-variable>
  )
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(AVCODEC REQUIRED IMPORTED_TARGET libavcodec)
pkg_check_modules(AVUTIL REQUIRED IMPORTED_TARGET libavutil)
pkg_check_modules(SWRESAMPLE REQUIRED IMPORTED_TARGET libswresample)
find_package(Threads REQUIRED)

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
  selection.cpp
  SessionObj.cpp
  SpeexObj.cpp
  VP8Obj.cpp
  VP9Obj.cpp
  process.cpp
  mitigation.cpp
  rtcp.cpp
  emodel.cpp
  stream_stats.cpp
  audio_decode.cpp
  pcap_file.cpp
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

# Detection does not link FFmpeg. It reuses Packet.cpp / Options.cpp and
# supplies its own copies of the globals those files expect from SessionObj.
add_library(rtp_detect_core STATIC
  detect.cpp
  Packet.cpp
  Options.cpp
  pcap_file.cpp
)
target_include_directories(rtp_detect_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(rtp_detect_core PUBLIC PkgConfig::PCAP Threads::Threads)

add_executable(rtp_detect "${CMAKE_CURRENT_SOURCE_DIR}/../tools/rtp_detect.cpp")
target_link_libraries(rtp_detect PRIVATE rtp_detect_core)

add_executable(padding_test "${CMAKE_CURRENT_SOURCE_DIR}/../tests/padding_test.cpp")
target_link_libraries(padding_test PRIVATE rtp_detect_core)

add_executable(packet_test "${CMAKE_CURRENT_SOURCE_DIR}/../tests/packet_test.cpp")
target_link_libraries(packet_test PRIVATE rtp_detect_core)

add_executable(rtp_process "${CMAKE_CURRENT_SOURCE_DIR}/../tools/rtp_process.cpp")
target_link_libraries(rtp_process PRIVATE rtp_analyzer)

# Same JSON as the WebAssembly process export, for tests that do not run emcc.
add_executable(stream_json
  "${CMAKE_CURRENT_SOURCE_DIR}/../tests/stream_json_main.cpp"
  selection.cpp
  stream_stats.cpp
  audio_decode.cpp
  audio_utils.cpp
  mitigation.cpp
  rtcp.cpp
  emodel.cpp
)

add_executable(tone_generator_test
  "${CMAKE_CURRENT_SOURCE_DIR}/../tests/tone_generator_test.cpp"
  audio_utils.cpp
)
target_include_directories(tone_generator_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(stream_json PRIVATE
  rtp_detect_core
  PkgConfig::AVCODEC
  PkgConfig::AVUTIL
  PkgConfig::SWRESAMPLE
)

execute_process(
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/data/synthetic_call_manifest.py"
  OUTPUT_VARIABLE SYNTHETIC_CALL_PATH
  OUTPUT_STRIP_TRAILING_WHITESPACE
  RESULT_VARIABLE SYNTHETIC_CALL_STATUS
)
if(NOT SYNTHETIC_CALL_STATUS EQUAL 0 OR SYNTHETIC_CALL_PATH STREQUAL "")
  message(FATAL_ERROR "Read the capture path from tests/data/synthetic_call.json")
endif()
set(SYNTHETIC_CALL_PCAP "${CMAKE_CURRENT_SOURCE_DIR}/../${SYNTHETIC_CALL_PATH}")

enable_testing()
add_test(
  NAME static_payload_table
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_static_payload_table.py"
)
add_test(
  NAME rtpmap_clock_field
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_rtpmap_clock.py"
)
add_test(
  NAME fixture_names
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_fixture_names.py"
)
add_test(
  NAME synthetic_call_manifest
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_synthetic_call_manifest.py"
)
add_test(
  NAME pcap_hygiene
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_pcap_hygiene.py"
)
add_test(
  NAME pcap_builders
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_pcap_builders.py"
)
add_test(
  NAME telephone_event
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_telephone_event.py"
)
add_test(
  NAME ssrc_helpers
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_ssrc_helpers.py"
)
add_test(
  NAME pages_sample
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_pages_sample.py"
)
add_test(
  NAME enforcement_gaps
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_enforcement_gaps.py"
)
add_test(
  NAME timing_constants
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_timing_constants.py"
)
add_test(
  NAME nack_loop
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_nack_loop.py"
)
add_test(
  NAME attempt_recording
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_attempt_recording.py"
)
add_test(
  NAME synthetic_call
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_synthetic_call.py"
          "$<TARGET_FILE:rtp_detect>"
          "${SYNTHETIC_CALL_PCAP}"
)
add_test(
  NAME synthetic_rtp
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_synthetic_rtp.py"
          "$<TARGET_FILE:rtp_detect>"
)
add_test(
  NAME synthetic_scenarios
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_scenarios.py"
          "$<TARGET_FILE:rtp_detect>"
)
add_test(
  NAME padding_accounting
  COMMAND "$<TARGET_FILE:padding_test>"
)
add_test(
  NAME packet_parsing
  COMMAND "$<TARGET_FILE:packet_test>"
)
add_test(
  NAME tone_generator
  COMMAND "$<TARGET_FILE:tone_generator_test>"
)
add_test(
  NAME sdp_parse
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_sdp_parse.py"
          "$<TARGET_FILE:rtp_detect>"
)
add_test(
  NAME process_selected
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_process.py"
          "$<TARGET_FILE:rtp_process>"
          "${SYNTHETIC_CALL_PCAP}"
)
add_test(
  NAME process_robust
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_process_robust.py"
          "$<TARGET_FILE:rtp_process>"
)
add_test(
  NAME opus_stereo_duration
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_opus_stereo.py"
          "$<TARGET_FILE:rtp_process>"
          "$<TARGET_FILE:stream_json>"
)
add_test(
  NAME opus_toc_csv
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_opus_csv.py"
          "$<TARGET_FILE:rtp_process>"
)
add_test(
  NAME chart_csv
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_chart_csv.py"
          "$<TARGET_FILE:rtp_process>"
)
add_test(
  NAME clock_rate
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_clock_rate.py"
          "$<TARGET_FILE:rtp_detect>"
          "$<TARGET_FILE:stream_json>"
)
add_test(
  NAME loss_mitigation
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/../tests/check_mitigation.py"
          "$<TARGET_FILE:stream_json>"
          "$<TARGET_FILE:rtp_process>"
)
