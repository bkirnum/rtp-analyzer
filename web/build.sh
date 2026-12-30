#!/bin/sh
# Build the browser engine. Requires Emscripten on PATH and the slim FFmpeg
# from web/build-ffmpeg.sh (FFMPEG_PREFIX, default $HOME/ffmpeg-wasm-prefix).
set -eu
cd "$(dirname "$0")/.."
out="${1:-web}"
prefix="${FFMPEG_PREFIX:-$HOME/ffmpeg-wasm-prefix}"
if [ ! -f "$prefix/lib/libavcodec.a" ]; then
  echo "missing $prefix/lib/libavcodec.a" >&2
  echo "Run: sh web/build-ffmpeg.sh" >&2
  exit 1
fi
mkdir -p "$out"
em++ -std=c++20 -O2 \
  -DRTP_ANALYZER_NO_LIBPCAP \
  -I engine -I engine/wasm -I "$prefix/include" \
  engine/detect.cpp engine/Packet.cpp engine/Options.cpp engine/pcap_file.cpp \
  engine/selection.cpp engine/stream_stats.cpp engine/audio_decode.cpp engine/audio_utils.cpp engine/mitigation.cpp engine/rtcp.cpp engine/emodel.cpp \
  web/detect_wasm.cpp \
  "$prefix/lib/libavcodec.a" \
  "$prefix/lib/libswresample.a" \
  "$prefix/lib/libavutil.a" \
  -s MODULARIZE=1 \
  -s EXPORT_NAME=createRtpDetect \
  -s ENVIRONMENT=web,node \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s EXPORTED_FUNCTIONS='["_rtp_detect_json","_rtp_process_json","_malloc","_free"]' \
  -s EXPORTED_RUNTIME_METHODS='["cwrap","UTF8ToString","HEAPU8","wasmMemory"]' \
  -o "$out/rtp_detect.js"
echo "wrote $out/rtp_detect.js"
