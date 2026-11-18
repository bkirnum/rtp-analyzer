#!/bin/sh
# Build the detect engine to WebAssembly. Requires Emscripten (emcc) on PATH.
set -eu
cd "$(dirname "$0")/.."
out="${1:-web}"
mkdir -p "$out"
em++ -std=c++20 -O2 \
  -DRTP_ANALYZER_NO_LIBPCAP \
  -I engine -I engine/wasm \
  engine/detect.cpp engine/Packet.cpp engine/Options.cpp engine/pcap_file.cpp \
  engine/selection.cpp engine/stream_stats.cpp \
  web/detect_wasm.cpp \
  -s MODULARIZE=1 \
  -s EXPORT_NAME=createRtpDetect \
  -s ENVIRONMENT=web,node \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s EXPORTED_FUNCTIONS='["_rtp_detect_json","_rtp_process_json","_malloc","_free"]' \
  -s EXPORTED_RUNTIME_METHODS='["cwrap","UTF8ToString","HEAPU8","wasmMemory"]' \
  -o "$out/rtp_detect.js"
echo "wrote $out/rtp_detect.js"
