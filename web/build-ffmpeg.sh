#!/bin/sh
# Build a slim LGPL FFmpeg for WebAssembly. No GPL, no non-free, audio decoders only.
# The static libraries land in $FFMPEG_PREFIX (default: $HOME/ffmpeg-wasm-prefix).
# Re-running is a no-op when that prefix already holds this version.
set -eu

version=n6.1.1
prefix="${FFMPEG_PREFIX:-$HOME/ffmpeg-wasm-prefix}"
src="${FFMPEG_SRC:-/tmp/ffmpeg-src/FFmpeg}"

if [ "${FFMPEG_REBUILD:-}" = "1" ]; then
  rm -rf "$prefix"
fi
if [ -f "$prefix/lib/libavcodec.a" ] && [ -f "$prefix/FFMPEG_VERSION" ] && [ "$(cat "$prefix/FFMPEG_VERSION")" = "$version" ]; then
  echo "FFmpeg $version already installed in $prefix"
  exit 0
fi

if ! command -v emconfigure >/dev/null 2>&1; then
  echo "emconfigure is not on PATH. Source emsdk_env.sh first." >&2
  exit 1
fi

if [ ! -x "$src/configure" ]; then
  mkdir -p "$(dirname "$src")"
  git clone --depth 1 --branch "$version" https://github.com/FFmpeg/FFmpeg.git "$src"
fi

jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
cd "$src"
make distclean >/dev/null 2>&1 || true

# Audio decoders only. Video, avformat, avdevice, filters, and assembly stay off.
# pthreads stay off so the page does not need SharedArrayBuffer.
emconfigure ./configure \
  --prefix="$prefix" \
  --target-os=none \
  --disable-all \
  --disable-network \
  --disable-autodetect \
  --disable-pthreads \
  --disable-w32threads \
  --disable-os2threads \
  --disable-asm \
  --disable-debug \
  --disable-doc \
  --disable-programs \
  --disable-avdevice \
  --disable-avfilter \
  --disable-swscale \
  --disable-postproc \
  --disable-avformat \
  --enable-avcodec \
  --enable-avutil \
  --enable-swresample \
  --enable-decoder=opus,adpcm_g722,g729,g723_1,amrnb,amrwb,gsm,adpcm_g726,ilbc,pcm_alaw,pcm_mulaw \
  --cc=emcc \
  --cxx=em++ \
  --ar=emar \
  --ranlib=emranlib \
  --nm=emnm \
  --extra-cflags="-O2"

emmake make -j"$jobs"
emmake make install
printf '%s\n' "$version" > "$prefix/FFMPEG_VERSION"
echo "installed FFmpeg $version to $prefix"
