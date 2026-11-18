#!/bin/sh
# Relink the browser module against FFmpeg.
#
# The page statically links a slim LGPL-2.1-or-later FFmpeg. To use a modified
# FFmpeg, point FFMPEG_SRC at that tree and run this script. It rebuilds the
# static libraries and relinks web/rtp_detect.js and web/rtp_detect.wasm.
#
#   FFMPEG_SRC=/path/to/FFmpeg sh web/relink-ffmpeg.sh
#
# The configure line and version are in web/build-ffmpeg.sh and web/NOTICE.
set -eu
cd "$(dirname "$0")/.."
FFMPEG_REBUILD=1 sh web/build-ffmpeg.sh
sh web/build.sh web
