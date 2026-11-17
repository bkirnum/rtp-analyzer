#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#ifdef __cplusplus
}
#endif


#ifdef USE_GTK
//Cairo / Pango
#include <pango/pangocairo.h>
#include <gdk/gdk.h>
#include <gdk-pixbuf/gdk-pixbuf.h>

#include "math.h"
#include "gtkapi.h"
#endif

#ifdef linux
//DirectShow / .NET compatibility
#define sscanf_s sscanf

#include <stdbool.h>
#define _MAX_PATH FILENAME_MAX
#define _memicmp(a,b,c) strncasecmp((a),(b),(c))
#define _fullpath(a,b,c) realpath((b),(a))

#include <arpa/inet.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif
#include <libavutil/opt.h>
#include <libavutil/channel_layout.h>
#include <libavutil/samplefmt.h>
#include <libavutil/common.h>
#include <libavutil/mathematics.h>
#include <libswresample/swresample.h>
#include <libavcodec/avcodec.h>
#ifdef __cplusplus
}
#endif


#ifdef __cplusplus
extern "C" {
#endif
#include "parser_callbacks.h"
#ifdef __cplusplus
}
#endif

#include "bitstream.h"
#include "rtptypes.h"
#include "Options.h"
#include "audio_utils.h"
#include "Packet.h"
#include "JitterBuffer.h"
#include "MediaExtractor.h"
#include "MediaExtractors.h"
#include "Container.h"
#include "ContainerWAV.h"
#include "SessionObj.h"
