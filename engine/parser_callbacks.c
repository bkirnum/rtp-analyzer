//
//  parser_callbacks.c
//  RTP Analyzer
//
//  Created by Bob Kirnum on 1/4/23.
//

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <assert.h>
#include <unistd.h>

#include "parser_callbacks.h"

// protos for function, it may match @_cdecl("CallbackUpdatePacketsParsed")
void CallbackUpdatePacketsParsed(intptr_t);
void invokeSwiftCallbackUpdatePacketsParsed(intptr_t x) {
    CallbackUpdatePacketsParsed(x);
}

// protos for function, it may match @_cdecl("CallbackFoundNewStream")
void CallbackFoundNewStream(const char*);
void invokeSwiftCallbackFoundNewStream(const char* stream) {
    CallbackFoundNewStream(stream);
}

// protos for function, it may match @_cdecl("CallbackQueryForCodec")
void CallbackQueryForCodec(const char*, const char*);
void invokeSwiftCallbackQueryForCodec(const char* packetInfo, const char* payloadType) {
    CallbackQueryForCodec(packetInfo, payloadType);
}
