//
//  parser_callbacks.h
//  RTP Analyzer
//
//  Created by Bob Kirnum on 12/30/22.
//

#ifndef parser_callbacks_h
#define parser_callbacks_h

#include <stdint.h>

extern void invokeSwiftCallbackUpdatePacketsParsed(intptr_t x);
extern void invokeSwiftCallbackFoundNewStream(const char* info);
extern void invokeSwiftCallbackQueryForCodec(const char* packetInfo, const char* payloadType);

#endif /* parser_callbacks_h */
