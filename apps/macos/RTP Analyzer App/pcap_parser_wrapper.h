//
//  pcap_parser_wrapper.h
//  RTP Analyzer
//
//  Created by Bob Kirnum on 12/26/22.
//

#ifndef pcap_parser_wrapper_h
#define pcap_parser_wrapper_h

#import <Foundation/Foundation.h>

@interface CodecInfo : NSObject

@property NSString* codec;
@property NSString* payloadType;
@property bool disableSourceAddress;
@property bool disableSourcePort;
@property bool disableDestAddress;
@property bool disableDestPort;
@property bool useSameCodecForSamePlt;

@end


@interface pcap_parser_wrapper : NSObject
- (void) parse: (NSString*) filename;
- (size_t) packets_parsed;

- (NSInteger) codecs_size;
- (NSString*) codec_at_index: (NSInteger) index;

- (void) codec_info_callback: (CodecInfo*) codecInfo;

- (void) enableMediaGeneration;
- (void) disableMediaGeneration;
- (void) enableCsvGeneration;
- (void) disableCsvGeneration;
- (void) enablePacketArrays;
- (void) disablePacketArrays;
@end

#endif /* pcap_parser_wrapper_h */
