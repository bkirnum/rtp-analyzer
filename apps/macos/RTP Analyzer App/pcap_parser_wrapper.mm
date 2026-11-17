//
//  pcap_parser_wrapper.m
//  RTP Analyzer
//
//  Created by Bob Kirnum on 12/26/22.
//

#import <Foundation/Foundation.h>

#import "pcap_parser_wrapper.h"
#import "pcap_parser.hpp"


@implementation CodecInfo
@end


@implementation pcap_parser_wrapper
pcap_parser* pcap_parser_;

- (void) parse: (NSString*) filename {
  delete pcap_parser_;
  pcap_parser_ = new (class pcap_parser);
  pcap_parser_->parse(std::string([filename UTF8String]));
}

- (size_t) packets_parsed {
  return pcap_parser_->packets_parsed();
}

- (NSInteger) codecs_size {
  return pcap_parser_->codecs_size();
}
- (NSString*) codec_at_index: (NSInteger)index {
  return [NSString stringWithCString:pcap_parser_->codec_at_index(index).c_str()
                            encoding:[NSString defaultCStringEncoding]];
}

- (void) codec_info_callback: (CodecInfo*) codecInfo {
  codec_info codec_info;
  codec_info.codec = std::string([codecInfo.codec UTF8String]);
  codec_info.payloadType = std::string([codecInfo.payloadType UTF8String]);
  codec_info.disable_source_address = codecInfo.disableSourceAddress;
  codec_info.disable_source_port = codecInfo.disableSourcePort;
  codec_info.disable_dest_address = codecInfo.disableDestAddress;
  codec_info.disable_dest_port = codecInfo.disableDestPort;
  codec_info.use_same_codec_for_same_plt = codecInfo.useSameCodecForSamePlt;
  pcap_parser_->codec_info_callback(codec_info);
}

- (void) enableMediaGeneration {
  pcap_parser_->enable_media_generation();
}
- (void) disableMediaGeneration {
  pcap_parser_->disable_media_generation();
}
- (void) enableCsvGeneration {
  pcap_parser_->enable_csv_generation();
}
- (void) disableCsvGeneration {
  pcap_parser_->disable_csv_generation();
}
- (void) enablePacketArrays {
  pcap_parser_->enable_packet_arrays();
}
- (void) disablePacketArrays {
  pcap_parser_->disable_packet_arrays();
}
@end
