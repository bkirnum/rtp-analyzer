#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Stable id for one RTP direction. rtp_detect prints this as `key`.
// A later process pass selects streams with this exact string.
inline std::string make_rtp_stream_key(const std::string& src_ip, int src_port,
                                       const std::string& dst_ip, int dst_port,
                                       const std::string& ssrc) {
  return "udp|" + src_ip + ":" + std::to_string(src_port) + "|" + dst_ip + ":" + std::to_string(dst_port) + "|" + ssrc;
}

// Detection only. It does not construct media_stream, open output files,
// decode media, or call the UI codec callback.
//
// A later process pass should accept the stable `key` of each candidate:
//   rtp:  udp|<src_ip>:<src_port>|<dst_ip>:<dst_port>|<ssrc>
//   stun: udp|<src_ip>:<src_port>|<dst_ip>:<dst_port>|stun
//   dtls: udp|<src_ip>:<src_port>|<dst_ip>:<dst_port>|dtls
//   other non-RTP the packet parser still labeled as RTP (version != 2):
//         udp|<src_ip>:<src_port>|<dst_ip>:<dst_port>|other
// SSRC is the parser's "0x........" text. Real RTP is one candidate per
// 4-tuple plus SSRC. STUN, DTLS, and other non-RTP are one candidate per
// 4-tuple so a changing transaction id does not explode into one row per packet.

struct PayloadTypeInfo {
  int pt = -1;
  std::string codec;
  std::string codec_source;  // "sdp", "static_pt", or "unknown"
  uint64_t packets = 0;
};

struct StreamFlag {
  std::string name;
  std::string reason;
};

struct RtpCandidate {
  std::string key;
  std::string transport;
  std::string src_ip;
  int src_port = 0;
  std::string dst_ip;
  int dst_port = 0;
  std::string ssrc;
  std::string kind;  // "rtp", "stun", "dtls", or "other"
  std::string codec;
  std::string codec_source;
  std::vector<PayloadTypeInfo> payload_types;
  uint64_t packet_count = 0;
  double first_timestamp = 0;
  double last_timestamp = 0;
  double duration_seconds = 0;
  int seq_first = -1;
  int seq_last = -1;
  uint64_t sequence_gaps = 0;
  int64_t packets_lost_estimate = 0;
  bool jitter_known = false;
  double jitter_seconds = 0;
  int clock_rate = 0;
  // RFC 4566 rtpmap third field. Empty when the rtpmap omits encoding parameters.
  std::string encoding_parameters;
  uint64_t rtcp_packets = 0;
  // "one-byte", "two-byte", or "mixed" when the RTP parser recognized
  // RFC 8285 header extensions on this stream; empty otherwise.
  std::string extension_form;
  // Set when this candidate carried RTP padding. Probe bytes are padding-only
  // packets. Padding bytes are a trailer on a packet that also has media.
  // Neither is media. Bitrate is bytes*8/duration, or 0 when duration is 0.
  // probe_bytes, padding_bytes, and media_bytes count RTP payload only, without headers.
  uint64_t media_bytes = 0;
  uint64_t probe_bytes = 0;
  uint64_t padding_bytes = 0;
  uint64_t padding_malformed = 0;
  double media_bitrate_bps = 0;
  double probe_bitrate_bps = 0;
  std::vector<StreamFlag> flags;
  bool suspicious = false;
  bool selected_by_default = true;
};

struct DetectResult {
  std::string error;
  uint64_t packets_read = 0;
  uint64_t sip_packets = 0;
  uint64_t rtp_packets = 0;
  uint64_t rtcp_packets = 0;
  uint64_t stun_packets = 0;
  uint64_t dtls_packets = 0;
  std::vector<RtpCandidate> candidates;
};

DetectResult detect_rtp_streams(const std::string& filename);
// Same detection as detect_rtp_streams, reading a classic pcap or pcapng
// image from memory. Used by the WebAssembly build, which has no libpcap.
DetectResult detect_rtp_streams_buffer(const uint8_t* bytes, size_t size);
std::string candidates_to_json(const DetectResult& result);
std::string candidates_to_table(const DetectResult& result);
