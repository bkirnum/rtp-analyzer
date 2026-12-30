#pragma once

#include "emodel.hpp"
#include "mitigation.hpp"
#include "process.hpp"
#include "rtcp.hpp"

#include <cstdint>
#include <string>
#include <vector>

// Stats for the streams named by the selection API. CSV rows follow
// media_stream::GetStatistics, including Opus TOC columns when that stream's
// payload is in the clear. G.711 linear PCM uses the same tables as
// CG711Obj. Audio streams also produce a WAV: G.711 from those tables, other
// audio from the slim LGPL FFmpeg build linked into the WebAssembly module.

struct DtmfEvent {
  unsigned event = 0;
  std::string digit;
  unsigned volume = 0;
  unsigned duration = 0;
  bool end = false;
};

struct StreamSummary {
  std::string key;
  std::string codec;
  std::string media_kind;
  uint64_t packets = 0;
  uint64_t lost_packets = 0;
  uint64_t sequence_errors = 0;
  uint64_t duplicates = 0;
  uint64_t out_of_order = 0;
  double duration_seconds = 0;
  double network_jitter_seconds = 0;
  double network_jitter_rtp_clock = 0;
  double network_jitter_ms = 0;
  double rfc3550_jitter_rtp_clock = 0;
  double rfc3550_jitter_ms = 0;
  double drift_seconds = 0;
  double average_bitrate_kbps = 0;
  uint64_t payload_bytes = 0;
  int clock_rate = 0;
  // RFC 4566 rtpmap third field. Empty when the rtpmap omits encoding parameters.
  std::string encoding_parameters;
  std::string csv_name;
  std::string csv;
  std::string media_name;
  std::vector<uint8_t> media;
  std::string payload_name;
  std::vector<uint8_t> payload;
  std::string decode_status;
  std::string decode_message;
  std::string wav_name;
  std::vector<uint8_t> wav;
  int wav_sample_rate = 0;
  int wav_channels = 0;
  MitigationReport mitigation;
  RtcpReport rtcp;
  QualityReport quality;
  std::vector<DtmfEvent> dtmf_events;
};

struct MemoryProcessResult {
  std::string error;
  std::vector<StreamSummary> streams;
};

MemoryProcessResult process_selected_streams_buffer(const uint8_t* data, size_t size,
                                                   const std::vector<StreamSelection>& streams);

std::string process_result_json(const MemoryProcessResult& result);
