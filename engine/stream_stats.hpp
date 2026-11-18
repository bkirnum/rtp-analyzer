#pragma once

#include "process.hpp"

#include <cstdint>
#include <string>
#include <vector>

// FFmpeg-free processing of the streams named by the selection API.
// CSV rows follow media_stream::GetStatistics. G.711 linear PCM uses the
// same tables as CG711Obj. Other codecs get the raw RTP payload only;
// decoded audio that needs FFmpeg is left for a later build.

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
  std::string csv_name;
  std::string csv;
  std::string media_name;
  std::vector<uint8_t> media;
  std::string payload_name;
  std::vector<uint8_t> payload;
};

struct MemoryProcessResult {
  std::string error;
  std::vector<StreamSummary> streams;
};

MemoryProcessResult process_selected_streams_buffer(const uint8_t* data, size_t size,
                                                   const std::vector<StreamSelection>& streams);

std::string process_result_json(const MemoryProcessResult& result);
