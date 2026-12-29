#pragma once

#include <cstdint>
#include <string>
#include <vector>

// RTCP analysis for the streams named by the selection API.
//
// Sender reports, receiver reports, and the common feedback packets (PLI,
// FIR, and Generic NACK) are correlated to a stream by the media SSRC in
// the stream key. Round-trip time uses the capture clock on both ends.
// The report block is paired with the sender report whose NTP middle 32
// bits equal the block's LSR. RTT is the receiver report capture time,
// minus that sender report capture time, minus DLSR. A block with LSR 0,
// no matching sender report in the capture, or a negative result does not
// produce an RTT sample.
//
// Receiver-reported fraction lost, cumulative lost, and jitter come from
// the last report block whose source SSRC is this stream. Jitter stays in
// RTP timestamp units. The millisecond value uses the stream clock rate.

struct RtcpStreamRef {
  std::string key;
  uint32_t ssrc = 0;
  int clock_rate = 0;
};

struct RtcpMarker {
  double time_seconds = 0;
  std::string kind;
  std::string media_ssrc;
  bool have_rtt = false;
  double rtt_seconds = 0;
  bool have_report = false;
  unsigned fraction_lost = 0;
  int cumulative_lost = 0;
  unsigned jitter = 0;
  std::string detail;
};

struct RtcpReport {
  std::string key;
  uint64_t packets = 0;
  uint64_t sender_reports = 0;
  uint64_t receiver_reports = 0;
  uint64_t pli = 0;
  uint64_t fir = 0;
  uint64_t nack = 0;
  uint64_t rtt_count = 0;
  bool have_rtt = false;
  double rtt_last_seconds = 0;
  double rtt_min_seconds = 0;
  double rtt_max_seconds = 0;
  bool have_receiver_report = false;
  double fraction_lost = 0;
  int cumulative_lost = 0;
  unsigned reported_jitter = 0;
  double reported_jitter_ms = 0;
  std::vector<RtcpMarker> markers;
  std::string csv;
};

// One report per selected stream, in the same order as `streams`.
// `error` is set when the capture itself cannot be read.
std::vector<RtcpReport> analyze_rtcp(const uint8_t* data, size_t size,
                                     const std::vector<RtcpStreamRef>& streams,
                                     std::string& error);

std::string rtcp_report_json(const RtcpReport& report);
std::string rtcp_reports_json(const std::vector<RtcpReport>& reports);
std::string rtcp_reports_csv(const std::vector<RtcpReport>& reports);

// Stream key SSRC, the last `|` field, as a 32-bit value. Returns false
// when the key does not end in an SSRC.
bool rtcp_key_ssrc(const std::string& key, uint32_t& ssrc);
