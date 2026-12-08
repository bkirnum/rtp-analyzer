#pragma once

#include "timing.hpp"

#include <cstdint>
#include <string>
#include <vector>

// Loss-mitigation accounting for one media SSRC.
//
// Wire loss is a primary sequence number inside the media span that never
// arrives as RTP on that SSRC. RTX, ULPFEC, and FlexFEC sequence numbers are
// a different space (or, on the same SSRC, are not media) and do not fill a
// hole. A recovery is in time when it arrives within playout_window_s of the
// NACK that named the sequence, or of the media packet that revealed the gap
// when no NACK named it. The window defaults to kDefaultPlayoutWindowS and is an approximation
// for audio and video, not a measured jitter buffer. FlexFEC uses the SDP
// repair-window (microseconds) as that limit when the session provides one,
// and the playout window otherwise.
//
// Opus in-band FEC (LBRR) is counted when useinbandfec=1. A lost packet is
// recovered when the next sequence arrives in time and the first byte of its
// first SILK frame has the LBRR flag set. That copy is low-bitrate, so the
// Technique is LBRR and the count is recovered_lbrr, not recovered_fec.
// ULPFEC (RFC 5109) counts a loss when one FEC packet's mask covers it and
// every other sequence in that mask is known. A received packet is known. A
// packet recovered by RTX, RED, or an earlier ULPFEC pass is known only when
// that recovery is no later than the playout deadline of the packet being
// repaired. Masks are tried again until nothing further is recovered, the
// same iteration FlexFEC uses for a row and a column.
// FlexFEC counts a loss the same way. A packet recovered by RTX, RED, ULPFEC,
// or an earlier FlexFEC pass is known only when that recovery is no later
// than the deadline of the packet being repaired. That deadline is the SDP
// repair-window when the session provides one, and the playout window
// otherwise. A chained FlexFEC or ULPFEC recovery is held to that deadline
// on the first pass as well. RFC 8627 and flexfec-03 (WebRTC) headers are
// both read. The per-loss Technique for those recoveries is FlexFEC. They
// are included in recovered_fec. A mask with two or more holes still
// recovers nothing.

struct MitigationOptions {
  double playout_window_s = kDefaultPlayoutWindowS;
};

struct MitigationLoss {
  int seq = 0;
  double loss_time_s = 0;
  bool have_nack = false;
  double nack_time_s = 0;
  bool have_recovery = false;
  double recovery_time_s = 0;
  std::string technique;
  std::string basis;
  double delay_s = 0;
  bool late = false;
  bool in_time = false;
};

struct MitigationPoint {
  double t = 0;
  uint32_t wire = 0;
  uint32_t residual = 0;
};

struct MitigationRecovery {
  double t = 0;
  int seq = 0;
  std::string technique;
  double delay_s = 0;
  std::string basis;
  bool late = false;
};

struct MitigationGap {
  double prev_t = 0;
  double t = 0;
  int lost = 0;
  int recovered = 0;
  int late = 0;
  int residual = 0;
};

struct MitigationReport {
  std::string key;
  double playout_window_s = kDefaultPlayoutWindowS;
  bool nack = false;
  bool rtx = false;
  bool red = false;
  bool ulpfec = false;
  bool flexfec = false;
  bool flexfec_decoded = false;
  bool flexfec_repair_window = false;
  double flexfec_repair_window_s = 0;
  bool opus_inband_fec = false;
  bool opus_inband_fec_counted = false;
  uint64_t media_packets = 0;
  uint64_t wire_lost = 0;
  uint64_t nack_packets = 0;
  uint64_t nack_requests = 0;
  uint64_t rtx_received = 0;
  uint64_t recovered_rtx = 0;
  uint64_t recovered_red = 0;
  uint64_t recovered_fec = 0;
  uint64_t recovered_lbrr = 0;
  uint64_t recovered = 0;
  uint64_t late_recoveries = 0;
  uint64_t residual_lost = 0;
  std::vector<std::string> notes;
  std::vector<MitigationPoint> series;
  std::vector<MitigationRecovery> recoveries;
  std::vector<double> rtx_delays_s;
  std::vector<MitigationGap> gaps;
  std::vector<MitigationLoss> losses;
  std::string csv;
};

// One report per selected stream key, in the same order as `stream_keys`.
// `error` is set when the capture itself cannot be read.
std::vector<MitigationReport> analyze_mitigation(const uint8_t* data, size_t size,
                                                 const std::vector<std::string>& stream_keys,
                                                 const MitigationOptions& options,
                                                 std::string& error);

std::string mitigation_report_json(const MitigationReport& report);
std::string mitigation_reports_json(const std::vector<MitigationReport>& reports);
std::string mitigation_reports_csv(const std::vector<MitigationReport>& reports);
