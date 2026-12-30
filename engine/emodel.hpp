#pragma once

#include "mitigation.hpp"
#include "rtcp.hpp"

#include <string>
#include <utility>
#include <vector>

// ITU-T G.107 (06/2015) transmission rating and estimated MOS for one stream.
// Loudness, noise, and echo stay at the G.107 default values, which give
// R = 93.2 before delay and codec impairment. See docs/csv-and-charts.md.

struct QualityInput {
  std::string codec;
  std::string media_kind;
  uint64_t packets = 0;
  double network_jitter_ms = 0;
  MitigationReport mitigation;
  RtcpReport rtcp;
};

struct QualityReport {
  bool available = false;
  std::string reason;
  double r_factor = 0;
  double mos = 0;
  double ie = 0;
  double bpl = 0;
  double ie_eff = 0;
  double idd = 0;
  double ppl_percent = 0;
  double burst_r = 1;
  std::string loss_source;
  double jitter_ms = 0;
  std::string jitter_source;
  double rtt_seconds = 0;
  std::string rtt_source;
  double one_way_delay_ms = 0;
  double jitter_buffer_ms = 0;
  double packetization_ms = 20;
  std::string packetization_source;
  bool within_model = false;
  std::vector<std::string> notes;
};

QualityReport score_quality(const QualityInput& input);
std::string quality_report_json(const QualityReport& report);
std::string quality_reports_json(const std::vector<std::pair<std::string, QualityReport>>& reports);
std::string quality_reports_csv(const std::vector<std::pair<std::string, QualityReport>>& reports);
