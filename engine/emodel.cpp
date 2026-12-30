#include "emodel.hpp"

#include <cmath>
#include <cstdio>
#include <iomanip>
#include <sstream>

namespace {

std::string json_escape(const std::string& text) {
  std::string out;
  out.push_back('"');
  for (unsigned char ch : text) {
    switch (ch) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (ch < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
          out += buf;
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string format_fixed(double value) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(6) << value;
  return out.str();
}

std::string csv_escape(const std::string& text) {
  if (text.find_first_of(",\"\n") == std::string::npos) return text;
  std::string out = "\"";
  for (char ch : text) {
    if (ch == '"') out += "\"\"";
    else out.push_back(ch);
  }
  out.push_back('"');
  return out;
}

// G.107 default rating when every planning parameter is at its default.
constexpr double kDefaultR = 93.2;
// G.107 Table 1, default delay-sensitivity class.
constexpr double kDelaySensitivity = 1.0;
constexpr double kMinPerceivableDelayMs = 100.0;
// Assumed packet time. The capture's own pacing is not used, so this stays
// an explicit default rather than a measured mouth-to-ear delay.
constexpr double kAssumedPacketizationMs = 20.0;
// Jitter-buffer delay used only to place jitter into the G.107 absolute delay.
// Two times the measured jitter is an estimate, not a measured buffer.
constexpr double kJitterBufferFactor = 2.0;

struct CodecPlan {
  double ie = 0;
  double bpl = 0;
  bool have_bpl = false;
};

bool codec_plan(const std::string& codec, CodecPlan& plan, std::string& reason) {
  const auto slash = codec.find('/');
  const std::string name = slash == std::string::npos ? codec : codec.substr(0, slash);
  if (name == "PCMU" || name == "PCMA") {
    // ITU-T G.113 (09/2024) Table I.4, G.711, 10 ms, no PLC.
    plan.ie = 0;
    plan.bpl = 4.3;
    plan.have_bpl = true;
    return true;
  }
  if (name == "G729") {
    // ITU-T G.113 (09/2024) Table I.4, G.729 Annex A with Annex B, 20 ms.
    plan.ie = 11;
    plan.bpl = 19.0;
    plan.have_bpl = true;
    return true;
  }
  if (name == "G723") {
    // ITU-T G.113 (09/2024) Table I.4, G.723.1 with Annex A, 30 ms.
    plan.ie = 15;
    plan.bpl = 16.1;
    plan.have_bpl = true;
    return true;
  }
  if (name == "GSM" || name == "GSM-FR") {
    // ITU-T G.113 (09/2024) Table I.1, GSM 06.10 full rate. Table I.4 has no Bpl.
    // selection.cpp accepts both GSM/8000 and GSM-FR/8000 for this codec.
    plan.ie = 20;
    plan.have_bpl = false;
    return true;
  }
  reason = "no ITU-T G.113 narrowband Ie and Bpl planning values for " + (name.empty() ? codec : name);
  return false;
}

double burst_ratio(const MitigationReport& mitigation, double ppl_percent) {
  if (mitigation.residual_lost == 0 || ppl_percent <= 0) return 1.0;
  uint64_t bursts = 0;
  for (const MitigationGap& gap : mitigation.gaps) {
    if (gap.residual > 0) bursts += 1;
  }
  if (bursts == 0) return 1.0;
  const double mean_burst = static_cast<double>(mitigation.residual_lost) / static_cast<double>(bursts);
  const double p = ppl_percent / 100.0;
  const double random_burst = p < 1.0 ? 1.0 / (1.0 - p) : mean_burst;
  if (random_burst <= 0) return 1.0;
  const double ratio = mean_burst / random_burst;
  return ratio < 1.0 ? 1.0 : ratio;
}

double delay_impairment(double ta_ms) {
  if (ta_ms <= kMinPerceivableDelayMs) return 0;
  const double x = std::log(ta_ms / kMinPerceivableDelayMs) / std::log(2.0);
  const double six = 6.0 * kDelaySensitivity;
  const double first = std::pow(1.0 + std::pow(x, six), 1.0 / six);
  const double second = std::pow(1.0 + std::pow(x / 3.0, six), 1.0 / six);
  return 25.0 * (first - 3.0 * second + 2.0);
}

double mos_from_r(double r) {
  if (r < 0) return 1.0;
  if (r > 100) return 4.5;
  return 1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7.0e-6;
}

}  // namespace

QualityReport score_quality(const QualityInput& input) {
  QualityReport report;
  report.packetization_ms = kAssumedPacketizationMs;
  report.packetization_source = "assumed";
  report.burst_r = 1.0;
  report.loss_source = "none";
  report.jitter_source = "none";
  report.rtt_source = "assumed";
  report.rtt_seconds = 0;

  if (input.media_kind != "audio") {
    report.reason = "R-factor and MOS are computed for audio streams only";
    return report;
  }

  CodecPlan plan;
  if (!codec_plan(input.codec, plan, report.reason)) return report;
  report.ie = plan.ie;
  report.bpl = plan.bpl;

  const uint64_t received = input.packets;
  const uint64_t residual = input.mitigation.residual_lost;
  if (received + residual > 0) {
    report.ppl_percent = 100.0 * static_cast<double>(residual) / static_cast<double>(received + residual);
    report.loss_source = "residual";
  } else if (input.rtcp.have_receiver_report) {
    report.ppl_percent = input.rtcp.fraction_lost * 100.0;
    report.loss_source = "rtcp";
    report.notes.push_back("Packet loss uses the RTCP receiver fraction because the capture has no media packets to count.");
  } else {
    report.reason = "packet loss is missing";
    return report;
  }

  if (report.ppl_percent > 0 && !plan.have_bpl) {
    report.reason = "packet loss is present and ITU-T G.113 Table I.4 has no Bpl for this codec";
    return report;
  }

  report.burst_r = burst_ratio(input.mitigation, report.ppl_percent);
  if (input.network_jitter_ms > 0 || input.packets > 0) {
    // A clean stream can report a tiny negative jitter from timestamp rounding.
    report.jitter_ms = input.network_jitter_ms > 0 ? input.network_jitter_ms : 0;
    report.jitter_source = "capture";
  } else if (input.rtcp.have_receiver_report) {
    report.jitter_ms = input.rtcp.reported_jitter_ms;
    report.jitter_source = "rtcp";
  }

  if (input.rtcp.have_rtt) {
    report.rtt_seconds = input.rtcp.rtt_last_seconds;
    report.rtt_source = "measured";
  } else {
    report.rtt_seconds = 0;
    report.rtt_source = "assumed";
    report.notes.push_back("RTT is assumed to be 0 s, the ITU-T G.107 default absolute delay, because the capture has no usable RTCP round-trip sample.");
  }

  report.jitter_buffer_ms = kJitterBufferFactor * report.jitter_ms;
  report.one_way_delay_ms = (report.rtt_seconds * 1000.0) / 2.0 + report.jitter_buffer_ms + report.packetization_ms;
  report.idd = delay_impairment(report.one_way_delay_ms);

  const double burst = report.burst_r > 0 ? report.burst_r : 1.0;
  if (report.ppl_percent <= 0 || !plan.have_bpl) {
    report.ie_eff = plan.ie;
  } else {
    report.ie_eff = plan.ie + (95.0 - plan.ie) * report.ppl_percent / (report.ppl_percent / burst + plan.bpl);
  }

  report.r_factor = kDefaultR - report.idd - report.ie_eff;
  report.mos = mos_from_r(report.r_factor);
  report.within_model = report.ppl_percent <= 20.0 && !(report.burst_r > 2.0 && report.ppl_percent >= 2.0);
  if (report.ppl_percent > 20.0) {
    report.notes.push_back("Packet loss is above the ITU-T G.107 permitted range of 20 percent.");
  }
  if (report.burst_r > 2.0 && report.ppl_percent >= 2.0) {
    report.notes.push_back("Burst ratio above 2 is outside the ITU-T G.107 validity note when packet loss is at least 2 percent.");
  }
  if (plan.have_bpl && plan.bpl < 16.0 && report.burst_r > 1.0) {
    report.notes.push_back("ITU-T G.113 recommends the burst-ratio term only when Bpl is at least 16.");
  }
  report.notes.push_back("Packetization delay is assumed to be 20 ms.");
  report.notes.push_back("Jitter-buffer delay is estimated as twice the measured jitter.");
  report.available = true;
  return report;
}

std::string quality_report_json(const QualityReport& report) {
  std::ostringstream out;
  out << "{\"available\":" << (report.available ? "true" : "false");
  out << ",\"reason\":" << json_escape(report.reason);
  out << ",\"r_factor\":" << format_fixed(report.r_factor);
  out << ",\"mos\":" << format_fixed(report.mos);
  out << ",\"ie\":" << format_fixed(report.ie);
  out << ",\"bpl\":" << format_fixed(report.bpl);
  out << ",\"ie_eff\":" << format_fixed(report.ie_eff);
  out << ",\"idd\":" << format_fixed(report.idd);
  out << ",\"ppl_percent\":" << format_fixed(report.ppl_percent);
  out << ",\"burst_r\":" << format_fixed(report.burst_r);
  out << ",\"loss_source\":" << json_escape(report.loss_source);
  out << ",\"jitter_ms\":" << format_fixed(report.jitter_ms);
  out << ",\"jitter_source\":" << json_escape(report.jitter_source);
  out << ",\"rtt_seconds\":" << format_fixed(report.rtt_seconds);
  out << ",\"rtt_source\":" << json_escape(report.rtt_source);
  out << ",\"one_way_delay_ms\":" << format_fixed(report.one_way_delay_ms);
  out << ",\"jitter_buffer_ms\":" << format_fixed(report.jitter_buffer_ms);
  out << ",\"packetization_ms\":" << format_fixed(report.packetization_ms);
  out << ",\"packetization_source\":" << json_escape(report.packetization_source);
  out << ",\"within_model\":" << (report.within_model ? "true" : "false");
  out << ",\"notes\":[";
  for (size_t i = 0; i < report.notes.size(); ++i) {
    if (i) out << ",";
    out << json_escape(report.notes[i]);
  }
  out << "]}";
  return out.str();
}

std::string quality_reports_json(const std::vector<std::pair<std::string, QualityReport>>& reports) {
  std::ostringstream out;
  out << "[";
  for (size_t i = 0; i < reports.size(); ++i) {
    if (i) out << ",";
    out << "{\"key\":" << json_escape(reports[i].first) << ",\"quality\":" << quality_report_json(reports[i].second) << "}";
  }
  out << "]\n";
  return out.str();
}

std::string quality_reports_csv(const std::vector<std::pair<std::string, QualityReport>>& reports) {
  std::ostringstream out;
  out << "Stream Key, Available, R-factor, MOS, Loss Percent, Burst Ratio, RTT (s), RTT Source, Reason\n";
  for (const auto& item : reports) {
    const QualityReport& report = item.second;
    out << csv_escape(item.first) << ", " << (report.available ? "yes" : "no") << ", ";
    if (report.available) {
      out << format_fixed(report.r_factor) << ", " << format_fixed(report.mos) << ", "
          << format_fixed(report.ppl_percent) << ", " << format_fixed(report.burst_r) << ", "
          << format_fixed(report.rtt_seconds) << ", " << report.rtt_source;
    } else {
      out << ", , , , , ";
    }
    out << ", " << csv_escape(report.reason) << "\n";
  }
  return out.str();
}
