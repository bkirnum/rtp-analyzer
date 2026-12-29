#include "rtcp.hpp"

#include "Packet.h"
#include "pcap_file.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace {

uint16_t read_be16(const uint8_t* data) {
  return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

uint32_t read_be32(const uint8_t* data) {
  return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
         (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
}

std::string hex_ssrc(uint32_t ssrc) {
  char text[11];
  std::snprintf(text, sizeof(text), "0x%08x", ssrc);
  return text;
}

std::string json_escape(const std::string& text) {
  std::string out = "\"";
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
    }
  }
  out.push_back('"');
  return out;
}

std::string format_fixed(double value) {
  char text[64];
  std::snprintf(text, sizeof(text), "%.6f", value);
  return text;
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

const uint8_t* udp_payload(const std::shared_ptr<packet>& parsed, size_t& size) {
  size = 0;
  auto udp = parsed->user_datagram_protocol();
  if (!udp || !parsed->data()) return nullptr;
  const size_t start = static_cast<size_t>(udp->start()) + static_cast<size_t>(udp->size());
  if (start > parsed->size()) return nullptr;
  size = parsed->size() - start;
  return parsed->data() + start;
}

bool is_stun(const uint8_t* payload, size_t size) {
  return size >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xa4 && payload[7] == 0x42;
}

bool is_dtls(const uint8_t* payload, size_t size) {
  return size >= 13 && payload[0] >= 20 && payload[0] <= 23;
}

bool is_rtcp_type(uint8_t second) {
  return second == 192 || second == 193 || second == 195 || (second >= 200 && second <= 207);
}

uint32_t ntp_middle(uint32_t seconds, uint32_t fraction) {
  return (seconds << 16) | (fraction >> 16);
}

int signed_24(uint32_t value) {
  value &= 0x00ffffffu;
  if (value & 0x00800000u) return static_cast<int>(value) - 0x01000000;
  return static_cast<int>(value);
}

struct ReportBlock {
  uint32_t source_ssrc = 0;
  unsigned fraction_lost = 0;
  int cumulative_lost = 0;
  unsigned jitter = 0;
  uint32_t lsr = 0;
  uint32_t dlsr = 0;
};

bool read_block(const uint8_t* data, size_t size, size_t offset, ReportBlock& block) {
  if (offset + 24 > size) return false;
  block.source_ssrc = read_be32(data + offset);
  block.fraction_lost = data[offset + 4];
  block.cumulative_lost = signed_24(read_be32(data + offset + 4) & 0x00ffffffu);
  block.jitter = read_be32(data + offset + 12);
  block.lsr = read_be32(data + offset + 16);
  block.dlsr = read_be32(data + offset + 20);
  return true;
}

struct ParsedRtcp {
  double capture_time = 0;
  uint8_t packet_type = 0;
  uint8_t fmt = 0;
  uint32_t sender_ssrc = 0;
  uint32_t media_ssrc = 0;
  bool have_sender = false;
  bool have_media = false;
  std::vector<ReportBlock> blocks;
  std::vector<uint32_t> fir_ssrcs;
  unsigned nack_pid = 0;
  unsigned nack_blp = 0;
  bool have_nack_fci = false;
  uint32_t ntp_lsr = 0;
};

void parse_compound(const uint8_t* payload, size_t size, double capture_time, std::vector<ParsedRtcp>& out) {
  size_t offset = 0;
  while (offset + 4 <= size) {
    const uint8_t first = payload[offset];
    const uint8_t version = static_cast<uint8_t>(first >> 6);
    if (version != 2) return;
    const bool padding = (first & 0x20) != 0;
    const uint8_t fmt = static_cast<uint8_t>(first & 0x1f);
    const uint8_t packet_type = payload[offset + 1];
    if (!is_rtcp_type(packet_type)) return;
    const uint16_t length_words = read_be16(payload + offset + 2);
    const size_t packet_bytes = (static_cast<size_t>(length_words) + 1u) * 4u;
    if (packet_bytes < 4 || offset + packet_bytes > size) return;
    size_t body_bytes = packet_bytes;
    if (padding) {
      const uint8_t pad = payload[offset + packet_bytes - 1];
      if (pad == 0 || pad > body_bytes - 4) return;
      body_bytes -= pad;
    }

    ParsedRtcp item;
    item.capture_time = capture_time;
    item.packet_type = packet_type;
    item.fmt = fmt;
    const uint8_t* body = payload + offset;
    const unsigned rc = fmt;

    if (packet_type == 200 || packet_type == 201) {
      const size_t header = packet_type == 200 ? 28u : 8u;
      if (body_bytes < header) return;
      item.sender_ssrc = read_be32(body + 4);
      item.have_sender = true;
      if (packet_type == 200) {
        item.ntp_lsr = ntp_middle(read_be32(body + 8), read_be32(body + 12));
      }
      size_t block_at = header;
      for (unsigned i = 0; i < rc; ++i) {
        ReportBlock block;
        if (!read_block(body, body_bytes, block_at, block)) return;
        item.blocks.push_back(block);
        block_at += 24;
      }
    } else if (packet_type == 205 && fmt == 1) {
      if (body_bytes < 12) return;
      item.sender_ssrc = read_be32(body + 4);
      item.media_ssrc = read_be32(body + 8);
      item.have_sender = true;
      item.have_media = true;
      if (body_bytes >= 16) {
        item.nack_pid = read_be16(body + 12);
        item.nack_blp = read_be16(body + 14);
        item.have_nack_fci = true;
      }
    } else if (packet_type == 206 && fmt == 1) {
      if (body_bytes < 12) return;
      item.sender_ssrc = read_be32(body + 4);
      item.media_ssrc = read_be32(body + 8);
      item.have_sender = true;
      item.have_media = true;
    } else if (packet_type == 206 && fmt == 4) {
      if (body_bytes < 12) return;
      item.sender_ssrc = read_be32(body + 4);
      item.media_ssrc = read_be32(body + 8);
      item.have_sender = true;
      item.have_media = item.media_ssrc != 0;
      size_t fci = 12;
      while (fci + 8 <= body_bytes) {
        item.fir_ssrcs.push_back(read_be32(body + fci));
        fci += 8;
      }
    } else if (packet_type == 192 || packet_type == 193) {
      if (body_bytes >= 8) {
        item.sender_ssrc = read_be32(body + 4);
        item.have_sender = true;
      }
    }

    out.push_back(std::move(item));
    offset += packet_bytes;
  }
}

std::string csv_header() {
  return "Stream Key, Time (s), Kind, Media SSRC, Fraction Lost, Cumulative Lost, Reported Jitter, RTT (s), Detail\n";
}

void append_marker(RtcpReport& report, const RtcpMarker& marker) {
  report.markers.push_back(marker);
}

void note_rtt(RtcpReport& report, double rtt) {
  if (!report.have_rtt) {
    report.have_rtt = true;
    report.rtt_min_seconds = rtt;
    report.rtt_max_seconds = rtt;
  } else {
    if (rtt < report.rtt_min_seconds) report.rtt_min_seconds = rtt;
    if (rtt > report.rtt_max_seconds) report.rtt_max_seconds = rtt;
  }
  report.rtt_last_seconds = rtt;
  report.rtt_count++;
}

void apply_block(RtcpReport& report, const ReportBlock& block, double time_seconds, int clock_rate) {
  report.have_receiver_report = true;
  report.fraction_lost = static_cast<double>(block.fraction_lost) / 256.0;
  report.cumulative_lost = block.cumulative_lost;
  report.reported_jitter = block.jitter;
  report.reported_jitter_ms = clock_rate > 0 ? (static_cast<double>(block.jitter) * 1000.0 / clock_rate) : 0;

  RtcpMarker marker;
  marker.time_seconds = time_seconds;
  marker.kind = "rr";
  marker.media_ssrc = hex_ssrc(block.source_ssrc);
  marker.have_report = true;
  marker.fraction_lost = block.fraction_lost;
  marker.cumulative_lost = block.cumulative_lost;
  marker.jitter = block.jitter;
  append_marker(report, marker);
}

}  // namespace

bool rtcp_key_ssrc(const std::string& key, uint32_t& ssrc) {
  const auto bar = key.rfind('|');
  if (bar == std::string::npos || bar + 1 >= key.size()) return false;
  const std::string text = key.substr(bar + 1);
  try {
    size_t used = 0;
    const unsigned long value = std::stoul(text, &used, 0);
    if (used != text.size() || value > 0xfffffffful) return false;
    ssrc = static_cast<uint32_t>(value);
    return true;
  } catch (...) {
    return false;
  }
}

std::vector<RtcpReport> analyze_rtcp(const uint8_t* data, size_t size,
                                     const std::vector<RtcpStreamRef>& streams,
                                     std::string& error) {
  error.clear();
  std::vector<RtcpReport> reports;
  reports.reserve(streams.size());
  std::map<uint32_t, size_t> by_ssrc;
  for (size_t i = 0; i < streams.size(); ++i) {
    RtcpReport report;
    report.key = streams[i].key;
    report.csv = csv_header();
    reports.push_back(std::move(report));
    by_ssrc[streams[i].ssrc] = i;
  }

  bool have_start = false;
  double start_time = 0;
  std::vector<ParsedRtcp> packets;
  const bool read = read_capture_buffer(data, size, [&](const CapturePacketView& view) {
    if (!error.empty() || !view.data) return;
    if (!have_start) {
      have_start = true;
      start_time = view.timestamp_seconds;
    }
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(view.data), view.size, 0, view.link_type);
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!udp || !ip) return;
    size_t payload_size = 0;
    const uint8_t* payload = udp_payload(parsed, payload_size);
    if (!payload || payload_size < 2) return;
    if (is_stun(payload, payload_size) || is_dtls(payload, payload_size)) return;
    const uint8_t version = static_cast<uint8_t>(payload[0] >> 6);
    if (version != 2) return;
    if (!is_rtcp_type(payload[1])) return;
    parse_compound(payload, payload_size, view.timestamp_seconds, packets);
  }, error);
  if (!read || !error.empty()) {
    if (error.empty()) error = "cannot read capture";
    return {};
  }

  struct SeenSenderReport {
    uint32_t lsr = 0;
    double capture_time = 0;
  };
  std::map<uint32_t, std::vector<SeenSenderReport>> sender_reports;

  for (const ParsedRtcp& item : packets) {
    const double time_seconds = item.capture_time - start_time;
    auto touch = [&](uint32_t ssrc) -> RtcpReport* {
      const auto found = by_ssrc.find(ssrc);
      if (found == by_ssrc.end()) return nullptr;
      return &reports[found->second];
    };

    if (item.packet_type == 200 && item.have_sender) {
      sender_reports[item.sender_ssrc].push_back(SeenSenderReport{item.ntp_lsr, item.capture_time});
      if (RtcpReport* report = touch(item.sender_ssrc)) {
        report->packets++;
        report->sender_reports++;
        RtcpMarker marker;
        marker.time_seconds = time_seconds;
        marker.kind = "sr";
        marker.media_ssrc = hex_ssrc(item.sender_ssrc);
        marker.detail = "sender report";
        append_marker(*report, marker);
      }
    }

    std::map<uint32_t, bool> counted_rr;
    for (const ReportBlock& block : item.blocks) {
      RtcpReport* report = touch(block.source_ssrc);
      if (!report) continue;
      if (item.packet_type == 201 && !counted_rr[block.source_ssrc]) {
        report->packets++;
        report->receiver_reports++;
        counted_rr[block.source_ssrc] = true;
      }
      const int clock = streams[by_ssrc[block.source_ssrc]].clock_rate;
      apply_block(*report, block, time_seconds, clock);
      if (block.lsr != 0) {
        const SeenSenderReport* matched = nullptr;
        const auto found = sender_reports.find(block.source_ssrc);
        if (found != sender_reports.end()) {
          for (const SeenSenderReport& sender : found->second) {
            if (sender.lsr == block.lsr && sender.capture_time <= item.capture_time) matched = &sender;
          }
        }
        if (matched) {
          const double dlsr_seconds = static_cast<double>(block.dlsr) / 65536.0;
          const double rtt = (item.capture_time - matched->capture_time) - dlsr_seconds;
          if (rtt >= 0) {
            note_rtt(*report, rtt);
            report->markers.back().have_rtt = true;
            report->markers.back().rtt_seconds = rtt;
            RtcpMarker point;
            point.time_seconds = time_seconds;
            point.kind = "rtt";
            point.media_ssrc = hex_ssrc(block.source_ssrc);
            point.have_rtt = true;
            point.rtt_seconds = rtt;
            point.detail = "round-trip time";
            append_marker(*report, point);
          }
        }
      }
    }

    if (item.packet_type == 201 && item.blocks.empty() && item.have_sender) {
      // An empty RR is not tied to a media SSRC. Leave it uncorrelated.
    }

    auto feedback = [&](uint32_t media, const char* kind, const std::string& detail) {
      RtcpReport* report = touch(media);
      if (!report) return;
      report->packets++;
      if (std::strcmp(kind, "pli") == 0) report->pli++;
      else if (std::strcmp(kind, "fir") == 0) report->fir++;
      else if (std::strcmp(kind, "nack") == 0) report->nack++;
      RtcpMarker marker;
      marker.time_seconds = time_seconds;
      marker.kind = kind;
      marker.media_ssrc = hex_ssrc(media);
      marker.detail = detail;
      append_marker(*report, marker);
    };

    if (item.packet_type == 206 && item.fmt == 1 && item.have_media) {
      feedback(item.media_ssrc, "pli", "picture loss indication");
    } else if (item.packet_type == 206 && item.fmt == 4) {
      if (!item.fir_ssrcs.empty()) {
        for (uint32_t media : item.fir_ssrcs) feedback(media, "fir", "full intra request");
      } else if (item.have_media) {
        feedback(item.media_ssrc, "fir", "full intra request");
      }
    } else if (item.packet_type == 205 && item.fmt == 1 && item.have_media) {
      std::string detail = "generic nack";
      if (item.have_nack_fci) {
        detail += " pid " + std::to_string(item.nack_pid);
      }
      feedback(item.media_ssrc, "nack", detail);
    } else if (item.packet_type == 192 && item.have_sender) {
      // Legacy FIR names the sender, not the media source. Skip unless a
      // selected stream uses that SSRC, which a FIR sender normally does not.
    } else if (item.packet_type == 193 && item.have_sender) {
    }
  }

  for (size_t i = 0; i < reports.size(); ++i) {
    RtcpReport& report = reports[i];
    std::ostringstream csv;
    csv << std::fixed << std::setprecision(6);
    csv << csv_header();
    for (const RtcpMarker& marker : report.markers) {
      csv << csv_escape(report.key) << ", " << format_fixed(marker.time_seconds) << ", " << marker.kind
          << ", " << marker.media_ssrc << ", ";
      if (marker.have_report) csv << marker.fraction_lost;
      csv << ", ";
      if (marker.have_report) csv << marker.cumulative_lost;
      csv << ", ";
      if (marker.have_report) csv << marker.jitter;
      csv << ", ";
      if (marker.have_rtt) csv << format_fixed(marker.rtt_seconds);
      csv << ", " << csv_escape(marker.detail) << "\n";
    }
    report.csv = csv.str();
  }
  return reports;
}

std::string rtcp_report_json(const RtcpReport& report) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(6);
  out << "{\"packets\":" << report.packets;
  out << ",\"sender_reports\":" << report.sender_reports;
  out << ",\"receiver_reports\":" << report.receiver_reports;
  out << ",\"pli\":" << report.pli;
  out << ",\"fir\":" << report.fir;
  out << ",\"nack\":" << report.nack;
  out << ",\"rtt_count\":" << report.rtt_count;
  out << ",\"have_rtt\":" << (report.have_rtt ? "true" : "false");
  out << ",\"rtt_last_seconds\":" << format_fixed(report.rtt_last_seconds);
  out << ",\"rtt_min_seconds\":" << format_fixed(report.rtt_min_seconds);
  out << ",\"rtt_max_seconds\":" << format_fixed(report.rtt_max_seconds);
  out << ",\"have_receiver_report\":" << (report.have_receiver_report ? "true" : "false");
  out << ",\"fraction_lost\":" << format_fixed(report.fraction_lost);
  out << ",\"cumulative_lost\":" << report.cumulative_lost;
  out << ",\"reported_jitter\":" << report.reported_jitter;
  out << ",\"reported_jitter_ms\":" << format_fixed(report.reported_jitter_ms);
  out << ",\"markers\":[";
  for (size_t i = 0; i < report.markers.size(); ++i) {
    const RtcpMarker& marker = report.markers[i];
    if (i) out << ",";
    out << "{\"time_seconds\":" << format_fixed(marker.time_seconds);
    out << ",\"kind\":" << json_escape(marker.kind);
    out << ",\"media_ssrc\":" << json_escape(marker.media_ssrc);
    out << ",\"have_rtt\":" << (marker.have_rtt ? "true" : "false");
    out << ",\"rtt_seconds\":" << format_fixed(marker.rtt_seconds);
    out << ",\"have_report\":" << (marker.have_report ? "true" : "false");
    out << ",\"fraction_lost\":" << marker.fraction_lost;
    out << ",\"cumulative_lost\":" << marker.cumulative_lost;
    out << ",\"jitter\":" << marker.jitter;
    out << ",\"detail\":" << json_escape(marker.detail);
    out << "}";
  }
  out << "]}";
  return out.str();
}

std::string rtcp_reports_json(const std::vector<RtcpReport>& reports) {
  std::ostringstream out;
  out << "[";
  for (size_t i = 0; i < reports.size(); ++i) {
    if (i) out << ",";
    out << "{\"key\":" << json_escape(reports[i].key) << ",\"rtcp\":" << rtcp_report_json(reports[i]) << "}";
  }
  out << "]";
  return out.str();
}

std::string rtcp_reports_csv(const std::vector<RtcpReport>& reports) {
  std::ostringstream out;
  out << csv_header();
  for (const RtcpReport& report : reports) {
    std::istringstream lines(report.csv);
    std::string line;
    bool header = true;
    while (std::getline(lines, line)) {
      if (header) {
        header = false;
        continue;
      }
      if (!line.empty()) out << line << "\n";
    }
  }
  return out.str();
}
