#include "process.hpp"

#include "detect.hpp"
#include "capture_scan.hpp"
#include "emodel.hpp"
#include "mitigation.hpp"
#include "rtcp.hpp"
#include "rtpmap.hpp"
#include "Options.h"
#include "Packet.h"
#include "SessionObj.h"
#include "static_payload.hpp"

#include <fstream>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

#include <pcap.h>

namespace {

struct Resolved {
  std::string codec;
  bool has_override = false;
  std::map<std::string, std::string> options;
};

bool scan_capture(const std::string& filename, CaptureScanResult& scan_result, std::string& error) {
  char pcap_error[PCAP_ERRBUF_SIZE];
  pcap_t* pcap = pcap_open_offline(filename.c_str(), pcap_error);
  if (!pcap) {
    error = pcap_error;
    return false;
  }
  const int link_layer_type = pcap_datalink(pcap);
  switch (link_layer_type) {
    case DLT_LINUX_SLL:
    case DLT_EN10MB:
    case DLT_RAW:
    case DLT_NULL:
      break;
    default:
      error = "unsupported link-layer type " + std::to_string(link_layer_type);
      pcap_close(pcap);
      return false;
  }

  CaptureScanner scanner;
  pcap_pkthdr* header = nullptr;
  const u_char* bytes = nullptr;
  size_t packet_no = 0;
  while (pcap_next_ex(pcap, &header, &bytes) > 0) {
    if (!header || !bytes) continue;
    packet_no++;
    const unsigned packet_length = header->caplen <= header->len ? header->caplen : header->len;
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(bytes), packet_length, packet_no, link_layer_type);
    scanner.observe_packet(parsed);
  }
  pcap_close(pcap);
  scan_result = scanner.finish();
  return true;
}

bool resolve_packet_codec(const ScannedStream& seen, const Resolved& item, const std::string& payload_type,
                          std::string& codec, std::string& kind) {
  const auto sdp = seen.sdp_codec_by_pt.find(payload_type);
  if (sdp != seen.sdp_codec_by_pt.end() && !sdp->second.empty() &&
      lookup_process_codec(sdp->second, codec, kind)) {
    return true;
  }
  std::string static_codec;
  if (lookup_static_payload_codec(payload_type, static_codec) &&
      lookup_process_codec(static_codec, codec, kind)) {
    return true;
  }
  if (item.has_override) {
    codec = item.codec;
    lookup_process_codec(codec, codec, kind);
    return true;
  }
  return false;
}

std::vector<std::string> list_files(const std::filesystem::path& directory) {
  std::vector<std::string> names;
  if (!std::filesystem::exists(directory)) return names;
  for (const auto& entry : std::filesystem::directory_iterator(directory)) {
    if (entry.is_regular_file()) names.push_back(entry.path().filename().string());
  }
  std::sort(names.begin(), names.end());
  return names;
}

}  // namespace

ProcessResult process_selected_streams(const ProcessRequest& request) {
  ProcessResult result;
  if (request.streams.empty()) {
    result.error = "no streams selected";
    return result;
  }
  std::set<std::string> unique_keys;
  for (const StreamSelection& selection : request.streams) {
    if (!unique_keys.insert(selection.key).second) {
      result.error = "duplicate stream key: " + selection.key;
      return result;
    }
  }
  if (request.output_directory.empty()) {
    result.error = "output directory is empty";
    return result;
  }

  global_options_.ignore_sip_sdp_ = false;
  global_options_.ignore_port_rules_ = false;
  global_options_.disable_csv_generation = false;
  global_options_.disable_media_generation = false;
  global_map_port_payload_type_codec_.clear();
  global_stream_speech_codec_.clear();

  CaptureScanResult scan;
  if (!scan_capture(request.capture_path, scan, result.error)) return result;
  auto& seen = scan.seen;
  const auto& encrypted_ports = scan.encrypted_ports;
  const auto& ssrc_chains = scan.ssrc_chains;

  for (const auto& item : seen) {
    for (const auto& entry : item.second.sdp_codec_by_pt) {
      global_map_port_payload_type_codec_[item.second.dst_port][entry.first] = entry.second;
    }
  }

  std::map<std::string, Resolved> resolved;
  std::map<std::string, StreamProcessStatus> outcomes;
  for (const StreamSelection& selection : request.streams) {
    const auto found = seen.find(selection.key);
    if (found == seen.end()) {
      result.error = "unknown stream key: " + selection.key;
      return result;
    }
    StreamProcessStatus outcome;
    outcome.key = selection.key;
    outcome.status = "ok";
    Resolved item;
    if (!selection.codec.empty()) {
      int channels = 0;
      if (!split_process_codec(selection.codec, item.codec, channels, result.error)) {
        result.error += " for " + selection.key;
        return result;
      }
      item.has_override = true;
      item.options = process_codec_options(item.codec, channels);
      std::string kind;
      lookup_process_codec(item.codec, item.codec, kind);
    } else {
      std::string primary;
      std::string primary_kind;
      bool any = false;
      for (const std::string& pt : found->second.payload_types) {
        std::string codec;
        std::string kind;
        if (!resolve_packet_codec(found->second, item, pt, codec, kind)) continue;
        any = true;
        if (primary.empty() || is_sidecar_codec(primary)) {
          primary = codec;
          primary_kind = kind;
        }
      }
      if (!any || primary.empty()) {
        outcome.status = "error";
        outcome.message = "no codec for " + selection.key + "; pass a codec override";
        outcomes[selection.key] = outcome;
        continue;
      }
      item.codec = primary;
      (void)primary_kind;
    }
    if (!is_sidecar_codec(item.codec)) global_stream_speech_codec_[selection.key] = item.codec;
    if (is_undecoded_audio_codec(item.codec)) {
      outcome.status = "unsupported";
      outcome.message = "decoding not supported yet";
    }
    outcomes[selection.key] = outcome;
    resolved[selection.key] = item;
  }

  std::error_code mkdir_error;
  std::filesystem::create_directories(request.output_directory, mkdir_error);
  if (mkdir_error) {
    result.error = "cannot create output directory: " + mkdir_error.message();
    return result;
  }
  std::string output_text = request.output_directory;
  if (output_text.back() != '/') output_text.push_back('/');
  std::filesystem::path output_path(output_text);

  char pcap_error[PCAP_ERRBUF_SIZE];
  pcap_t* pcap = pcap_open_offline(request.capture_path.c_str(), pcap_error);
  if (!pcap) {
    result.error = pcap_error;
    return result;
  }
  const int link_layer_type = pcap_datalink(pcap);
  bool have_start = false;
  double start_time = 0;
  pcap_pkthdr* header = nullptr;
  const u_char* bytes = nullptr;
  size_t packet_no = 0;
  {
  session_manager sessions;
  sessions.set_path(output_path);
  sessions.set_ssrc_chains(ssrc_chains);
  while (pcap_next_ex(pcap, &header, &bytes) > 0) {
    if (!header || !bytes) continue;
    packet_no++;
    const double capture_time = static_cast<double>(header->ts.tv_sec) + static_cast<double>(header->ts.tv_usec) / 1000000.0;
    if (!have_start) {
      have_start = true;
      start_time = capture_time;
    }
    const unsigned packet_length = header->caplen <= header->len ? header->caplen : header->len;
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(bytes), packet_length, packet_no, link_layer_type);
    auto rtp = parsed->realtime_transport_protocol();
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!rtp || !udp || !ip || rtp->version() != 2) continue;
    const std::string key = make_rtp_stream_key(ip->ip_address_src(), std::stoi(udp->port_src()),
                                                ip->ip_address_dst(), std::stoi(udp->port_dst()),
                                                rtp->ssrc());
    const auto item = resolved.find(key);
    if (item == resolved.end()) continue;

    std::string codec;
    std::string kind;
    if (!resolve_packet_codec(seen[key], item->second, rtp->payload_type(), codec, kind)) continue;
    std::map<std::string, std::string> options = item->second.options;
    if (!item->second.has_override || is_sidecar_codec(codec)) options = process_codec_options(codec, 0);
    std::string capture_text = std::to_string(capture_time);
    bool added = false;
    try {
      session* current = sessions.find_session(parsed);
      if (!current) current = sessions.new_session(parsed, codec, options);
      if (!current) {
        outcomes[key].status = "error";
        outcomes[key].message = "could not open a session for " + key;
        continue;
      }
      // The stream object is constructed before this, with encryption still false.
      // Apply the SDP flag before the first packet writes the CSV header.
      current->apply_port_encryption(encrypted_ports);
      current->insert(parsed, capture_time - start_time, capture_text, codec, options, added);
    } catch (const std::exception& ex) {
      outcomes[key].status = "error";
      outcomes[key].message = ex.what();
    } catch (...) {
      outcomes[key].status = "error";
      outcomes[key].message = "processing failed";
    }
  }
  }
  pcap_close(pcap);

  std::vector<MitigationReport> mitigation_reports;
  std::vector<RtcpReport> rtcp_reports;
  {
    std::ifstream input(request.capture_path, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), {});
    std::vector<std::string> keys;
    keys.reserve(request.streams.size());
    for (const StreamSelection& selection : request.streams) keys.push_back(selection.key);
    MitigationOptions mitigation_options;
    mitigation_options.playout_window_s = request.playout_window_s;
    std::string mitigation_error;
    mitigation_reports =
        analyze_mitigation(bytes.data(), bytes.size(), keys, mitigation_options, mitigation_error);
    if (!mitigation_error.empty()) {
      result.error = mitigation_error;
      return result;
    }
    const std::vector<MitigationReport>& reports = mitigation_reports;
    const std::filesystem::path json_path = output_path / "mitigation.json";
    const std::filesystem::path csv_path = output_path / "mitigation.csv";
    std::ofstream json_out(json_path);
    std::ofstream csv_out(csv_path);
    if (!json_out || !csv_out) {
      result.error = "cannot write mitigation report";
      return result;
    }
    json_out << mitigation_reports_json(reports);
    csv_out << mitigation_reports_csv(reports);
  }

  {
    std::ifstream input(request.capture_path, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), {});
    std::vector<RtcpStreamRef> rtcp_streams;
    rtcp_streams.reserve(request.streams.size());
    for (const StreamSelection& selection : request.streams) {
      RtcpStreamRef ref;
      ref.key = selection.key;
      rtcp_key_ssrc(selection.key, ref.ssrc);
      const auto item = resolved.find(selection.key);
      if (item != resolved.end()) {
        RtpmapEncoding encoding;
        if (parse_rtpmap_encoding(item->second.codec, encoding) && encoding.clock_rate > 0) {
          ref.clock_rate = encoding.clock_rate;
        }
      }
      rtcp_streams.push_back(ref);
    }
    std::string rtcp_error;
    rtcp_reports = analyze_rtcp(bytes.data(), bytes.size(), rtcp_streams, rtcp_error);
    if (!rtcp_error.empty()) {
      result.error = rtcp_error;
      return result;
    }
    const std::vector<RtcpReport>& reports = rtcp_reports;
    const std::filesystem::path json_path = output_path / "rtcp.json";
    const std::filesystem::path csv_path = output_path / "rtcp.csv";
    std::ofstream json_out(json_path);
    std::ofstream csv_out(csv_path);
    if (!json_out || !csv_out) {
      result.error = "cannot write RTCP report";
      return result;
    }
    json_out << rtcp_reports_json(reports);
    csv_out << rtcp_reports_csv(reports);
  }

  {
    std::map<std::string, MitigationReport> mitigation_by_key;
    for (const MitigationReport& report : mitigation_reports) mitigation_by_key[report.key] = report;
    std::map<std::string, RtcpReport> rtcp_by_key;
    for (const RtcpReport& report : rtcp_reports) rtcp_by_key[report.key] = report;
    std::vector<std::pair<std::string, QualityReport>> quality_reports;
    for (const StreamSelection& selection : request.streams) {
      QualityInput input;
      const auto item = resolved.find(selection.key);
      if (item != resolved.end()) {
        input.codec = item->second.codec;
        std::string kind;
        lookup_process_codec(item->second.codec, input.codec, kind);
        input.media_kind = kind;
      }
      const auto mitigation = mitigation_by_key.find(selection.key);
      if (mitigation != mitigation_by_key.end()) {
        input.mitigation = mitigation->second;
        input.packets = mitigation->second.media_packets;
      }
      const auto rtcp = rtcp_by_key.find(selection.key);
      if (rtcp != rtcp_by_key.end()) input.rtcp = rtcp->second;
      uint32_t ssrc = 0;
      rtcp_key_ssrc(selection.key, ssrc);
      char ssrc_text[11];
      std::snprintf(ssrc_text, sizeof(ssrc_text), "0x%08x", ssrc);
      for (const auto& entry : std::filesystem::directory_iterator(output_path)) {
        if (entry.path().extension() != ".csv") continue;
        const std::string name = entry.path().filename().string();
        if (name == "mitigation.csv" || name == "rtcp.csv" || name == "quality.csv") continue;
        std::ifstream csv(entry.path());
        std::string header;
        std::string line;
        if (!std::getline(csv, header)) continue;
        std::string last;
        while (std::getline(csv, line)) {
          if (!line.empty()) last = line;
        }
        if (last.find(ssrc_text) == std::string::npos) continue;
        std::vector<std::string> cells;
        std::string cell;
        std::istringstream row(last);
        while (std::getline(row, cell, ',')) cells.push_back(cell);
        // Network Jitter (s) is the column after Network Delay.
        if (cells.size() > 16) {
          input.network_jitter_ms = std::atof(cells[16].c_str()) * 1000.0;
        }
        if (!cells.empty()) input.packets = static_cast<uint64_t>(std::strtoull(cells[0].c_str(), nullptr, 10));
        break;
      }
      quality_reports.push_back({selection.key, score_quality(input)});
    }
    const std::filesystem::path json_path = output_path / "quality.json";
    const std::filesystem::path csv_path = output_path / "quality.csv";
    std::ofstream json_out(json_path);
    std::ofstream csv_out(csv_path);
    if (!json_out || !csv_out) {
      result.error = "cannot write quality report";
      return result;
    }
    json_out << quality_reports_json(quality_reports);
    csv_out << quality_reports_csv(quality_reports);
  }

  for (const StreamSelection& selection : request.streams) {
    const auto outcome = outcomes.find(selection.key);
    if (outcome == outcomes.end()) continue;
    result.processed_keys.push_back(selection.key);
    result.stream_status.push_back(outcome->second);
  }
  result.output_files = list_files(request.output_directory);
  return result;
}
