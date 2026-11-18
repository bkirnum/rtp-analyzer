#include "process.hpp"

#include "detect.hpp"
#include "Options.h"
#include "Packet.h"
#include "SessionObj.h"

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

#include <pcap.h>

namespace {

struct SeenStream {
  std::string dst_port;
  std::set<std::string> payload_types;
  std::map<std::string, std::string> sdp_codec_by_pt;
};

struct Resolved {
  std::string codec;
  bool has_override = false;
  std::map<std::string, std::string> options;
};

const uint8_t* udp_payload(const std::shared_ptr<packet>& parsed, size_t& size) {
  size = 0;
  auto udp = parsed->user_datagram_protocol();
  if (!udp || !parsed->data()) return nullptr;
  const size_t start = udp->start() + udp->size();
  if (start > parsed->size()) return nullptr;
  size = parsed->size() - start;
  return parsed->data() + start;
}

bool is_stun(const uint8_t* payload, size_t size) {
  return size >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xa4 && payload[7] == 0x42;
}

bool is_dtls(const uint8_t* payload, size_t size) {
  if (size < 13) return false;
  if (payload[0] < 20 || payload[0] > 25) return false;
  return payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc);
}

bool scan_capture(const std::string& filename, std::map<std::string, SeenStream>& seen, std::string& error) {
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

  std::map<std::string, std::map<std::string, std::string>> sdp_codecs;
  std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> sdp_options;
  pcap_pkthdr* header = nullptr;
  const u_char* bytes = nullptr;
  size_t packet_no = 0;
  while (pcap_next_ex(pcap, &header, &bytes) > 0) {
    if (!header || !bytes) continue;
    packet_no++;
    const unsigned packet_length = header->caplen <= header->len ? header->caplen : header->len;
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(bytes), packet_length, packet_no, link_layer_type);
    if (auto sip = parsed->session_initiation_protocol()) {
      if (sip->has_sdp()) sip->codec_info(sdp_codecs, sdp_options);
    }
    auto rtp = parsed->realtime_transport_protocol();
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!rtp || !udp || !ip || rtp->version() != 2) continue;
    size_t payload_size = 0;
    const uint8_t* payload = udp_payload(parsed, payload_size);
    if (payload && (is_stun(payload, payload_size) || is_dtls(payload, payload_size))) continue;
    const std::string key = make_rtp_stream_key(ip->ip_address_src(), std::stoi(udp->port_src()),
                                                ip->ip_address_dst(), std::stoi(udp->port_dst()),
                                                rtp->ssrc());
    SeenStream& stream = seen[key];
    stream.dst_port = udp->port_dst();
    stream.payload_types.insert(rtp->payload_type());
  }
  pcap_close(pcap);
  for (auto& item : seen) {
    const auto sdp = sdp_codecs.find(item.second.dst_port);
    if (sdp != sdp_codecs.end()) item.second.sdp_codec_by_pt = sdp->second;
  }
  return true;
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

  std::map<std::string, SeenStream> seen;
  if (!scan_capture(request.capture_path, seen, result.error)) return result;

  std::map<std::string, Resolved> resolved;
  for (const StreamSelection& selection : request.streams) {
    const auto found = seen.find(selection.key);
    if (found == seen.end()) {
      result.error = "unknown stream key: " + selection.key;
      return result;
    }
    Resolved item;
    if (!selection.codec.empty()) {
      int channels = 0;
      if (!split_process_codec(selection.codec, item.codec, channels, result.error)) {
        result.error += " for " + selection.key;
        return result;
      }
      item.has_override = true;
      item.options = process_codec_options(item.codec, channels);
    } else {
      if (found->second.payload_types.empty()) {
        result.error = "no codec for " + selection.key + "; pass a codec override";
        return result;
      }
      for (const std::string& pt : found->second.payload_types) {
        const auto codec = found->second.sdp_codec_by_pt.find(pt);
        if (codec == found->second.sdp_codec_by_pt.end() || codec->second.empty()) {
          result.error = "no codec for " + selection.key + " payload type " + pt + "; pass a codec override";
          return result;
        }
        std::string canonical;
        std::string kind;
        if (!lookup_process_codec(codec->second, canonical, kind)) {
          result.error = "SDP codec \"" + codec->second + "\" for " + selection.key + " is not supported";
          return result;
        }
      }
    }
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

    std::string codec = item->second.codec;
    if (!item->second.has_override) {
      const auto sdp = seen[key].sdp_codec_by_pt.find(rtp->payload_type());
      std::string kind;
      if (sdp == seen[key].sdp_codec_by_pt.end() || !lookup_process_codec(sdp->second, codec, kind)) {
        result.error = "no codec for " + key + " payload type " + rtp->payload_type() + "; pass a codec override";
        pcap_close(pcap);
        return result;
      }
    }
    std::map<std::string, std::string> options = item->second.options;
    std::string capture_text = std::to_string(capture_time);
    bool added = false;
    session* current = sessions.find_session(parsed);
    if (!current) current = sessions.new_session(parsed, codec, options);
    if (!current) {
      result.error = "could not open a session for " + key;
      pcap_close(pcap);
      return result;
    }
    current->insert(parsed, capture_time - start_time, capture_text, codec, options, added);
  }
  }
  pcap_close(pcap);

  for (const StreamSelection& selection : request.streams) result.processed_keys.push_back(selection.key);
  result.output_files = list_files(request.output_directory);
  return result;
}
