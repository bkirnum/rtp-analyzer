#include "process.hpp"

#include "detect.hpp"
#include "Options.h"
#include "Packet.h"
#include "SessionObj.h"

#include <algorithm>
#include <cctype>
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

std::string lower_copy(std::string text) {
  for (char& ch : text) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return text;
}

bool canonical_codec(const std::string& requested, std::string& canonical) {
  const std::string folded = lower_copy(requested);
  for (auto it = global_map_codec_media_type::begin(); it != global_map_codec_media_type::end(); ++it) {
    if (lower_copy(it->first) == folded) {
      canonical = it->first;
      return true;
    }
  }
  return false;
}

bool split_codec(const std::string& text, std::string& codec, int& channels, std::string& error) {
  std::vector<std::string> parts;
  std::string current;
  for (char ch : text) {
    if (ch == '/') {
      parts.push_back(current);
      current.clear();
    } else {
      current.push_back(ch);
    }
  }
  parts.push_back(current);
  if (parts.size() < 2 || parts.size() > 3 || parts[0].empty() || parts[1].empty()) {
    error = "codec must be name/clock or name/clock/channels, not \"" + text + "\"";
    return false;
  }
  channels = 0;
  if (parts.size() == 3) {
    try {
      channels = std::stoi(parts[2]);
    } catch (...) {
      error = "invalid channel count in codec \"" + text + "\"";
      return false;
    }
    if (channels < 1) {
      error = "invalid channel count in codec \"" + text + "\"";
      return false;
    }
  }
  if (!canonical_codec(parts[0] + "/" + parts[1], codec)) {
    error = "unknown codec \"" + parts[0] + "/" + parts[1] + "\"";
    return false;
  }
  return true;
}

std::map<std::string, std::string> codec_options(const std::string& codec, int channels) {
  std::map<std::string, std::string> options;
  const auto slash = codec.find('/');
  if (slash != std::string::npos && slash + 1 < codec.size()) {
    const std::string rate = codec.substr(slash + 1);
    options["sample_rate"] = rate;
    options["maxplaybackrate"] = rate;
  }
  if (channels > 0) {
    options["channels"] = std::to_string(channels);
    options["stereo"] = channels > 1 ? "1" : "0";
  }
  return options;
}

void skip_ws(const std::string& text, size_t& i) {
  while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) i++;
}

bool parse_json_string(const std::string& text, size_t& i, std::string& value, std::string& error) {
  skip_ws(text, i);
  if (i >= text.size() || text[i] != '"') {
    error = "invalid selection json: expected a string";
    return false;
  }
  i++;
  value.clear();
  while (i < text.size()) {
    const char ch = text[i++];
    if (ch == '"') return true;
    if (ch == '\\') {
      if (i >= text.size()) break;
      const char esc = text[i++];
      if (esc == '"' || esc == '\\' || esc == '/') value.push_back(esc);
      else if (esc == 'n') value.push_back('\n');
      else if (esc == 't') value.push_back('\t');
      else if (esc == 'r') value.push_back('\r');
      else {
        error = "invalid selection json: unsupported string escape";
        return false;
      }
    } else {
      value.push_back(ch);
    }
  }
  error = "invalid selection json: unterminated string";
  return false;
}

bool expect_char(const std::string& text, size_t& i, char expected, std::string& error) {
  skip_ws(text, i);
  if (i >= text.size() || text[i] != expected) {
    error = std::string("invalid selection json: expected '") + expected + "'";
    return false;
  }
  i++;
  return true;
}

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

bool parse_selection_json(const std::string& text, std::vector<StreamSelection>& streams, std::string& error) {
  streams.clear();
  size_t i = 0;
  if (!expect_char(text, i, '{', error)) return false;
  skip_ws(text, i);
  std::string field;
  if (!parse_json_string(text, i, field, error)) return false;
  if (field != "streams") {
    error = "invalid selection json: expected \"streams\"";
    return false;
  }
  if (!expect_char(text, i, ':', error)) return false;
  if (!expect_char(text, i, '[', error)) return false;
  skip_ws(text, i);
  if (i < text.size() && text[i] == ']') {
    i++;
  } else {
    while (i < text.size()) {
      if (!expect_char(text, i, '{', error)) return false;
      StreamSelection selection;
      bool saw_key = false;
      skip_ws(text, i);
      if (i >= text.size() || text[i] != '}') {
        while (i < text.size()) {
          std::string name;
          std::string value;
          if (!parse_json_string(text, i, name, error)) return false;
          if (!expect_char(text, i, ':', error)) return false;
          if (!parse_json_string(text, i, value, error)) return false;
          if (name == "key") {
            selection.key = value;
            saw_key = true;
          } else if (name == "codec") {
            selection.codec = value;
          } else {
            error = "invalid selection json: unknown field \"" + name + "\"";
            return false;
          }
          skip_ws(text, i);
          if (i < text.size() && text[i] == ',') {
            i++;
            continue;
          }
          break;
        }
      }
      if (!expect_char(text, i, '}', error)) return false;
      if (!saw_key || selection.key.empty()) {
        error = "invalid selection json: each stream needs a key";
        return false;
      }
      streams.push_back(selection);
      skip_ws(text, i);
      if (i < text.size() && text[i] == ',') {
        i++;
        continue;
      }
      break;
    }
    if (!expect_char(text, i, ']', error)) return false;
  }
  if (!expect_char(text, i, '}', error)) return false;
  skip_ws(text, i);
  if (i != text.size()) {
    error = "invalid selection json: trailing data";
    return false;
  }
  return true;
}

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
      if (!split_codec(selection.codec, item.codec, channels, result.error)) {
        result.error += " for " + selection.key;
        return result;
      }
      item.has_override = true;
      item.options = codec_options(item.codec, channels);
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
        if (!canonical_codec(codec->second, canonical)) {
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
      if (sdp == seen[key].sdp_codec_by_pt.end() || !canonical_codec(sdp->second, codec)) {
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
