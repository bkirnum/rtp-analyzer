#include "detect.hpp"
#include "rtpmap.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <iomanip>
#include <map>
#include <memory>
#include <sstream>
#include <utility>

#ifndef RTP_ANALYZER_NO_LIBPCAP
#include <pcap.h>
#else
#include <pcap.h>
#endif

#include "Options.h"
#include "pcap_file.hpp"
#include "Packet.h"
#include "static_payload.hpp"

// Packet.cpp expects the same globals the process path defines in SessionObj.cpp.
// This detect library is not linked with SessionObj (or FFmpeg), so it owns copies.
Options global_options_;
std::map<std::string, std::map<std::string, std::string>> global_map_port_payload_type_codec_;
std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> global_map_port_payload_type_options_;
std::map<std::string, std::string> global_map_ip_address_filter_dst_;
std::map<std::string, std::string> global_map_udp_port_filter_src_ = {
    {"5355", "LLMNR"},
    {"5353", "MDNS"},
};
std::map<std::string, std::string> global_map_udp_port_filter_dst_ = {
    {"5355", "LLMNR"},
    {"5353", "MDNS"},
};

namespace {

struct FlowKey {
  std::string src_ip;
  int src_port = 0;
  std::string dst_ip;
  int dst_port = 0;

  bool operator<(const FlowKey& other) const {
    if (src_ip != other.src_ip) return src_ip < other.src_ip;
    if (src_port != other.src_port) return src_port < other.src_port;
    if (dst_ip != other.dst_ip) return dst_ip < other.dst_ip;
    return dst_port < other.dst_port;
  }
};

struct RtpKey {
  FlowKey flow;
  std::string ssrc;

  bool operator<(const RtpKey& other) const {
    if (flow < other.flow) return true;
    if (other.flow < flow) return false;
    return ssrc < other.ssrc;
  }
};

struct RtpAccum {
  FlowKey flow;
  std::string ssrc;
  uint64_t packets = 0;
  double first_ts = 0;
  double last_ts = 0;
  std::map<std::string, uint64_t> pt_packets;
  bool have_seq = false;
  uint16_t seq_base = 0;
  uint16_t max_seq = 0;
  uint32_t seq_cycles = 0;
  uint64_t unique_seq = 0;
  uint64_t forward_gaps = 0;
  uint64_t backward_seq = 0;
  uint64_t backward_ts = 0;
  uint64_t ts_steps = 0;
  bool have_prev = false;
  uint32_t prev_ts = 0;
  bool jitter_started = false;
  double jitter_prev_arrival = 0;
  uint32_t jitter_prev_ts = 0;
  double jitter = 0;
  int jitter_clock = 0;
  std::string extension_form;
  uint64_t media_bytes = 0;
  uint64_t probe_bytes = 0;
  uint64_t padding_bytes = 0;
  uint64_t padding_malformed = 0;
  std::map<uint32_t, bool> seen_ext;
};

struct NonRtpAccum {
  FlowKey flow;
  uint64_t packets = 0;
  uint64_t stun = 0;
  uint64_t dtls = 0;
  uint64_t other = 0;
  double first_ts = 0;
  double last_ts = 0;
};

int clock_rate_of(const std::string& codec) {
  return rtpmap_clock_rate(codec);
}

std::string parameters_for(const std::map<std::string, std::map<std::string, std::string>>& rtpmap_parameters,
                           const std::string& port, const std::string& payload_type) {
  const auto port_it = rtpmap_parameters.find(port);
  if (port_it == rtpmap_parameters.end()) return {};
  const auto pt_it = port_it->second.find(payload_type);
  if (pt_it == port_it->second.end()) return {};
  return pt_it->second;
}

bool is_stun(const uint8_t* payload, size_t size) {
  return size >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xa4 && payload[7] == 0x42;
}

bool is_dtls(const uint8_t* payload, size_t size) {
  if (size < 13) return false;
  if (payload[0] < 20 || payload[0] > 25) return false;
  return payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc);
}

std::string endpoint(const std::string& ip, int port) {
  return ip + ":" + std::to_string(port);
}

std::string rtp_key(const FlowKey& flow, const std::string& ssrc) {
  return make_rtp_stream_key(flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, ssrc);
}

std::string other_key(const FlowKey& flow, const std::string& kind) {
  return "udp|" + endpoint(flow.src_ip, flow.src_port) + "|" + endpoint(flow.dst_ip, flow.dst_port) + "|" + kind;
}

void add_flag(RtpCandidate& candidate, const std::string& name, const std::string& reason) {
  candidate.flags.push_back(StreamFlag{name, reason});
}

int pt_number(const std::string& text) {
  try {
    return std::stoi(text);
  } catch (...) {
    return -1;
  }
}

void note_sequence(RtpAccum& acc, uint16_t seq) {
  uint32_t extended = seq;
  if (!acc.have_seq) {
    acc.have_seq = true;
    acc.seq_base = seq;
    acc.max_seq = seq;
    acc.unique_seq = 1;
    acc.seen_ext[seq] = true;
    return;
  }
  extended = (acc.seq_cycles << 16) | seq;
  const uint16_t forward = static_cast<uint16_t>(seq - acc.max_seq);
  if (forward == 0) {
    return;
  }
  if (forward < 0x8000) {
    if (seq < acc.max_seq) acc.seq_cycles++;
    if (forward > 1) acc.forward_gaps++;
    acc.max_seq = seq;
    extended = (acc.seq_cycles << 16) | seq;
  } else {
    acc.backward_seq++;
    if (extended > (acc.seq_cycles << 16) + acc.max_seq && acc.seq_cycles > 0) {
      extended -= 0x10000;
    }
  }
  if (!acc.seen_ext.count(extended)) {
    acc.seen_ext[extended] = true;
    acc.unique_seq++;
  }
}

void note_jitter(RtpAccum& acc, double arrival, uint32_t timestamp, int clock_rate) {
  if (clock_rate <= 0) return;
  if (acc.jitter_clock != 0 && acc.jitter_clock != clock_rate) return;
  acc.jitter_clock = clock_rate;
  if (!acc.jitter_started) {
    acc.jitter_started = true;
    acc.jitter_prev_arrival = arrival;
    acc.jitter_prev_ts = timestamp;
    return;
  }
  const double delta_arrival = arrival - acc.jitter_prev_arrival;
  const double delta_ts = static_cast<double>(uint32_delta(timestamp, acc.jitter_prev_ts)) / static_cast<double>(clock_rate);
  const double diff = delta_arrival - delta_ts;
  acc.jitter += (std::fabs(diff) - acc.jitter) / 16.0;
  acc.jitter_prev_arrival = arrival;
  acc.jitter_prev_ts = timestamp;
}

RtpCandidate finish_rtp(RtpAccum& acc, const std::map<std::string, std::map<std::string, std::string>>& sdp_codecs,
                        const std::map<std::string, std::map<std::string, std::string>>& rtpmap_parameters,
                        uint64_t rtcp_packets) {
  RtpCandidate candidate;
  candidate.key = rtp_key(acc.flow, acc.ssrc);
  candidate.transport = "udp";
  candidate.src_ip = acc.flow.src_ip;
  candidate.src_port = acc.flow.src_port;
  candidate.dst_ip = acc.flow.dst_ip;
  candidate.dst_port = acc.flow.dst_port;
  candidate.ssrc = acc.ssrc;
  candidate.kind = "rtp";
  candidate.packet_count = acc.packets;
  candidate.first_timestamp = acc.first_ts;
  candidate.last_timestamp = acc.last_ts;
  candidate.duration_seconds = acc.last_ts - acc.first_ts;
  candidate.rtcp_packets = rtcp_packets;
  candidate.extension_form = acc.extension_form;
  if (acc.have_seq) {
    candidate.seq_first = acc.seq_base;
    candidate.seq_last = acc.max_seq;
    const uint32_t extended_max = (acc.seq_cycles << 16) | acc.max_seq;
    const uint64_t expected = static_cast<uint64_t>(extended_max - acc.seq_base) + 1;
    candidate.packets_lost_estimate = expected > acc.unique_seq ? static_cast<int64_t>(expected - acc.unique_seq) : 0;
    candidate.sequence_gaps = acc.forward_gaps;
  }

  const std::string dst_port = std::to_string(acc.flow.dst_port);
  uint64_t best_packets = 0;
  for (const auto& item : acc.pt_packets) {
    PayloadTypeInfo info;
    info.pt = pt_number(item.first);
    info.packets = item.second;
    const auto sdp_port = sdp_codecs.find(dst_port);
    std::string parameters;
    if (sdp_port != sdp_codecs.end() && sdp_port->second.count(item.first)) {
      info.codec = sdp_port->second.at(item.first);
      info.codec_source = "sdp";
      parameters = parameters_for(rtpmap_parameters, dst_port, item.first);
    } else if (lookup_static_payload_codec(item.first, info.codec)) {
      info.codec_source = "static_pt";
    } else {
      info.codec_source = "unknown";
    }
    if (item.second > best_packets) {
      best_packets = item.second;
      candidate.codec = info.codec;
      candidate.codec_source = info.codec_source;
      candidate.encoding_parameters = parameters;
      candidate.clock_rate = clock_rate_of(rtpmap_with_parameters(info.codec, parameters));
    }
    if (info.pt >= 72 && info.pt <= 76) {
      add_flag(candidate, "rtcp_reserved_pt", "payload type " + item.first + " is in the RTCP multiplexing conflict range 72-76");
    }
    candidate.payload_types.push_back(info);
  }
  std::sort(candidate.payload_types.begin(), candidate.payload_types.end(), [](const PayloadTypeInfo& a, const PayloadTypeInfo& b) {
    return a.pt < b.pt;
  });

  if (acc.jitter_started && acc.jitter_clock > 0 && acc.packets > 1) {
    candidate.jitter_known = true;
    candidate.jitter_seconds = acc.jitter;
    candidate.clock_rate = acc.jitter_clock;
  }
  if (acc.packets < 5) {
    add_flag(candidate, "few_packets", "fewer than 5 packets");
  }
  if (acc.packets > 1 && acc.backward_seq * 10 > (acc.packets - 1) && acc.backward_seq > 2) {
    add_flag(candidate, "seq_non_monotonic", "sequence numbers go backwards on more than a tenth of the steps");
  }
  if (acc.packets >= 5 && candidate.packets_lost_estimate > static_cast<int64_t>(acc.packets) * 3) {
    add_flag(candidate, "seq_erratic", "sequence span is much larger than the number of packets");
  }
  if (acc.ts_steps > 0 && acc.backward_ts * 10 > acc.ts_steps && acc.backward_ts > 2) {
    add_flag(candidate, "ts_non_monotonic", "RTP timestamps go backwards on more than a tenth of the steps");
  }
  candidate.media_bytes = acc.media_bytes;
  candidate.probe_bytes = acc.probe_bytes;
  candidate.padding_bytes = acc.padding_bytes;
  candidate.padding_malformed = acc.padding_malformed;
  if (candidate.duration_seconds > 0.0) {
    candidate.media_bitrate_bps = static_cast<double>(acc.media_bytes) * 8.0 / candidate.duration_seconds;
    candidate.probe_bitrate_bps = static_cast<double>(acc.probe_bytes) * 8.0 / candidate.duration_seconds;
  }
  if (acc.padding_malformed > 0) {
    add_flag(candidate, "padding_malformed", "RTP padding length is zero or larger than the payload");
  }
  candidate.suspicious = !candidate.flags.empty();
  candidate.selected_by_default = !candidate.suspicious;
  return candidate;
}

RtpCandidate finish_non_rtp(const NonRtpAccum& acc) {
  RtpCandidate candidate;
  std::string kind = "other";
  if (acc.stun == acc.packets && acc.packets > 0) kind = "stun";
  else if (acc.dtls == acc.packets && acc.packets > 0) kind = "dtls";
  candidate.kind = kind;
  candidate.key = other_key(acc.flow, kind);
  candidate.transport = "udp";
  candidate.src_ip = acc.flow.src_ip;
  candidate.src_port = acc.flow.src_port;
  candidate.dst_ip = acc.flow.dst_ip;
  candidate.dst_port = acc.flow.dst_port;
  candidate.packet_count = acc.packets;
  candidate.first_timestamp = acc.first_ts;
  candidate.last_timestamp = acc.last_ts;
  candidate.duration_seconds = acc.last_ts - acc.first_ts;
  candidate.codec_source = "unknown";
  if (acc.stun) {
    add_flag(candidate, "stun", "UDP payload has the STUN magic cookie 0x2112A442");
  }
  if (acc.dtls) {
    add_flag(candidate, "dtls", "UDP payload looks like DTLS");
  }
  if (acc.other) {
    add_flag(candidate, "rtp_version", "packet parser accepted the datagram but the RTP version is not 2");
  }
  add_flag(candidate, "not_rtp", "not an RTP media stream");
  candidate.suspicious = true;
  candidate.selected_by_default = false;
  return candidate;
}

std::string json_escape(const std::string& text) {
  std::string out;
  out.reserve(text.size());
  for (const unsigned char ch : text) {
    switch (ch) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (ch < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
          out += buf;
        } else {
          out += static_cast<char>(ch);
        }
        break;
    }
  }
  return out;
}

std::string json_string(const std::string& text) {
  return "\"" + json_escape(text) + "\"";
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

struct DetectSession {
  DetectResult result;
  std::map<std::string, std::map<std::string, std::string>> sdp_codecs;
  std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> sdp_options;
  std::map<std::string, std::map<std::string, std::string>> rtpmap_parameters;
  std::map<RtpKey, RtpAccum> rtp_streams;
  std::map<FlowKey, NonRtpAccum> non_rtp;
  std::map<FlowKey, uint64_t> rtcp_by_flow;
};

bool supported_link(int link_layer_type) {
  return link_layer_type == DLT_LINUX_SLL || link_layer_type == DLT_EN10MB ||
         link_layer_type == DLT_RAW || link_layer_type == DLT_NULL;
}

void feed_packet(DetectSession& session, double capture_time, int link_layer_type, uint8_t* bytes, unsigned packet_length) {
  DetectResult& result = session.result;
  if (!result.error.empty()) return;
  if (!supported_link(link_layer_type)) {
    result.error = "unsupported link-layer type " + std::to_string(link_layer_type);
    return;
  }
  result.packets_read++;
  auto parsed = std::make_shared<packet>(bytes, packet_length, static_cast<size_t>(result.packets_read), link_layer_type);
    auto ip = parsed->internet_protocol();
    auto udp = parsed->user_datagram_protocol();
    if (!ip || !udp) return;

    if (auto sip = parsed->session_initiation_protocol()) {
      result.sip_packets++;
      if (sip->has_sdp()) {
        sip->codec_info(session.sdp_codecs, session.sdp_options);
        for (const auto& port : sip->rtpmap_parameters()) session.rtpmap_parameters[port.first] = port.second;
      }
    }
    if (parsed->realtime_transport_control_protocol()) {
      result.rtcp_packets++;
      FlowKey flow{ip->ip_address_src(), std::stoi(udp->port_src()), ip->ip_address_dst(), std::stoi(udp->port_dst())};
      session.rtcp_by_flow[flow]++;
      return;
    }
    auto rtp = parsed->realtime_transport_protocol();
    if (!rtp) return;

    size_t payload_size = 0;
    const uint8_t* payload = udp_payload(parsed, payload_size);
    FlowKey flow{ip->ip_address_src(), std::stoi(udp->port_src()), ip->ip_address_dst(), std::stoi(udp->port_dst())};
    if (payload && is_stun(payload, payload_size)) {
      result.stun_packets++;
      auto& acc = session.non_rtp[flow];
      acc.flow = flow;
      if (acc.packets == 0) acc.first_ts = capture_time;
      acc.last_ts = capture_time;
      acc.packets++;
      acc.stun++;
      return;
    }
    if (payload && is_dtls(payload, payload_size)) {
      result.dtls_packets++;
      auto& acc = session.non_rtp[flow];
      acc.flow = flow;
      if (acc.packets == 0) acc.first_ts = capture_time;
      acc.last_ts = capture_time;
      acc.packets++;
      acc.dtls++;
      return;
    }
    if (rtp->version() != 2) {
      auto& acc = session.non_rtp[flow];
      acc.flow = flow;
      if (acc.packets == 0) acc.first_ts = capture_time;
      acc.last_ts = capture_time;
      acc.packets++;
      acc.other++;
      return;
    }

    result.rtp_packets++;
    RtpKey key{flow, rtp->ssrc()};
    auto& acc = session.rtp_streams[key];
    acc.flow = flow;
    acc.ssrc = rtp->ssrc();
    if (acc.packets == 0) acc.first_ts = capture_time;
    acc.last_ts = capture_time;
    acc.packets++;
    acc.pt_packets[rtp->payload_type()]++;
    if (acc.have_prev && uint32_delta(rtp->timestamp(), acc.prev_ts) < 0) acc.backward_ts++;
    if (acc.have_prev) acc.ts_steps++;
    acc.have_prev = true;
    acc.prev_ts = rtp->timestamp();
    note_sequence(acc, rtp->seq_num());

    int clock = 0;
    const std::string pt = rtp->payload_type();
    const std::string dst_port = udp->port_dst();
    if (session.sdp_codecs.count(dst_port) && session.sdp_codecs[dst_port].count(pt)) {
      clock = clock_rate_of(rtpmap_with_parameters(session.sdp_codecs[dst_port][pt], parameters_for(session.rtpmap_parameters, dst_port, pt)));
    } else if (std::string static_codec; lookup_static_payload_codec(pt, static_codec)) clock = clock_rate_of(static_codec);
    // Padding-only probes reuse a media timestamp but arrive later. They are
    // not media timing, so they do not move jitter.
    if (rtp->padding_form() != PaddingForm::Probe) {
      note_jitter(acc, capture_time, rtp->timestamp(), clock);
    }
    const std::string& form = rtp->extension_form();
    if (!form.empty()) {
      if (acc.extension_form.empty()) acc.extension_form = form;
      else if (acc.extension_form != form) acc.extension_form = "mixed";
    }
    switch (rtp->padding_form()) {
      case PaddingForm::Probe:
        acc.probe_bytes += static_cast<uint64_t>(rtp->padding_size());
        break;
      case PaddingForm::Trailer:
        acc.media_bytes += rtp->payload_size();
        acc.padding_bytes += static_cast<uint64_t>(rtp->padding_size());
        break;
      case PaddingForm::Malformed:
        acc.padding_malformed++;
        acc.media_bytes += rtp->payload_size();
        break;
      case PaddingForm::None:
        acc.media_bytes += rtp->payload_size();
        break;
    }
}

DetectResult finish_detect(DetectSession& session) {
  DetectResult& result = session.result;
  for (auto& item : session.rtp_streams) {
    uint64_t rtcp_packets = 0;
    if (session.rtcp_by_flow.count(item.second.flow)) rtcp_packets += session.rtcp_by_flow[item.second.flow];
    FlowKey reverse = item.second.flow;
    std::swap(reverse.src_ip, reverse.dst_ip);
    std::swap(reverse.src_port, reverse.dst_port);
    if (session.rtcp_by_flow.count(reverse)) rtcp_packets += session.rtcp_by_flow[reverse];
    result.candidates.push_back(finish_rtp(item.second, session.sdp_codecs, session.rtpmap_parameters, rtcp_packets));
  }
  for (const auto& item : session.non_rtp) {
    result.candidates.push_back(finish_non_rtp(item.second));
  }
  std::sort(result.candidates.begin(), result.candidates.end(), [](const RtpCandidate& a, const RtpCandidate& b) {
    if (a.first_timestamp != b.first_timestamp) return a.first_timestamp < b.first_timestamp;
    return a.key < b.key;
  });
  return result;
}

void prepare_detect_globals() {
  global_options_.ignore_sip_sdp_ = false;
  global_options_.ignore_port_rules_ = false;
  global_map_port_payload_type_codec_.clear();
  global_map_port_payload_type_options_.clear();
}

}  // namespace

#ifndef RTP_ANALYZER_NO_LIBPCAP
DetectResult detect_rtp_streams(const std::string& filename) {
  prepare_detect_globals();
  DetectSession session;
  char pcap_error[PCAP_ERRBUF_SIZE];
  pcap_t* pcap = pcap_open_offline(filename.c_str(), pcap_error);
  if (!pcap) {
    session.result.error = pcap_error;
    return session.result;
  }
  const int link_layer_type = pcap_datalink(pcap);
  if (!supported_link(link_layer_type)) {
    session.result.error = "unsupported link-layer type " + std::to_string(link_layer_type);
    pcap_close(pcap);
    return session.result;
  }
  pcap_pkthdr* header = nullptr;
  const u_char* bytes = nullptr;
  while (pcap_next_ex(pcap, &header, &bytes) > 0) {
    if (!header || !bytes) continue;
    const double capture_time = static_cast<double>(header->ts.tv_sec) + static_cast<double>(header->ts.tv_usec) / 1000000.0;
    const unsigned packet_length = header->caplen <= header->len ? header->caplen : header->len;
    feed_packet(session, capture_time, link_layer_type, const_cast<uint8_t*>(bytes), packet_length);
    if (!session.result.error.empty()) break;
  }
  pcap_close(pcap);
  if (!session.result.error.empty()) return session.result;
  return finish_detect(session);
}
#endif

DetectResult detect_rtp_streams_buffer(const uint8_t* bytes, size_t size) {
  prepare_detect_globals();
  DetectSession session;
  const bool ok = read_capture_buffer(bytes, size, [&](const CapturePacketView& packet) {
    feed_packet(session, packet.timestamp_seconds, packet.link_type,
                const_cast<uint8_t*>(packet.data), static_cast<unsigned>(packet.size));
  }, session.result.error);
  if (!ok || !session.result.error.empty()) return session.result;
  return finish_detect(session);
}

std::string candidates_to_json(const DetectResult& result) {
  std::ostringstream out;
  out << std::setprecision(6) << std::fixed;
  out << "{\n";
  out << "  \"error\": " << json_string(result.error) << ",\n";
  out << "  \"packets_read\": " << result.packets_read << ",\n";
  out << "  \"sip_packets\": " << result.sip_packets << ",\n";
  out << "  \"rtp_packets\": " << result.rtp_packets << ",\n";
  out << "  \"rtcp_packets\": " << result.rtcp_packets << ",\n";
  out << "  \"stun_packets\": " << result.stun_packets << ",\n";
  out << "  \"dtls_packets\": " << result.dtls_packets << ",\n";
  out << "  \"candidates\": [\n";
  for (size_t i = 0; i < result.candidates.size(); ++i) {
    const RtpCandidate& candidate = result.candidates[i];
    out << "    {\n";
    out << "      \"key\": " << json_string(candidate.key) << ",\n";
    out << "      \"transport\": " << json_string(candidate.transport) << ",\n";
    out << "      \"src_ip\": " << json_string(candidate.src_ip) << ",\n";
    out << "      \"src_port\": " << candidate.src_port << ",\n";
    out << "      \"dst_ip\": " << json_string(candidate.dst_ip) << ",\n";
    out << "      \"dst_port\": " << candidate.dst_port << ",\n";
    out << "      \"ssrc\": " << json_string(candidate.ssrc) << ",\n";
    out << "      \"kind\": " << json_string(candidate.kind) << ",\n";
    out << "      \"codec\": " << json_string(candidate.codec) << ",\n";
    out << "      \"codec_source\": " << json_string(candidate.codec_source) << ",\n";
    out << "      \"payload_types\": [";
    for (size_t p = 0; p < candidate.payload_types.size(); ++p) {
      const PayloadTypeInfo& info = candidate.payload_types[p];
      if (p) out << ", ";
      out << "{\"pt\": " << info.pt
          << ", \"codec\": " << json_string(info.codec)
          << ", \"codec_source\": " << json_string(info.codec_source)
          << ", \"packets\": " << info.packets << "}";
    }
    out << "],\n";
    out << "      \"packet_count\": " << candidate.packet_count << ",\n";
    out << "      \"first_timestamp\": " << candidate.first_timestamp << ",\n";
    out << "      \"last_timestamp\": " << candidate.last_timestamp << ",\n";
    out << "      \"duration_seconds\": " << candidate.duration_seconds << ",\n";
    out << "      \"seq_first\": " << candidate.seq_first << ",\n";
    out << "      \"seq_last\": " << candidate.seq_last << ",\n";
    out << "      \"sequence_gaps\": " << candidate.sequence_gaps << ",\n";
    out << "      \"packets_lost_estimate\": " << candidate.packets_lost_estimate << ",\n";
    if (candidate.jitter_known) out << "      \"jitter_seconds\": " << candidate.jitter_seconds << ",\n";
    else out << "      \"jitter_seconds\": null,\n";
    out << "      \"clock_rate\": " << candidate.clock_rate << ",\n";
    out << "      \"encoding_parameters\": " << json_string(candidate.encoding_parameters) << ",\n";
    out << "      \"rtcp_packets\": " << candidate.rtcp_packets << ",\n";
    if (!candidate.extension_form.empty()) {
      out << "      \"header_extension\": " << json_string(candidate.extension_form) << ",\n";
    }
    if (candidate.probe_bytes || candidate.padding_bytes || candidate.padding_malformed) {
      out << "      \"media_bytes\": " << candidate.media_bytes << ",\n";
      out << "      \"padding_bytes\": " << candidate.padding_bytes << ",\n";
      out << "      \"probe_bytes\": " << candidate.probe_bytes << ",\n";
      out << "      \"media_bitrate_bps\": " << candidate.media_bitrate_bps << ",\n";
      out << "      \"probe_bitrate_bps\": " << candidate.probe_bitrate_bps << ",\n";
    }
    out << "      \"flags\": [";
    for (size_t f = 0; f < candidate.flags.size(); ++f) {
      if (f) out << ", ";
      out << "{\"name\": " << json_string(candidate.flags[f].name)
          << ", \"reason\": " << json_string(candidate.flags[f].reason) << "}";
    }
    out << "],\n";
    out << "      \"suspicious\": " << (candidate.suspicious ? "true" : "false") << ",\n";
    out << "      \"selected_by_default\": " << (candidate.selected_by_default ? "true" : "false") << "\n";
    out << "    }";
    if (i + 1 != result.candidates.size()) out << ",";
    out << "\n";
  }
  out << "  ]\n}\n";
  return out.str();
}

std::string candidates_to_table(const DetectResult& result) {
  std::ostringstream out;
  if (!result.error.empty()) {
    out << "error: " << result.error << "\n";
    return out.str();
  }
  out << "packets_read " << result.packets_read
      << "  sip " << result.sip_packets
      << "  rtp " << result.rtp_packets
      << "  rtcp " << result.rtcp_packets
      << "  stun " << result.stun_packets
      << "  dtls " << result.dtls_packets
      << "  candidates " << result.candidates.size() << "\n";
  out << std::left
      << std::setw(62) << "key"
      << std::setw(8) << "kind"
      << std::setw(8) << "pkts"
      << std::setw(10) << "seconds"
      << std::setw(18) << "codec"
      << std::setw(12) << "source"
      << "flags\n";
  out << std::fixed << std::setprecision(3);
  for (const RtpCandidate& candidate : result.candidates) {
    std::string flags;
    for (const StreamFlag& flag : candidate.flags) {
      if (!flags.empty()) flags += ",";
      flags += flag.name;
    }
    out << std::left
        << std::setw(62) << candidate.key
        << std::setw(8) << candidate.kind
        << std::setw(8) << candidate.packet_count
        << std::setw(10) << candidate.duration_seconds
        << std::setw(18) << candidate.codec
        << std::setw(12) << candidate.codec_source
        << flags << "\n";
  }
  return out.str();
}
