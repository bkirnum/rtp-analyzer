#pragma once

#include "Packet.h"
#include "detect.hpp"
#include "ssrc_chain.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

struct ScannedStream {
  std::string dst_port;
  std::set<std::string> payload_types;
  std::map<std::string, std::string> sdp_codec_by_pt;
  std::map<std::string, std::string> encoding_parameters_by_pt;
};

struct CaptureScanResult {
  std::map<std::string, ScannedStream> seen;
  std::map<std::string, bool> encrypted_ports;
  std::vector<SsrcObservation> ssrc_observations;
  std::map<std::string, std::string> ssrc_chains;
};

inline const uint8_t* capture_udp_payload(const std::shared_ptr<packet>& parsed, size_t& size) {
  size = 0;
  if (!parsed) return nullptr;
  auto udp = parsed->user_datagram_protocol();
  if (!udp || !parsed->data()) return nullptr;
  const size_t start = udp->start() + udp->size();
  if (start > parsed->size()) return nullptr;
  size = parsed->size() - start;
  return parsed->data() + start;
}

inline bool capture_is_stun(const uint8_t* payload, size_t size) {
  return size >= 20 && payload[4] == 0x21 && payload[5] == 0x12 &&
         payload[6] == 0xa4 && payload[7] == 0x42;
}

inline bool capture_is_dtls(const uint8_t* payload, size_t size) {
  if (size < 13) return false;
  if (payload[0] < 20 || payload[0] > 25) return false;
  return payload[1] == 0xfe &&
         (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc);
}

inline std::string ssrc_chain_canonical_for_packet(
    const std::map<std::string, std::string>& chains,
    const std::shared_ptr<packet>& parsed) {
  if (!parsed) return {};
  auto ip = parsed->internet_protocol();
  auto transport = parsed->transport_layer();
  auto rtp = parsed->realtime_transport_protocol();
  if (!ip || !transport || !rtp) return {};
  return ssrc_chain_canonical(chains,
                              ip->ip_address_src(), std::stoi(transport->port_src()),
                              ip->ip_address_dst(), std::stoi(transport->port_dst()),
                              rtp->payload_type(), rtp->ssrc());
}

// Shared pre-pass scanner for native rtp_process and WebAssembly stream_stats:
// collects SIP/SDP codec maps, rtpmap parameters, RTP/SAVP encryption flags,
// seen RTP stream keys/payload types, and ordered SSRC observations.
class CaptureScanner {
 public:
  void observe_packet(const std::shared_ptr<packet>& parsed) {
    if (!parsed) return;
    if (auto sip = parsed->session_initiation_protocol()) {
      if (sip->has_sdp()) {
        std::map<std::string, std::map<std::string, std::string>> codecs;
        std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> options;
        sip->codec_info(codecs, options);
        for (const auto& port : codecs) {
          for (const auto& pt : port.second) {
            sdp_by_port_[port.first][pt.first] = pt.second;
          }
        }
        for (const auto& port : sip->rtpmap_parameters()) {
          for (const auto& pt : port.second) {
            encoding_by_port_[port.first][pt.first] = pt.second;
          }
        }
        // RTP/SAVP (and RTP/SAVPF) sets the port encrypted. There is no decryptor,
        // so that flag is what keeps Opus TOC columns off a ciphertext CSV.
        for (const auto& entry : sip->map_port_encrypted()) {
          result_.encrypted_ports[entry.first] = entry.second;
        }
      }
    }
    auto rtp = parsed->realtime_transport_protocol();
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!rtp || !udp || !ip || rtp->version() != 2) return;
    size_t payload_size = 0;
    const uint8_t* payload = capture_udp_payload(parsed, payload_size);
    if (payload && (capture_is_stun(payload, payload_size) || capture_is_dtls(payload, payload_size))) {
      return;
    }
    const int src_port = std::stoi(udp->port_src());
    const int dst_port = std::stoi(udp->port_dst());
    const std::string key = make_rtp_stream_key(ip->ip_address_src(), src_port,
                                                ip->ip_address_dst(), dst_port,
                                                rtp->ssrc());
    ScannedStream& stream = result_.seen[key];
    stream.dst_port = udp->port_dst();
    stream.payload_types.insert(rtp->payload_type());
    result_.ssrc_observations.push_back(SsrcObservation{
        ip->ip_address_src(), src_port,
        ip->ip_address_dst(), dst_port,
        rtp->payload_type(), rtp->ssrc(), rtp->seq_num()});
  }

  CaptureScanResult finish() {
    for (auto& item : result_.seen) {
      const auto sdp = sdp_by_port_.find(item.second.dst_port);
      if (sdp != sdp_by_port_.end()) item.second.sdp_codec_by_pt = sdp->second;
      const auto parameters = encoding_by_port_.find(item.second.dst_port);
      if (parameters != encoding_by_port_.end()) {
        item.second.encoding_parameters_by_pt = parameters->second;
      }
    }
    result_.ssrc_chains = ssrc_handover_chains(result_.ssrc_observations);
    return std::move(result_);
  }

 private:
  std::map<std::string, std::map<std::string, std::string>> sdp_by_port_;
  std::map<std::string, std::map<std::string, std::string>> encoding_by_port_;
  CaptureScanResult result_;
};
