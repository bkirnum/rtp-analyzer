#pragma once

#include <map>
#include <string>
#include <vector>

// One RTP packet observed in capture order. Payload type is part of the
// flow so a handover stays on the codec that changed SSRC.
struct SsrcObservation {
  std::string src_ip;
  int src_port = 0;
  std::string dst_ip;
  int dst_port = 0;
  std::string payload_type;
  std::string ssrc;
};

inline std::string ssrc_chain_flow(const std::string& src_ip, int src_port,
                                   const std::string& dst_ip, int dst_port,
                                   const std::string& payload_type) {
  return src_ip + ":" + std::to_string(src_port) + "|" + dst_ip + ":" +
         std::to_string(dst_port) + "|" + payload_type;
}

inline std::string ssrc_chain_id(const std::string& flow, const std::string& ssrc) {
  return flow + "|" + ssrc;
}

// Map each flow+SSRC to the first SSRC of its handover chain.
// SSRCs whose packet ranges overlap are concurrent layers and stay separate.
// A new SSRC joins the most recently finished chain on that flow when its
// first packet arrives after that chain's last packet. Sequence numbers are
// not used: a lost packet or a restarted sequence is still a handover, and
// neighbouring sequence spaces are still separate layers when they overlap.
inline std::map<std::string, std::string> ssrc_handover_chains(
    const std::vector<SsrcObservation>& packets) {
  struct Span {
    std::string ssrc;
    size_t first = 0;
    size_t last = 0;
  };
  std::map<std::string, std::vector<Span>> by_flow;
  std::map<std::string, std::map<std::string, size_t>> index_of;
  for (size_t i = 0; i < packets.size(); ++i) {
    const SsrcObservation& packet = packets[i];
    const std::string flow = ssrc_chain_flow(packet.src_ip, packet.src_port, packet.dst_ip,
                                             packet.dst_port, packet.payload_type);
    auto& seen = index_of[flow];
    const auto found = seen.find(packet.ssrc);
    if (found == seen.end()) {
      seen[packet.ssrc] = by_flow[flow].size();
      by_flow[flow].push_back(Span{packet.ssrc, i, i});
    } else {
      by_flow[flow][found->second].last = i;
    }
  }

  std::map<std::string, std::string> canonical;
  for (auto& entry : by_flow) {
    struct Chain {
      std::string canonical;
      size_t last = 0;
    };
    std::vector<Chain> chains;
    for (const Span& span : entry.second) {
      int chosen = -1;
      size_t chosen_last = 0;
      bool tied = false;
      for (size_t c = 0; c < chains.size(); ++c) {
        if (chains[c].last >= span.first) continue;
        if (chosen < 0 || chains[c].last > chosen_last) {
          chosen = static_cast<int>(c);
          chosen_last = chains[c].last;
          tied = false;
        } else if (chains[c].last == chosen_last) {
          tied = true;
        }
      }
      std::string id = span.ssrc;
      if (chosen >= 0 && !tied) {
        id = chains[static_cast<size_t>(chosen)].canonical;
        chains[static_cast<size_t>(chosen)].last = span.last;
      } else {
        chains.push_back(Chain{span.ssrc, span.last});
      }
      canonical[ssrc_chain_id(entry.first, span.ssrc)] = id;
    }
  }
  return canonical;
}

inline std::string ssrc_chain_canonical(const std::map<std::string, std::string>& chains,
                                        const std::string& src_ip, int src_port,
                                        const std::string& dst_ip, int dst_port,
                                        const std::string& payload_type,
                                        const std::string& ssrc) {
  const std::string flow = ssrc_chain_flow(src_ip, src_port, dst_ip, dst_port, payload_type);
  const auto found = chains.find(ssrc_chain_id(flow, ssrc));
  if (found == chains.end()) return ssrc;
  return found->second;
}
