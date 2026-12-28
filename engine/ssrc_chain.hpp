#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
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
  uint16_t seq = 0;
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

inline int ssrc_seq_delta(uint16_t curr, uint16_t prev) {
  return static_cast<int16_t>(curr - prev);
}

// A late packet from the old SSRC is still a handover when it arrives only a
// couple of packets after the new SSRC starts and its sequence sits next to
// the old stream. A layer that keeps sending after that is concurrent.
constexpr size_t kSsrcReorderPackets = 2;
constexpr int kSsrcReorderSeqWindow = 2;

// Map each flow+SSRC to the first SSRC of its handover chain.
// SSRCs whose packet ranges overlap are concurrent layers and stay separate,
// unless the earlier SSRC only leaves a short reordered tail. A new SSRC
// joins the most recently finished chain on that flow when its first packet
// arrives after that chain, or when that tail is the only overlap. A lost
// packet or a restarted sequence is still a handover, and neighbouring
// sequence spaces stay separate layers when they overlap.
inline std::map<std::string, std::string> ssrc_handover_chains(
    const std::vector<SsrcObservation>& packets) {
  struct Span {
    std::string ssrc;
    size_t first = 0;
    size_t last = 0;
    std::vector<std::pair<size_t, uint16_t>> seen;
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
      Span span{packet.ssrc, i, i, {}};
      span.seen.push_back({i, packet.seq});
      by_flow[flow].push_back(std::move(span));
    } else {
      Span& span = by_flow[flow][found->second];
      span.last = i;
      span.seen.push_back({i, packet.seq});
    }
  }

  std::map<std::string, std::string> canonical;
  for (auto& entry : by_flow) {
    struct Chain {
      std::string canonical;
      size_t last = 0;
      std::vector<std::pair<size_t, uint16_t>> seen;
    };
    auto accepts = [](const Chain& chain, const Span& span) {
      if (chain.last < span.first) return true;
      bool have_before = false;
      uint16_t last_seq_before = 0;
      size_t late = 0;
      std::vector<uint16_t> late_seqs;
      for (const auto& packet : chain.seen) {
        if (packet.first < span.first) {
          last_seq_before = packet.second;
          have_before = true;
        } else {
          late++;
          late_seqs.push_back(packet.second);
        }
      }
      if (!have_before || late == 0 || late > kSsrcReorderPackets) return false;
      for (uint16_t seq : late_seqs) {
        const int delta = ssrc_seq_delta(seq, last_seq_before);
        if (delta < -kSsrcReorderSeqWindow || delta > kSsrcReorderSeqWindow) return false;
      }
      return true;
    };
    std::vector<Chain> chains;
    for (const Span& span : entry.second) {
      int chosen = -1;
      size_t chosen_last = 0;
      bool tied = false;
      for (size_t c = 0; c < chains.size(); ++c) {
        if (!accepts(chains[c], span)) continue;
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
        Chain& chain = chains[static_cast<size_t>(chosen)];
        id = chain.canonical;
        chain.last = span.last > chain.last ? span.last : chain.last;
        chain.seen.insert(chain.seen.end(), span.seen.begin(), span.seen.end());
        std::sort(chain.seen.begin(), chain.seen.end());
      } else {
        chains.push_back(Chain{span.ssrc, span.last, span.seen});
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

inline std::string ssrc_chain_canonical(const std::map<std::string, std::string>& chains,
                                        const SsrcObservation& observation) {
  return ssrc_chain_canonical(chains, observation.src_ip, observation.src_port,
                              observation.dst_ip, observation.dst_port,
                              observation.payload_type, observation.ssrc);
}
