// Unit tests for Packet.cpp: RTP bounds/extensions, RTCP PSFB FIR,
// out-of-order IP fragment and TCP segment reassembly, and IPv6 UDP/RTP.

#include "Options.h"
#include "Packet.h"

#include <pcap.h>

#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

extern Options global_options_;

namespace {

int fail(const std::string& message) {
  std::cerr << message << "\n";
  return 1;
}

void append_u16(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

void append_u32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value >> 24));
  out.push_back(static_cast<uint8_t>(value >> 16));
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

std::vector<uint8_t> eth_ipv4(uint8_t proto, uint16_t id, uint16_t flags_frag,
                              const std::vector<uint8_t>& payload) {
  const uint16_t total_len = static_cast<uint16_t>(20 + payload.size());
  std::vector<uint8_t> frame = {
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x08, 0x00,
      0x45, 0x00,
  };
  append_u16(frame, total_len);
  append_u16(frame, id);
  append_u16(frame, flags_frag);
  frame.push_back(64);
  frame.push_back(proto);
  append_u16(frame, 0);
  frame.insert(frame.end(), {192, 0, 2, 1, 198, 51, 100, 1});
  frame.insert(frame.end(), payload.begin(), payload.end());
  return frame;
}

std::vector<uint8_t> tcp_segment(uint16_t sport, uint16_t dport, uint32_t seq, bool psh,
                                 const std::string& body) {
  std::vector<uint8_t> seg;
  append_u16(seg, sport);
  append_u16(seg, dport);
  append_u32(seg, seq);
  append_u32(seg, 1);
  const uint16_t misc = static_cast<uint16_t>((5u << 12) | (psh ? 0x018u : 0x010u));
  append_u16(seg, misc);
  append_u16(seg, 65535);
  append_u16(seg, 0);
  append_u16(seg, 0);
  seg.insert(seg.end(), body.begin(), body.end());
  return seg;
}

int check_rtp_bounds_and_extensions() {
  // Truncated RTP packets must reset without out-of-bounds reads.
  for (size_t len : {size_t{0}, size_t{1}, size_t{4}, size_t{8}, size_t{12}}) {
    std::vector<uint8_t> buf(len, 0);
    if (!buf.empty()) buf[0] = 0x80;
    realtime_transport_protocol parsed(buf, 0, buf.size());
    if (parsed.version() != 0 || parsed.payload() != nullptr || parsed.payload_size() != 0) {
      return fail("truncated RTP packet of length " + std::to_string(len) + " did not reset cleanly");
    }
  }

  // Truncated CSRC list (CC=2 requires 8 extra bytes plus at least 1 payload byte).
  std::vector<uint8_t> short_csrc(16, 0);
  short_csrc[0] = 0x82;
  realtime_transport_protocol parsed_csrc(short_csrc, 0, short_csrc.size());
  if (parsed_csrc.version() != 0 || parsed_csrc.payload() != nullptr) {
    return fail("truncated CSRC list did not reset cleanly");
  }

  // Truncated extension header (X=1 with only 14 bytes total).
  std::vector<uint8_t> short_ext(14, 0);
  short_ext[0] = 0x90;
  realtime_transport_protocol parsed_short_ext(short_ext, 0, short_ext.size());
  if (parsed_short_ext.version() != 0 || parsed_short_ext.payload() != nullptr) {
    return fail("truncated extension header did not reset cleanly");
  }

  // RFC 8285 one-byte extension with leading padding (id=0), valid element,
  // and id=15 terminator followed by trailing bytes.
  std::vector<uint8_t> one_byte = {
      0x90, 111, 0x00, 0x01,
      0x00, 0x00, 0x00, 0xa0,
      0x01, 0x02, 0x03, 0x04,
      0xBE, 0xDE, 0x00, 0x02,  // profile 0xBEDE, 2 words (8 bytes)
      0x00,                    // padding byte (id=0)
      0x11, 0xaa, 0xbb,        // id=1, len=2 bytes (L=1)
      0xF0, 0xFF, 0xFF, 0xFF,  // id=15 terminator + ignored trailing bytes
      0xde, 0xad, 0xbe, 0xef,  // payload
  };
  realtime_transport_protocol parsed_one(one_byte, 0, one_byte.size());
  if (parsed_one.version() != 2 || parsed_one.extension_form() != "one-byte" ||
      parsed_one.payload_size() != 4 || parsed_one.payload()[0] != 0xde) {
    return fail("one-byte header extension with padding and id=15 failed to parse");
  }

  // One-byte extension whose element length overshoots extension_size_ must stop safely.
  std::vector<uint8_t> one_byte_over = {
      0x90, 111, 0x00, 0x02,
      0x00, 0x00, 0x01, 0x40,
      0x01, 0x02, 0x03, 0x04,
      0xBE, 0xDE, 0x00, 0x01,  // 4 bytes of extension data
      0x1F, 0x11, 0x22, 0x33,  // id=1, len=16 (> 4 bytes)
      0xca, 0xfe,              // payload
  };
  realtime_transport_protocol parsed_over(one_byte_over, 0, one_byte_over.size());
  if (parsed_over.version() != 2 || parsed_over.extension_form() != "one-byte" ||
      parsed_over.payload_size() != 2 || parsed_over.payload()[0] != 0xca) {
    return fail("oversized one-byte extension element did not stop safely");
  }

  // RFC 8285 two-byte extension with app bits (0x1005) and padding.
  std::vector<uint8_t> two_byte = {
      0x90, 111, 0x00, 0x03,
      0x00, 0x00, 0x01, 0xe0,
      0x01, 0x02, 0x03, 0x04,
      0x10, 0x05, 0x00, 0x01,  // profile 0x1005, 1 word (4 bytes)
      0x00, 0x01, 0x01, 0x55,  // pad, id=1, len=1, data=0x55
      0x42, 0x43, 0x44,        // payload
  };
  realtime_transport_protocol parsed_two(two_byte, 0, two_byte.size());
  if (parsed_two.version() != 2 || parsed_two.extension_form() != "two-byte" ||
      parsed_two.payload_size() != 3 || parsed_two.payload()[0] != 0x42) {
    return fail("two-byte header extension with padding failed to parse");
  }

  return 0;
}

int check_rtcp_fir_multiple_fci() {
  // RFC 5104 PSFB FIR (PT=206, FMT=4) with 2 FCI entries + compound RR.
  std::vector<uint8_t> compound;
  // FIR header: V=2, P=0, FMT=4 -> 0x84, PT=206, length=6 (24 bytes follow)
  compound.push_back(0x84);
  compound.push_back(206);
  append_u16(compound, 6);
  append_u32(compound, 0xaaaaaaaa);  // sender SSRC
  append_u32(compound, 0x00000000);  // media SSRC (unused in FIR)
  // FCI 1: SSRC 0x11223344, seq 7
  append_u32(compound, 0x11223344);
  compound.insert(compound.end(), {7, 0, 0, 0});
  // FCI 2: SSRC 0x55667788, seq 19
  append_u32(compound, 0x55667788);
  compound.insert(compound.end(), {19, 0, 0, 0});
  // Compound trailing RR: V=2, RC=0 -> 0x80, PT=201, length=1 (4 bytes follow)
  compound.push_back(0x80);
  compound.push_back(201);
  append_u16(compound, 1);
  append_u32(compound, 0xaaaaaaaa);

  realtime_transport_control_protocol parsed(compound, 0, compound.size());
  const std::string text = parsed.rtcp();
  if (text.find("FIR") == std::string::npos ||
      text.find("0x11223344, 7") == std::string::npos ||
      text.find("0x55667788, 19") == std::string::npos) {
    return fail("multi-FCI compound FIR failed to parse: " + text);
  }

  // Truncated FIR (length says 16 bytes follow, only 10 bytes present) must reset cleanly.
  std::vector<uint8_t> truncated = {
      0x84, 206, 0x00, 0x04,
      0xaa, 0xaa, 0xaa, 0xaa,
      0x00, 0x00, 0x00, 0x00,
      0x11, 0x22,
  };
  realtime_transport_control_protocol parsed_trunc(truncated, 0, truncated.size());
  if (!parsed_trunc.rtcp().empty()) {
    return fail("truncated FIR did not reset cleanly: " + parsed_trunc.rtcp());
  }
  return 0;
}

int check_out_of_order_ip_fragments() {
  // Build a 24-byte UDP datagram (8-byte UDP header + 16-byte RTP packet)
  // split into 3 x 8-byte IPv4 fragments and feed fragment 1 before fragment 0.
  std::vector<uint8_t> udp_and_rtp;
  append_u16(udp_and_rtp, 4000);
  append_u16(udp_and_rtp, 4002);
  append_u16(udp_and_rtp, 24);
  append_u16(udp_and_rtp, 0);
  // 12-byte RTP header + 4-byte payload
  udp_and_rtp.insert(udp_and_rtp.end(), {
      0x80, 0, 0x00, 0x2a,
      0x00, 0x00, 0x00, 0xa0,
      0x01, 0x02, 0x03, 0x04,
      0xde, 0xad, 0xbe, 0xef,
  });

  std::vector<uint8_t> f0_bytes = eth_ipv4(
      17, 0x1234, 0x2000 | 0, std::vector<uint8_t>(udp_and_rtp.begin(), udp_and_rtp.begin() + 8));
  std::vector<uint8_t> f1_bytes = eth_ipv4(
      17, 0x1234, 0x2000 | 1, std::vector<uint8_t>(udp_and_rtp.begin() + 8, udp_and_rtp.begin() + 16));
  std::vector<uint8_t> f2_bytes = eth_ipv4(
      17, 0x1234, 0x0000 | 2, std::vector<uint8_t>(udp_and_rtp.begin() + 16, udp_and_rtp.end()));

  auto p0 = std::make_shared<packet>(f0_bytes.data(), f0_bytes.size(), 1, DLT_EN10MB);
  auto p1 = std::make_shared<packet>(f1_bytes.data(), f1_bytes.size(), 2, DLT_EN10MB);
  auto p2 = std::make_shared<packet>(f2_bytes.data(), f2_bytes.size(), 3, DLT_EN10MB);

  fragmented_packet_list list;
  list.put(p1);  // out of order: offset 1 before offset 0
  list.put(p0);
  list.get(p2);
  p2->transport_layer_process();
  p2->application_layer_process();

  auto rtp = p2->realtime_transport_protocol();
  if (!rtp || rtp->version() != 2 || rtp->seq_num() != 42 || rtp->ssrc() != "0x01020304" ||
      rtp->payload_size() != 4 || rtp->payload()[0] != 0xde || rtp->payload()[3] != 0xef) {
    return fail("out-of-order IPv4 fragment reassembly produced invalid RTP");
  }
  return 0;
}

int check_out_of_order_tcp_segments() {
  const std::string part0 =
      "INVITE sip:bob@example.invalid SIP/2.0\r\n"
      "From: <sip:alice@example.com>\r\n"
      "To: <sip:bob@example.invalid>\r\n";
  const std::string part1 =
      "Call-ID: tcp-reorder\r\n"
      "Content-Type: application/sdp\r\n\r\n";
  const std::string part2 =
      "v=0\r\n"
      "c=IN IP4 192.0.2.1\r\n"
      "m=audio 6000 RTP/AVP 0\r\n"
      "a=rtpmap:0 PCMU/8000\r\n";

  // Sequence numbers wrap across UINT32_MAX between part0 and part1.
  const uint32_t seq0 = 0xFFFFFFE0u;
  const uint32_t seq1 = seq0 + static_cast<uint32_t>(part0.size());
  const uint32_t seq2 = seq1 + static_cast<uint32_t>(part1.size());

  std::vector<uint8_t> f0 = eth_ipv4(6, 1, 0, tcp_segment(5060, 5060, seq0, false, part0));
  std::vector<uint8_t> f1 = eth_ipv4(6, 2, 0, tcp_segment(5060, 5060, seq1, false, part1));
  std::vector<uint8_t> f2 = eth_ipv4(6, 3, 0, tcp_segment(5060, 5060, seq2, true, part2));

  auto s0 = std::make_shared<packet>(f0.data(), f0.size(), 1, DLT_EN10MB);
  auto s1 = std::make_shared<packet>(f1.data(), f1.size(), 2, DLT_EN10MB);
  auto s2 = std::make_shared<packet>(f2.data(), f2.size(), 3, DLT_EN10MB);

  segmented_packet_list list;
  list.put(s1);  // out of order across 32-bit sequence wrap
  list.put(s0);
  list.get(s2);
  s2->application_layer_process();

  auto sip = s2->session_initiation_protocol();
  if (!sip || !sip->has_sdp() || sip->media_port("audio") != "6000") {
    return fail("out-of-order TCP segment reassembly failed to parse SIP/SDP");
  }
  return 0;
}

int check_ipv6_udp_rtp() {
  std::vector<uint8_t> udp_and_rtp;
  append_u16(udp_and_rtp, 4000);
  append_u16(udp_and_rtp, 4002);
  append_u16(udp_and_rtp, 24);
  append_u16(udp_and_rtp, 0);
  udp_and_rtp.insert(udp_and_rtp.end(), {
      0x80, 0, 0x00, 0x07,
      0x00, 0x00, 0x00, 0xa0,
      0x0a, 0x0b, 0x0c, 0x0d,
      0x11, 0x22, 0x33, 0x44,
  });

  // Ethernet (IPv6 0x86dd) + 40-byte IPv6 header (2001:db8::1 -> 2001:db8::2, next=17)
  std::vector<uint8_t> frame = {
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x86, 0xdd,
      0x60, 0x00, 0x00, 0x00,
  };
  append_u16(frame, static_cast<uint16_t>(udp_and_rtp.size()));
  frame.push_back(17);  // UDP
  frame.push_back(64);  // Hop limit
  // 2001:0db8::1
  frame.insert(frame.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
  // 2001:0db8::2
  frame.insert(frame.end(), {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2});
  frame.insert(frame.end(), udp_and_rtp.begin(), udp_and_rtp.end());

  packet parsed(frame.data(), frame.size(), 1, DLT_EN10MB);
  auto ip = parsed.internet_protocol();
  auto rtp = parsed.realtime_transport_protocol();
  if (!ip || ip->version() != 6 || ip->more_fragments() || ip->protocol() != "UDP") {
    return fail("IPv6 header did not initialize cleanly");
  }
  if (!rtp || rtp->version() != 2 || rtp->seq_num() != 7 || rtp->ssrc() != "0x0a0b0c0d" ||
      rtp->payload_size() != 4) {
    return fail("IPv6 UDP/RTP packet failed to parse");
  }
  return 0;
}

}  // namespace

int main() {
  global_options_.ignore_sip_sdp_ = false;
  global_options_.ignore_port_rules_ = false;
  if (const int status = check_rtp_bounds_and_extensions()) return status;
  if (const int status = check_rtcp_fir_multiple_fci()) return status;
  if (const int status = check_out_of_order_ip_fragments()) return status;
  if (const int status = check_out_of_order_tcp_segments()) return status;
  if (const int status = check_ipv6_udp_rtp()) return status;
  return 0;
}
