// Parser and detect accounting for RTP padding.
// An oversized count must not be reported as a padding-only probe.

#include "Packet.h"
#include "detect.hpp"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int fail(const std::string& message) {
  std::cerr << message << "\n";
  return 1;
}

std::vector<uint8_t> rtp(bool padding, const std::vector<uint8_t>& body, uint16_t seq) {
  std::vector<uint8_t> packet(12 + body.size());
  packet[0] = padding ? 0xA0 : 0x80;
  packet[1] = 111;
  packet[2] = static_cast<uint8_t>(seq >> 8);
  packet[3] = static_cast<uint8_t>(seq);
  packet[8] = 0;
  packet[9] = 0;
  packet[10] = 0;
  packet[11] = 1;
  if (!body.empty()) std::memcpy(packet.data() + 12, body.data(), body.size());
  return packet;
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

uint16_t ip_checksum(const uint8_t* header) {
  uint32_t sum = 0;
  for (int i = 0; i < 10; ++i) {
    sum += (static_cast<uint16_t>(header[i * 2]) << 8) | header[i * 2 + 1];
  }
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return static_cast<uint16_t>(~sum);
}

std::vector<uint8_t> frame_for(const std::vector<uint8_t>& rtp_packet) {
  const uint16_t udp_len = static_cast<uint16_t>(8 + rtp_packet.size());
  const uint16_t ip_len = static_cast<uint16_t>(20 + udp_len);
  std::vector<uint8_t> frame = {
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x08, 0x00,
      0x45, 0x00,
  };
  append_u16(frame, ip_len);
  append_u16(frame, 1);
  append_u16(frame, 0);
  frame.push_back(64);
  frame.push_back(17);
  append_u16(frame, 0);
  frame.insert(frame.end(), {192, 0, 2, 1, 198, 51, 100, 1});
  const uint16_t sum = ip_checksum(frame.data() + 14);
  frame[24] = static_cast<uint8_t>(sum >> 8);
  frame[25] = static_cast<uint8_t>(sum);
  append_u16(frame, 4000);
  append_u16(frame, 4002);
  append_u16(frame, udp_len);
  append_u16(frame, 0);
  frame.insert(frame.end(), rtp_packet.begin(), rtp_packet.end());
  return frame;
}

void append_le32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value >> 16));
  out.push_back(static_cast<uint8_t>(value >> 24));
}

std::vector<uint8_t> pcap_of(const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& packets) {
  std::vector<uint8_t> out;
  append_le32(out, 0xA1B2C3D4);
  append_le32(out, 0x00040002);
  append_le32(out, 0);
  append_le32(out, 0);
  append_le32(out, 65535);
  append_le32(out, 1);
  for (const auto& item : packets) {
    append_le32(out, 1'700'000'000);
    append_le32(out, item.first);
    append_le32(out, static_cast<uint32_t>(item.second.size()));
    append_le32(out, static_cast<uint32_t>(item.second.size()));
    out.insert(out.end(), item.second.begin(), item.second.end());
  }
  return out;
}

int check_parser() {
  const auto plain = rtp(false, {1, 2, 3, 4}, 0);
  realtime_transport_protocol parsed_plain(plain, 0, plain.size());
  if (parsed_plain.padding_form() != PaddingForm::None || parsed_plain.payload_size() != 4 || parsed_plain.padding_size() != 0) {
    return fail("unpadded packet did not report PaddingForm::None");
  }
  const auto trailer = rtp(true, {1, 2, 3, 4, 0, 0, 0, 4}, 1);
  realtime_transport_protocol parsed_trailer(trailer, 0, trailer.size());
  if (parsed_trailer.padding_form() != PaddingForm::Trailer || parsed_trailer.payload_size() != 4 || parsed_trailer.padding_size() != 4) {
    return fail("trailer padding was not split from the media");
  }
  const auto probe = rtp(true, {0, 0, 0, 4}, 2);
  realtime_transport_protocol parsed_probe(probe, 0, probe.size());
  if (parsed_probe.padding_form() != PaddingForm::Probe || parsed_probe.payload_size() != 0 || parsed_probe.padding_size() != 4) {
    return fail("padding-only packet was not a probe");
  }
  const auto zero = rtp(true, {1, 2, 3, 0}, 3);
  realtime_transport_protocol parsed_zero(zero, 0, zero.size());
  if (parsed_zero.padding_form() != PaddingForm::Malformed || parsed_zero.payload_size() != 4) {
    return fail("a zero padding count changed the payload");
  }
  const auto over = rtp(true, {1, 2, 3, 9}, 4);
  realtime_transport_protocol parsed_over(over, 0, over.size());
  if (parsed_over.padding_form() != PaddingForm::Malformed || parsed_over.payload_size() != 4) {
    return fail("an oversized padding count was treated as a probe or erased the payload");
  }
  if (std::string(padding_form_name(PaddingForm::None)) != "" ||
      std::string(padding_form_name(PaddingForm::Probe)) != "probe" ||
      std::string(padding_form_name(PaddingForm::Trailer)) != "trailer" ||
      std::string(padding_form_name(PaddingForm::Malformed)) != "malformed") {
    return fail("padding_form_name did not match wire strings");
  }
  return 0;
}

int check_accounting() {
  const auto file = pcap_of({
      {0, frame_for(rtp(false, {1, 2, 3, 4}, 10))},
      {10000, frame_for(rtp(true, {0, 0, 0, 4}, 11))},
      {20000, frame_for(rtp(true, {1, 2, 3, 4, 0, 0, 0, 4}, 12))},
      {30000, frame_for(rtp(true, {1, 2, 3, 9}, 13))},
      {40000, frame_for(rtp(true, {1, 2, 3, 0}, 14))},
  });
  const DetectResult result = detect_rtp_streams_buffer(file.data(), file.size());
  if (!result.error.empty()) return fail(result.error);
  if (result.candidates.size() != 1) return fail("padding capture did not make one RTP candidate");
  const RtpCandidate& row = result.candidates[0];
  if (row.sequence_gaps != 0 || row.packets_lost_estimate != 0 || row.seq_first != 10 || row.seq_last != 14) {
    return fail("padding changed sequence or loss");
  }
  if (row.media_bytes != 16 || row.probe_bytes != 4 || row.padding_bytes != 4 || row.padding_malformed != 2) {
    return fail("probe bytes were counted as media, or malformed padding was counted as a probe");
  }
  const double media_rate = static_cast<double>(row.media_bytes) * 8.0 / row.duration_seconds;
  const double probe_rate = static_cast<double>(row.probe_bytes) * 8.0 / row.duration_seconds;
  const double combined = static_cast<double>(row.media_bytes + row.probe_bytes) * 8.0 / row.duration_seconds;
  if (row.media_bitrate_bps != media_rate || row.probe_bitrate_bps != probe_rate) {
    return fail("bitrate is not bytes times 8 over the stream duration");
  }
  if (row.media_bitrate_bps == combined || !(row.probe_bitrate_bps > 0.0)) {
    return fail("probe bitrate was folded into the media bitrate");
  }
  bool flagged = false;
  for (const StreamFlag& flag : row.flags) {
    if (flag.name == "padding_malformed") flagged = true;
  }
  if (!flagged) return fail("malformed padding was not flagged");
  return 0;
}

}  // namespace

int main() {
  if (const int status = check_parser()) return status;
  if (const int status = check_accounting()) return status;
  return 0;
}
