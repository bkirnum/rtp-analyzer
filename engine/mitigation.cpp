#include "mitigation.hpp"

#include "Options.h"
#include "Packet.h"
#include "detect.hpp"
#include "opus_toc.hpp"
#include "pcap_file.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <utility>

extern Options global_options_;

namespace {

enum class Role { Media, Red, Rtx, Ulpfec, Flexfec };

enum class FlexVariant { None, Rfc8627, Draft03 };

struct PayloadDesc {
  Role role = Role::Media;
  int apt = -1;
  bool opus = false;
  bool useinbandfec = false;
  FlexVariant flex = FlexVariant::None;
  bool have_repair_window = false;
  int64_t repair_window_us = 0;
};

struct MediaSection {
  std::string kind;
  bool nack = false;
  std::map<int, PayloadDesc> payloads;
  std::vector<std::pair<uint32_t, uint32_t>> fid;
  std::vector<std::pair<uint32_t, uint32_t>> fec_fr;
};

struct StoredRtp {
  double time = 0;
  std::string src_ip;
  std::string dst_ip;
  std::string src_port;
  std::string dst_port;
  uint32_t ssrc = 0;
  uint16_t seq = 0;
  uint32_t timestamp = 0;
  int pt = -1;
  std::vector<uint8_t> payload;
  std::vector<uint32_t> csrcs;
  int64_t ext = 0;
};

struct NackMessage {
  double time = 0;
  uint32_t media_ssrc = 0;
  std::vector<uint16_t> seqs;
};

struct RedCopy {
  uint32_t timestamp = 0;
  double time = 0;
};

struct FecCopy {
  std::vector<uint16_t> seqs;
  double time = 0;
};

struct RtxCopy {
  uint16_t osn = 0;
  double time = 0;
};

struct StreamAcc {
  std::string key;
  std::string dst_port;
  std::string src_ip;
  std::string dst_ip;
  std::string src_port;
  uint32_t ssrc = 0;
  bool seen = false;
  bool nack_signaled = false;
  bool rtx_signaled = false;
  bool red_signaled = false;
  bool ulpfec_signaled = false;
  bool flexfec_signaled = false;
  bool opus_inband = false;
  bool saw_flexfec_packet = false;
  std::vector<StoredRtp*> media;
  std::vector<RedCopy> reds;
  std::vector<FecCopy> fecs;
  std::vector<RtxCopy> rtxs;
  std::vector<NackMessage> nacks;
  std::set<int64_t> received_ext;
  std::map<int64_t, uint32_t> timestamp_of;
};

std::string lower_copy(std::string text) {
  for (char& ch : text) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return text;
}

std::string trim_copy(std::string text) {
  size_t begin = 0;
  while (begin < text.size() && std::isspace(static_cast<unsigned char>(text[begin]))) begin++;
  size_t end = text.size();
  while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1]))) end--;
  return text.substr(begin, end - begin);
}

std::vector<std::string> split_ws(const std::string& text) {
  std::vector<std::string> out;
  std::string current;
  for (char ch : text) {
    if (std::isspace(static_cast<unsigned char>(ch))) {
      if (!current.empty()) {
        out.push_back(current);
        current.clear();
      }
    } else {
      current.push_back(ch);
    }
  }
  if (!current.empty()) out.push_back(current);
  return out;
}

std::string json_escape(const std::string& text) {
  std::string out;
  out.push_back('"');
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
  std::ostringstream out;
  out << std::fixed << std::setprecision(6) << value;
  return out.str();
}

std::string format_ssrc(uint32_t value) {
  std::ostringstream out;
  out << "0x" << std::hex << std::setw(8) << std::setfill('0') << value;
  return out.str();
}

bool parse_u32(const std::string& text, uint32_t& value) {
  if (text.empty()) return false;
  try {
    size_t used = 0;
    unsigned long parsed = std::stoul(text, &used, 10);
    if (used != text.size() || parsed > 0xfffffffful) return false;
    value = static_cast<uint32_t>(parsed);
    return true;
  } catch (...) {
    return false;
  }
}

bool parse_int(const std::string& text, int& value) {
  if (text.empty()) return false;
  try {
    size_t used = 0;
    int parsed = std::stoi(text, &used, 10);
    if (used != text.size()) return false;
    value = parsed;
    return true;
  } catch (...) {
    return false;
  }
}

Role role_for_encoding(const std::string& encoding) {
  const std::string name = lower_copy(encoding);
  if (name == "rtx") return Role::Rtx;
  if (name == "red") return Role::Red;
  if (name == "ulpfec") return Role::Ulpfec;
  if (name == "flexfec" || name.rfind("flexfec-", 0) == 0) return Role::Flexfec;
  return Role::Media;
}

void parse_fmtp(PayloadDesc& desc, const std::string& params) {
  std::string rest = params;
  while (!rest.empty()) {
    const size_t semi = rest.find(';');
    const std::string piece = trim_copy(semi == std::string::npos ? rest : rest.substr(0, semi));
    rest = semi == std::string::npos ? std::string() : rest.substr(semi + 1);
    const size_t eq = piece.find('=');
    if (eq == std::string::npos || eq == 0) continue;
    const std::string key = lower_copy(trim_copy(piece.substr(0, eq)));
    const std::string value = trim_copy(piece.substr(eq + 1));
    if (key == "apt") {
      int apt = -1;
      if (parse_int(value, apt)) desc.apt = apt;
    } else if (key == "useinbandfec" && value == "1") {
      desc.useinbandfec = true;
    } else if (key == "repair-window") {
      uint32_t window = 0;
      if (parse_u32(value, window)) {
        desc.have_repair_window = true;
        desc.repair_window_us = static_cast<int64_t>(window);
      }
    }
  }
}

void parse_sdp(const std::string& text, std::map<std::string, MediaSection>& sections) {
  std::string port;
  size_t cursor = 0;
  while (cursor < text.size()) {
    size_t end = text.find('\n', cursor);
    if (end == std::string::npos) end = text.size();
    std::string line = trim_copy(text.substr(cursor, end - cursor));
    cursor = end < text.size() ? end + 1 : text.size();
    if (line.size() < 2) continue;
    if (line.compare(0, 2, "m=") == 0) {
      port.clear();
      std::string kind;
      if (line.compare(0, 7, "m=audio") == 0) kind = "audio";
      else if (line.compare(0, 7, "m=video") == 0) kind = "video";
      else continue;
      const auto tokens = split_ws(line);
      if (tokens.size() < 2) continue;
      int port_number = 0;
      if (!parse_int(tokens[1], port_number) || port_number <= 0) continue;
      port = std::to_string(port_number);
      MediaSection& section = sections[port];
      if (section.kind.empty()) section.kind = kind;
      continue;
    }
    if (port.empty() || line.compare(0, 2, "a=") != 0) continue;
    const size_t colon = line.find(':');
    if (colon == std::string::npos || colon < 2) continue;
    const std::string type = lower_copy(line.substr(2, colon - 2));
    const std::string value = trim_copy(line.substr(colon + 1));
    MediaSection& section = sections[port];
    if (type == "rtpmap") {
      const auto tokens = split_ws(value);
      if (tokens.size() < 2) continue;
      int pt = -1;
      if (!parse_int(tokens[0], pt)) continue;
      const size_t slash = tokens[1].find('/');
      const std::string encoding = slash == std::string::npos ? tokens[1] : tokens[1].substr(0, slash);
      PayloadDesc& desc = section.payloads[pt];
      desc.role = role_for_encoding(encoding);
      const std::string lowered = lower_copy(encoding);
      desc.opus = lowered == "opus";
      if (lowered == "flexfec-03") desc.flex = FlexVariant::Draft03;
      else if (desc.role == Role::Flexfec) desc.flex = FlexVariant::Rfc8627;
    } else if (type == "fmtp") {
      const auto tokens = split_ws(value);
      if (tokens.empty()) continue;
      int pt = -1;
      if (!parse_int(tokens[0], pt)) continue;
      const size_t space = value.find_first_of(" \t");
      if (space == std::string::npos) continue;
      parse_fmtp(section.payloads[pt], value.substr(space + 1));
    } else if (type == "rtcp-fb") {
      const auto tokens = split_ws(value);
      if (tokens.size() < 2) continue;
      for (size_t i = 1; i < tokens.size(); ++i) {
        if (lower_copy(tokens[i]) == "nack") section.nack = true;
      }
    } else if (type == "ssrc-group") {
      const auto tokens = split_ws(value);
      if (tokens.size() < 3) continue;
      const std::string grouping = lower_copy(tokens[0]);
      uint32_t first = 0;
      uint32_t second = 0;
      if (!parse_u32(tokens[1], first) || !parse_u32(tokens[2], second)) continue;
      if (grouping == "fid") section.fid.emplace_back(first, second);
      else if (grouping == "fec-fr") section.fec_fr.emplace_back(first, second);
    }
  }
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
  if (size < 13) return false;
  if (payload[0] < 20 || payload[0] > 25) return false;
  return payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc);
}

bool supported_link(int link_type) {
  return link_type == 0 || link_type == 1 || link_type == 12 || link_type == 113;
}

void parse_nack_packet(const uint8_t* data, size_t size, double time, std::vector<NackMessage>& out) {
  size_t offset = 0;
  while (offset + 4 <= size) {
    const uint8_t first = data[offset];
    const uint8_t pt = data[offset + 1];
    if (((first >> 6) & 0x3) != 2) break;
    const uint16_t words = static_cast<uint16_t>((data[offset + 2] << 8) | data[offset + 3]);
    const size_t packet_bytes = static_cast<size_t>(words + 1) * 4;
    if (packet_bytes < 4 || offset + packet_bytes > size) break;
    size_t body_end = offset + packet_bytes;
    if (first & 0x20) {
      const uint8_t pad = data[body_end - 1];
      if (pad > 0 && pad < packet_bytes) body_end -= pad;
    }
    const int fmt = first & 0x1f;
    if (pt == 205 && fmt == 1 && body_end >= offset + 12) {
      NackMessage message;
      message.time = time;
      message.media_ssrc = (static_cast<uint32_t>(data[offset + 8]) << 24) |
                           (static_cast<uint32_t>(data[offset + 9]) << 16) |
                           (static_cast<uint32_t>(data[offset + 10]) << 8) |
                           static_cast<uint32_t>(data[offset + 11]);
      for (size_t cursor = offset + 12; cursor + 4 <= body_end; cursor += 4) {
        const uint16_t pid = static_cast<uint16_t>((data[cursor] << 8) | data[cursor + 1]);
        const uint16_t blp = static_cast<uint16_t>((data[cursor + 2] << 8) | data[cursor + 3]);
        message.seqs.push_back(pid);
        for (int bit = 0; bit < 16; ++bit) {
          if (blp & (1u << bit)) message.seqs.push_back(static_cast<uint16_t>(pid + 1 + bit));
        }
      }
      if (!message.seqs.empty()) out.push_back(std::move(message));
    }
    offset += packet_bytes;
  }
}

struct RedBlock {
  int pt = 0;
  uint16_t timestamp_offset = 0;
  bool primary = false;
  size_t offset = 0;
  size_t length = 0;
};

bool parse_red(const uint8_t* data, size_t size, std::vector<RedBlock>& blocks) {
  std::vector<RedBlock> headers;
  size_t cursor = 0;
  while (cursor < size && headers.size() < 32) {
    const uint8_t head = data[cursor++];
    RedBlock block;
    block.pt = head & 0x7f;
    if (head & 0x80) {
      if (cursor + 3 > size) return false;
      block.timestamp_offset = static_cast<uint16_t>((data[cursor] << 6) | (data[cursor + 1] >> 2));
      block.length = static_cast<size_t>(((data[cursor + 1] & 0x03) << 8) | data[cursor + 2]);
      cursor += 3;
      block.primary = false;
      headers.push_back(block);
    } else {
      block.primary = true;
      headers.push_back(block);
      break;
    }
  }
  if (headers.empty() || !headers.back().primary) return false;
  for (RedBlock& block : headers) {
    if (block.primary) block.length = size - cursor;
    if (cursor + block.length > size) return false;
    block.offset = cursor;
    cursor += block.length;
  }
  if (cursor != size) return false;
  blocks = std::move(headers);
  return true;
}

bool parse_ulpfec_mask(const uint8_t* data, size_t size, std::vector<uint16_t>& seqs) {
  if (size < 14) return false;
  const bool long_mask = (data[0] & 0x40) != 0;
  const size_t header = long_mask ? 18 : 14;
  if (size < header) return false;
  const uint16_t base = static_cast<uint16_t>((data[2] << 8) | data[3]);
  uint64_t mask = 0;
  size_t bits = 16;
  if (!long_mask) {
    mask = (static_cast<uint64_t>(data[12]) << 8) | data[13];
  } else {
    bits = 48;
    mask = (static_cast<uint64_t>(data[12]) << 40) | (static_cast<uint64_t>(data[13]) << 32) |
           (static_cast<uint64_t>(data[14]) << 24) | (static_cast<uint64_t>(data[15]) << 16) |
           (static_cast<uint64_t>(data[16]) << 8) | static_cast<uint64_t>(data[17]);
  }
  for (size_t bit = 0; bit < bits; ++bit) {
    if (mask & (1ull << (bits - 1 - bit))) seqs.push_back(static_cast<uint16_t>(base + bit));
  }
  return !seqs.empty();
}

uint16_t read_be16(const uint8_t* data) {
  return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

uint32_t read_be32(const uint8_t* data) {
  return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
         (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
}

bool read_mask_bits(const uint8_t* data, size_t size, size_t bit_offset, size_t bit_count, std::vector<int>& bits) {
  for (size_t i = 0; i < bit_count; ++i) {
    const size_t bit = bit_offset + i;
    const size_t byte = bit / 8;
    if (byte >= size) return false;
    bits.push_back((data[byte] >> (7 - (bit % 8))) & 0x1);
  }
  return true;
}

void seqs_from_bits(uint16_t base, const std::vector<int>& bits, std::vector<uint16_t>& seqs) {
  for (size_t i = 0; i < bits.size(); ++i) {
    if (bits[i]) seqs.push_back(static_cast<uint16_t>(base + static_cast<uint16_t>(i)));
  }
}

// RFC 8627: K=1 means another mask block follows. Lengths are 15, 46, and 110
// bits. The third block has no K bit.
bool parse_rfc_mask(const uint8_t* data, size_t size, size_t& consumed, uint16_t base, std::vector<uint16_t>& seqs) {
  if (size < 2) return false;
  const int k0 = (data[0] >> 7) & 1;
  std::vector<int> bits;
  if (!read_mask_bits(data, size, 1, 15, bits)) return false;
  consumed = 2;
  if (k0) {
    if (size < 6) return false;
    const int k1 = (data[2] >> 7) & 1;
    if (!read_mask_bits(data, size, 17, 31, bits)) return false;
    consumed = 6;
    if (k1) {
      if (size < 14) return false;
      if (!read_mask_bits(data, size, 48, 64, bits)) return false;
      consumed = 14;
    }
  }
  seqs_from_bits(base, bits, seqs);
  return true;
}

// flexfec-03 as WebRTC sends it: K=1 means this block is the last. Lengths are
// 15, 46, and 109 bits. Bit 0 protects SN base, which is what WebRTC recovers.
bool parse_draft_mask(const uint8_t* data, size_t size, size_t& consumed, uint16_t base, std::vector<uint16_t>& seqs) {
  if (size < 2) return false;
  const int k0 = (data[0] >> 7) & 1;
  std::vector<int> bits;
  if (!read_mask_bits(data, size, 1, 15, bits)) return false;
  consumed = 2;
  if (!k0) {
    if (size < 6) return false;
    const int k1 = (data[2] >> 7) & 1;
    if (!read_mask_bits(data, size, 17, 31, bits)) return false;
    consumed = 6;
    if (!k1) {
      if (size < 14) return false;
      const int k2 = (data[6] >> 7) & 1;
      if (!k2) return false;
      if (!read_mask_bits(data, size, 49, 63, bits)) return false;
      consumed = 14;
    }
  }
  seqs_from_bits(base, bits, seqs);
  return true;
}

// Row (D is 0 or 1) protects L packets starting at SN base. Column (D > 1)
// protects D packets stepped by L. L=0 is reserved. This is the RFC 8627
// range. Draft-03's prose includes one extra packet; WebRTC does not send F=1.
void expand_row_column(uint16_t base, int columns, int rows, std::vector<uint16_t>& seqs) {
  if (columns <= 0 || columns > 255 || rows < 0 || rows > 255) return;
  if (rows <= 1) {
    for (int i = 0; i < columns; ++i) seqs.push_back(static_cast<uint16_t>(base + i));
    return;
  }
  for (int i = 0; i < rows; ++i) {
    seqs.push_back(static_cast<uint16_t>(base + static_cast<unsigned>(i * columns)));
  }
}

struct FlexGroup {
  uint32_t ssrc = 0;
  uint16_t base = 0;
  std::vector<uint16_t> seqs;
};

struct FlexRepair {
  double time = 0;
  uint32_t repair_ssrc = 0;
  std::string src_ip;
  std::string dst_ip;
  std::string src_port;
  std::string dst_port;
  int64_t repair_window_us = -1;
  std::vector<FlexGroup> groups;
};

// ssrc 0 on a group means the RFC packet had an empty CSRC list. The caller
// binds that block only when FEC-FR names exactly one media SSRC.
bool parse_flexfec_payload(FlexVariant variant, const uint8_t* data, size_t size, const std::vector<uint32_t>& csrcs,
                           std::vector<FlexGroup>& groups) {
  if (variant == FlexVariant::None || size < 8) return false;
  const int retransmission = (data[0] >> 7) & 1;
  const int fixed = (data[0] >> 6) & 1;
  if (retransmission && fixed) return false;
  if (retransmission) {
    if (variant == FlexVariant::Draft03 || size < 12) return false;
    FlexGroup group;
    group.ssrc = read_be32(data + 8);
    group.base = read_be16(data + 2);
    if (group.ssrc == 0) return false;
    group.seqs.push_back(group.base);
    groups.push_back(std::move(group));
    return true;
  }

  if (variant == FlexVariant::Draft03) {
    if (size < 12) return false;
    const int count = data[8];
    if (count <= 0 || count > 15) return false;
    size_t offset = 12;
    for (int i = 0; i < count; ++i) {
      if (offset + 6 > size) return false;
      FlexGroup group;
      group.ssrc = read_be32(data + offset);
      group.base = read_be16(data + offset + 4);
      offset += 6;
      if (group.ssrc == 0) return false;
      if (!fixed) {
        size_t consumed = 0;
        if (offset > size || !parse_draft_mask(data + offset, size - offset, consumed, group.base, group.seqs)) return false;
        offset += consumed;
      } else {
        if (offset + 2 > size) return false;
        const int columns = data[offset];
        const int rows = data[offset + 1];
        offset += 2;
        expand_row_column(group.base, columns, rows, group.seqs);
      }
      if (group.seqs.empty()) return false;
      groups.push_back(std::move(group));
    }
    return !groups.empty();
  }

  const size_t blocks = csrcs.empty() ? 1 : csrcs.size();
  if (blocks > 15) return false;
  size_t offset = 8;
  for (size_t i = 0; i < blocks; ++i) {
    if (offset + 2 > size) return false;
    FlexGroup group;
    group.ssrc = csrcs.empty() ? 0 : csrcs[i];
    group.base = read_be16(data + offset);
    offset += 2;
    if (!fixed) {
      size_t consumed = 0;
      if (!parse_rfc_mask(data + offset, size - offset, consumed, group.base, group.seqs)) return false;
      offset += consumed;
    } else {
      if (offset + 2 > size) return false;
      const int columns = data[offset];
      const int rows = data[offset + 1];
      offset += 2;
      expand_row_column(group.base, columns, rows, group.seqs);
    }
    if (group.seqs.empty()) return false;
    groups.push_back(std::move(group));
  }
  return !groups.empty();
}

struct Presence {
  std::map<int64_t, double> arrived;
  std::map<int64_t, double> occupied;
  int64_t min_ext = 0;
  int64_t max_ext = 0;
  bool have = false;
  int64_t hint() const { return have ? (min_ext + max_ext) / 2 : 0; }
};

std::string flow_id(const std::string& src_ip, const std::string& src_port, const std::string& dst_ip,
                    const std::string& dst_port, uint32_t ssrc) {
  return src_ip + "|" + src_port + "|" + dst_ip + "|" + dst_port + "|" + std::to_string(ssrc);
}

struct FlexCovered {
  uint32_t ssrc = 0;
  uint16_t base = 0;
  uint16_t seq = 0;
};

struct FlexCover {
  double time = 0;
  std::vector<FlexCovered> seqs;
};

int64_t align_seq(uint16_t raw, int64_t hint) {
  const int16_t delta = static_cast<int16_t>(raw - static_cast<uint16_t>(hint));
  return hint + delta;
}

bool same_raw(int64_t ext, uint16_t raw) {
  return static_cast<uint16_t>(ext) == raw;
}

struct Unwrapper {
  bool have = false;
  uint16_t last = 0;
  int64_t ext = 0;
  int64_t add(uint16_t seq) {
    if (!have) {
      have = true;
      last = seq;
      ext = seq;
      return ext;
    }
    ext += static_cast<int16_t>(seq - last);
    last = seq;
    return ext;
  }
};

bool infer_timestamp(const std::map<int64_t, uint32_t>& stamps, int64_t seq, uint32_t& out) {
  if (stamps.empty()) return false;
  const auto upper = stamps.lower_bound(seq);
  if (upper != stamps.end() && upper != stamps.begin()) {
    const auto lower = std::prev(upper);
    const int64_t seq_span = upper->first - lower->first;
    const int64_t ts_span = static_cast<int32_t>(upper->second - lower->second);
    if (seq_span > 0 && ts_span % seq_span == 0) {
      out = lower->second + static_cast<uint32_t>((ts_span / seq_span) * (seq - lower->first));
      return true;
    }
  }
  int64_t step = 0;
  bool have_step = false;
  auto previous = stamps.begin();
  auto current = std::next(previous);
  for (; current != stamps.end(); ++current, ++previous) {
    const int64_t seq_span = current->first - previous->first;
    if (seq_span <= 0) continue;
    const int64_t ts_span = static_cast<int32_t>(current->second - previous->second);
    if (ts_span % seq_span != 0) return false;
    const int64_t candidate = ts_span / seq_span;
    if (!have_step) {
      step = candidate;
      have_step = true;
    } else if (candidate != step) {
      return false;
    }
  }
  if (!have_step) return false;
  const int64_t anchor_seq = upper == stamps.begin() ? upper->first : std::prev(upper == stamps.end() ? stamps.end() : upper)->first;
  const uint32_t anchor_ts = stamps.at(anchor_seq);
  out = anchor_ts + static_cast<uint32_t>(step * (seq - anchor_seq));
  return true;
}

// RFC 6716 section 3.2. The first byte below 252 is the length. 252..255
// consume a second byte: length = 4 * second + first.
bool opus_parse_size(const uint8_t* data, size_t size, int& length, size_t& consumed) {
  if (data == nullptr || size < 1) return false;
  if (data[0] < 252) {
    length = data[0];
    consumed = 1;
    return true;
  }
  if (size < 2) return false;
  length = 4 * static_cast<int>(data[1]) + static_cast<int>(data[0]);
  consumed = 2;
  return length >= 0;
}

// First Opus frame in a normal (not self-delimited) packet. False when the
// framing does not parse, so a non-Opus payload is not treated as LBRR.
bool opus_first_frame(const uint8_t* data, size_t size, const uint8_t*& frame, size_t& frame_size) {
  frame = nullptr;
  frame_size = 0;
  if (data == nullptr || size < 2) return false;
  const int code = data[0] & 0x03;
  if (code == 0) {
    frame = data + 1;
    frame_size = size - 1;
    return frame_size > 0;
  }
  if (code == 1) {
    if (((size - 1) & 1u) != 0) return false;
    frame = data + 1;
    frame_size = (size - 1) / 2;
    return frame_size > 0;
  }
  if (code == 2) {
    int length = 0;
    size_t consumed = 0;
    if (!opus_parse_size(data + 1, size - 1, length, consumed)) return false;
    if (consumed + 1 + static_cast<size_t>(length) > size) return false;
    frame = data + 1 + consumed;
    frame_size = static_cast<size_t>(length);
    return frame_size > 0;
  }
  const uint8_t ch = data[1];
  const int count = ch & 0x3F;
  if (count <= 0 || count > 48) return false;
  size_t offset = 2;
  int pad = 0;
  if (ch & 0x40) {
    while (true) {
      if (offset >= size) return false;
      const int piece = data[offset++];
      pad += piece;
      if (piece != 255) break;
    }
  }
  if (pad < 0 || offset + static_cast<size_t>(pad) > size) return false;
  const size_t end = size - static_cast<size_t>(pad);
  if (offset > end) return false;
  const bool vbr = (ch & 0x80) != 0;
  if (!vbr) {
    const size_t body = end - offset;
    if (body % static_cast<size_t>(count) != 0) return false;
    frame = data + offset;
    frame_size = body / static_cast<size_t>(count);
    return frame_size > 0;
  }
  if (count == 1) {
    frame = data + offset;
    frame_size = end - offset;
    return frame_size > 0;
  }
  int length = 0;
  size_t consumed = 0;
  if (!opus_parse_size(data + offset, end - offset, length, consumed)) return false;
  if (offset + consumed + static_cast<size_t>(length) > end) return false;
  frame = data + offset + consumed;
  frame_size = static_cast<size_t>(length);
  return frame_size > 0;
}

// LBRR is the low-bitrate copy of the previous frame. SILK writes one VAD
// flag per SILK frame and then the LBRR flag, each with ec_dec_bit_logp(1),
// so they occupy the high bits of the first frame byte. A 40 ms Opus frame
// holds two 20 ms SILK frames, and 60 ms holds three. CELT-only packets have
// no LBRR. A frame of one byte or less is ignored, matching the usual check
// that the flag byte is followed by the rest of the SILK payload.
bool opus_packet_has_lbrr(const uint8_t* data, size_t size) {
  if (data == nullptr || size < 2 || (data[0] & 0x80) != 0) return false;
  OpusToc toc;
  parse_opus_toc(data[0], toc);
  if (std::strcmp(toc.mode, "CELT") == 0) return false;
  const int samples = toc.frame_duration_tenths_ms * 48 / 10;
  const int silk_frames = samples > 960 ? samples / 960 : 1;
  if (silk_frames < 1 || silk_frames > 3) return false;
  const uint8_t* frame = nullptr;
  size_t frame_size = 0;
  if (!opus_first_frame(data, size, frame, frame_size) || frame_size <= 1) return false;
  const uint8_t first = frame[0];
  if ((first >> (7 - silk_frames)) & 0x1) return true;
  if (toc.channels == 2) {
    const int shift = 6 - 2 * silk_frames;
    if (shift >= 0 && ((first >> shift) & 0x1)) return true;
  }
  return false;
}

struct Attempt {
  std::string technique;
  double time = 0;
  double delay = 0;
  std::string basis;
  bool late = false;
};

struct FlexOutcome {
  bool decoded = false;
  bool have_repair_window = false;
  int64_t repair_window_us = 0;
};

// Playout or repair-window deadline of a lost packet. A dependency recovered
// after this is not available for an FEC XOR of that packet. No reference
// means the recovery delay is treated as zero, so there is no cutoff.
bool usefulness_deadline(const StreamAcc& stream, const std::map<int64_t, double>& observed, int64_t ext, double limit,
                         double& deadline) {
  double nack_time = 0;
  bool have_nack = false;
  for (const NackMessage& message : stream.nacks) {
    for (uint16_t seq : message.seqs) {
      if (!same_raw(ext, seq)) continue;
      if (!have_nack || message.time < nack_time) nack_time = message.time;
      have_nack = true;
    }
  }
  if (have_nack) {
    deadline = nack_time + limit + kLatenessToleranceS;
    return true;
  }
  const auto seen = observed.find(ext);
  if (seen == observed.end()) return false;
  deadline = seen->second + limit + kLatenessToleranceS;
  return true;
}

FlexOutcome apply_flexfec(StreamAcc& stream, const MediaSection* section, const std::vector<FlexRepair>& repairs,
                          const std::map<std::string, Presence>& presence, const std::set<int64_t>& wire,
                          const std::map<int64_t, double>& observed, int64_t hint,
                          std::map<int64_t, std::vector<Attempt>>& attempts, const MitigationOptions& options) {
  FlexOutcome outcome;
  if (repairs.empty() || stream.media.empty()) return outcome;

  std::map<int64_t, double> media_time;
  for (const StoredRtp* packet : stream.media) {
    const auto found = media_time.find(packet->ext);
    if (found == media_time.end() || packet->time < found->second) media_time[packet->ext] = packet->time;
  }

  auto presence_for = [&](uint32_t ssrc) -> const Presence* {
    const auto found = presence.find(flow_id(stream.src_ip, stream.src_port, stream.dst_ip, stream.dst_port, ssrc));
    if (found == presence.end() || !found->second.have) return nullptr;
    return &found->second;
  };

  std::vector<FlexCover> covers;
  for (const FlexRepair& repair : repairs) {
    if (repair.src_ip != stream.src_ip || repair.dst_ip != stream.dst_ip || repair.src_port != stream.src_port ||
        repair.dst_port != stream.dst_port) {
      continue;
    }
    std::vector<uint32_t> medias;
    if (section) {
      for (const auto& pair : section->fec_fr) {
        if (pair.second == repair.repair_ssrc) medias.push_back(pair.first);
      }
    }
    const bool linked = std::find(medias.begin(), medias.end(), stream.ssrc) != medias.end();
    if (!medias.empty() && !linked) continue;

    FlexCover cover;
    cover.time = repair.time;
    bool protects_us = false;
    for (const FlexGroup& group : repair.groups) {
      uint32_t ssrc = group.ssrc;
      if (ssrc == 0) {
        if (medias.size() != 1) continue;
        ssrc = medias[0];
      }
      if (ssrc == stream.ssrc) protects_us = true;
      for (uint16_t seq : group.seqs) cover.seqs.push_back(FlexCovered{ssrc, group.base, seq});
    }
    if (!protects_us || cover.seqs.empty()) continue;
    covers.push_back(std::move(cover));
    if (!outcome.have_repair_window && repair.repair_window_us >= 0) {
      outcome.have_repair_window = true;
      outcome.repair_window_us = repair.repair_window_us;
    }
  }
  if (covers.empty()) return outcome;
  outcome.decoded = true;

  auto ext_of = [&](const FlexCovered& item) {
    int64_t anchor = hint;
    if (item.ssrc != stream.ssrc) {
      const Presence* other = presence_for(item.ssrc);
      anchor = other ? other->hint() : static_cast<int64_t>(item.base);
    }
    const int64_t base_ext = align_seq(item.base, anchor);
    return base_ext + static_cast<int64_t>(static_cast<uint16_t>(item.seq - item.base));
  };
  auto is_hole = [&](uint32_t ssrc, int64_t ext) {
    if (ssrc == stream.ssrc) return wire.count(ext) != 0;
    const Presence* other = presence_for(ssrc);
    if (!other) return false;
    if (ext < other->min_ext || ext > other->max_ext) return false;
    return !other->arrived.count(ext) && !other->occupied.count(ext);
  };
  auto direct_time = [&](uint32_t ssrc, int64_t ext, double& time) {
    bool have = false;
    double best = 0;
    auto take = [&](double candidate) {
      if (!have || candidate < best) best = candidate;
      have = true;
    };
    if (ssrc == stream.ssrc) {
      const auto media = media_time.find(ext);
      if (media != media_time.end()) take(media->second);
    } else {
      const Presence* other = presence_for(ssrc);
      if (other) {
        const auto media = other->arrived.find(ext);
        if (media != other->arrived.end()) take(media->second);
        const auto occupied = other->occupied.find(ext);
        if (occupied != other->occupied.end()) take(occupied->second);
      }
    }
    if (!have) return false;
    time = best;
    return true;
  };

  // RTX, RED, and ULPFEC count as present only when that recovery is available
  // by the deadline of the packet this repair would reconstruct. The deadline
  // is the SDP repair-window when the session has one, otherwise the playout
  // window. The first pass ignores those recoveries. The second pass uses them.
  const double flex_limit = outcome.have_repair_window ? static_cast<double>(outcome.repair_window_us) / 1000000.0
                                                        : options.playout_window_s;
  std::map<std::pair<uint32_t, int64_t>, double> flex_time;
  auto converge = [&](bool use_other) {
    for (int guard = 0; guard < 256; ++guard) {
      std::map<std::pair<uint32_t, int64_t>, double> proposals;
      for (const FlexCover& cover : covers) {
        struct Slot {
          uint32_t ssrc = 0;
          int64_t ext = 0;
          bool media = false;
          double media_time = 0;
          bool repair = false;
          double repair_time = 0;
          bool flex_only = false;
          bool hole = false;
        };
        std::vector<Slot> slots;
        std::set<std::pair<uint32_t, int64_t>> seen;
        bool blocked = false;
        for (const FlexCovered& item : cover.seqs) {
          const int64_t ext = ext_of(item);
          if (!seen.insert({item.ssrc, ext}).second) continue;
          Slot slot;
          slot.ssrc = item.ssrc;
          slot.ext = ext;
          double arrived = 0;
          if (direct_time(item.ssrc, ext, arrived)) {
            slot.media = true;
            slot.media_time = arrived;
            slots.push_back(slot);
            continue;
          }
          bool have_direct = false;
          double direct = 0;
          if (use_other && item.ssrc == stream.ssrc) {
            const auto found = attempts.find(ext);
            if (found != attempts.end()) {
              for (const Attempt& attempt : found->second) {
                if (attempt.technique != "rtx" && attempt.technique != "red" && attempt.technique != "fec") continue;
                if (!have_direct || attempt.time < direct) direct = attempt.time;
                have_direct = true;
              }
            }
          }
          const auto flex = flex_time.find({item.ssrc, ext});
          const bool have_flex = flex != flex_time.end();
          if (!have_direct && !have_flex) {
            if (!is_hole(item.ssrc, ext)) {
              blocked = true;
              break;
            }
            slot.hole = true;
            slots.push_back(slot);
            continue;
          }
          slot.repair = true;
          if (have_flex && (!have_direct || flex->second < direct)) {
            slot.repair_time = flex->second;
            slot.flex_only = !have_direct;
          } else {
            slot.repair_time = direct;
          }
          slots.push_back(slot);
        }
        if (blocked) continue;

        // Another SSRC has no NACK or gap time on this stream, so this cutoff
        // does not apply when that SSRC is the packet being repaired. Those
        // recoveries are not counted on this report. A dependency of our own
        // packet is still checked against our deadline, and a protected packet
        // that never arrived still blocks the mask.
        auto in_time = [&](uint32_t candidate_ssrc, int64_t candidate_ext, double when) {
          if (candidate_ssrc != stream.ssrc) return true;
          double deadline = 0;
          if (!usefulness_deadline(stream, observed, candidate_ext, flex_limit, deadline)) return true;
          return when <= deadline;
        };
        auto propose = [&](uint32_t ssrc, int64_t ext, double when) {
          const auto key = std::make_pair(ssrc, ext);
          const auto have = flex_time.find(key);
          if (have != flex_time.end() && have->second <= when + kTimeTieToleranceS) return;
          const auto prop = proposals.find(key);
          if (prop == proposals.end() || when < prop->second) proposals[key] = when;
        };

        for (const Slot& candidate : slots) {
          if (!candidate.hole) continue;
          double ready = cover.time;
          bool ok = true;
          for (const Slot& other : slots) {
            if (other.ssrc == candidate.ssrc && other.ext == candidate.ext) continue;
            if (other.media) {
              if (other.media_time > ready) ready = other.media_time;
              continue;
            }
            if (other.repair && in_time(candidate.ssrc, candidate.ext, other.repair_time)) {
              if (other.repair_time > ready) ready = other.repair_time;
              continue;
            }
            ok = false;
            break;
          }
          if (ok) propose(candidate.ssrc, candidate.ext, ready);
        }

        int flex_only_count = 0;
        bool any_hole = false;
        const Slot* sole_flex = nullptr;
        for (const Slot& slot : slots) {
          if (slot.hole) any_hole = true;
          if (slot.flex_only) {
            ++flex_only_count;
            sole_flex = &slot;
          }
        }
        if (!any_hole && flex_only_count == 1 && sole_flex != nullptr) {
          double ready_direct = cover.time;
          bool ok = true;
          for (const Slot& other : slots) {
            if (other.ssrc == sole_flex->ssrc && other.ext == sole_flex->ext) continue;
            if (other.media) {
              if (other.media_time > ready_direct) ready_direct = other.media_time;
              continue;
            }
            if (other.repair && !other.flex_only && in_time(sole_flex->ssrc, sole_flex->ext, other.repair_time)) {
              if (other.repair_time > ready_direct) ready_direct = other.repair_time;
              continue;
            }
            ok = false;
            break;
          }
          if (ok) propose(sole_flex->ssrc, sole_flex->ext, ready_direct);
        }
      }
      if (proposals.empty()) return;
      bool changed = false;
      for (const auto& prop : proposals) {
        const auto have = flex_time.find(prop.first);
        if (have != flex_time.end() && have->second <= prop.second + kTimeTieToleranceS) continue;
        flex_time[prop.first] = prop.second;
        changed = true;
      }
      if (!changed) return;
    }
  };
  converge(false);
  converge(true);

  for (const auto& item : flex_time) {
    if (item.first.first != stream.ssrc || !wire.count(item.first.second)) continue;
    const int64_t ext = item.first.second;
    const double when = item.second;
    const double loss_time = observed.count(ext) ? observed.at(ext) : when;
    double nack_time = 0;
    bool have_nack = false;
    for (const NackMessage& message : stream.nacks) {
      for (uint16_t seq : message.seqs) {
        if (!same_raw(ext, seq)) continue;
        if (!have_nack || message.time < nack_time) nack_time = message.time;
        have_nack = true;
      }
    }
    Attempt attempt;
    attempt.technique = "FlexFEC";
    attempt.time = when;
    if (have_nack) {
      attempt.basis = "nack";
      attempt.delay = when - nack_time;
    } else {
      attempt.basis = "loss";
      attempt.delay = when - loss_time;
    }
    attempt.late = attempt.delay > flex_limit + kLatenessToleranceS;
    attempts[ext].push_back(attempt);
  }
  return outcome;
}

void finish_stream(StreamAcc& stream, const MediaSection* section, const std::map<uint32_t, uint32_t>& rtx_to_media,
                   const std::vector<StoredRtp>& packets, const std::vector<NackMessage>& nacks,
                   const std::vector<FlexRepair>& flex_repairs, const std::map<std::string, Presence>& presence,
                   const MitigationOptions& options, MitigationReport& report) {
  report.key = stream.key;
  report.playout_window_s = options.playout_window_s;
  report.opus_inband_fec = stream.opus_inband;
  report.opus_inband_fec_counted = false;
  report.flexfec_decoded = false;
  FlexOutcome flex_outcome;
  if (section && section->nack) stream.nack_signaled = true;
  if (stream.opus_inband) stream.opus_inband = true;

  std::map<uint32_t, Unwrapper> unwrap;
  for (StoredRtp& packet : const_cast<std::vector<StoredRtp>&>(packets)) {
    if (packet.ssrc != stream.ssrc) continue;
    if (packet.src_ip != stream.src_ip || packet.dst_ip != stream.dst_ip || packet.src_port != stream.src_port ||
        packet.dst_port != stream.dst_port) {
      continue;
    }
    packet.ext = unwrap[packet.ssrc].add(packet.seq);
  }

  auto payload_desc = [&](int pt) -> const PayloadDesc* {
    if (!section) return nullptr;
    const auto found = section->payloads.find(pt);
    if (found == section->payloads.end()) return nullptr;
    return &found->second;
  };

  std::vector<StoredRtp*> mine;
  for (StoredRtp& packet : const_cast<std::vector<StoredRtp>&>(packets)) {
    if (packet.ssrc != stream.ssrc || packet.dst_port != stream.dst_port || packet.src_ip != stream.src_ip ||
        packet.dst_ip != stream.dst_ip || packet.src_port != stream.src_port) {
      continue;
    }
    mine.push_back(&packet);
  }

  double origin = 0;
  bool have_origin = false;
  for (StoredRtp* packet : mine) {
    const PayloadDesc* desc = payload_desc(packet->pt);
    const Role role = desc ? desc->role : Role::Media;
    if (role == Role::Rtx || role == Role::Ulpfec || role == Role::Flexfec) continue;
    if (!have_origin || packet->time < origin) {
      origin = packet->time;
      have_origin = true;
    }
  }
  auto normalized = [&](double time) { return have_origin ? time - origin : 0; };

  for (StoredRtp* packet : mine) {
    const PayloadDesc* desc = payload_desc(packet->pt);
    const Role role = desc ? desc->role : Role::Media;
    if (role == Role::Rtx || role == Role::Ulpfec || role == Role::Flexfec) {
      if (role == Role::Flexfec) stream.saw_flexfec_packet = true;
      if (role == Role::Ulpfec) {
        stream.ulpfec_signaled = true;
        FecCopy fec;
        fec.time = packet->time;
        if (parse_ulpfec_mask(packet->payload.data(), packet->payload.size(), fec.seqs)) stream.fecs.push_back(std::move(fec));
      }
      continue;
    }
    if (role == Role::Red) stream.red_signaled = true;
    stream.media.push_back(packet);
    stream.received_ext.insert(packet->ext);
    stream.timestamp_of[packet->ext] = packet->timestamp;
    if (role == Role::Red && !packet->payload.empty()) {
      std::vector<RedBlock> blocks;
      if (parse_red(packet->payload.data(), packet->payload.size(), blocks)) {
        for (const RedBlock& block : blocks) {
          if (block.primary) continue;
          const PayloadDesc* inner = payload_desc(block.pt);
          if (inner && inner->role == Role::Ulpfec) {
            stream.ulpfec_signaled = true;
            FecCopy fec;
            fec.time = packet->time;
            if (parse_ulpfec_mask(packet->payload.data() + block.offset, block.length, fec.seqs)) {
              stream.fecs.push_back(std::move(fec));
            }
            continue;
          }
          RedCopy copy;
          copy.time = packet->time;
          copy.timestamp = packet->timestamp - block.timestamp_offset;
          stream.reds.push_back(copy);
        }
      }
    }
  }
  for (const StoredRtp* packet : mine) {
    if (stream.received_ext.count(packet->ext)) continue;
    const PayloadDesc* desc = payload_desc(packet->pt);
    const Role role = desc ? desc->role : Role::Media;
    if (role == Role::Ulpfec || role == Role::Flexfec || role == Role::Rtx) stream.received_ext.insert(packet->ext);
  }

  for (const NackMessage& message : nacks) {
    if (message.media_ssrc != stream.ssrc) continue;
    report.nack_packets++;
    report.nack_requests += message.seqs.size();
    stream.nacks.push_back(message);
  }

  auto sends_pt = [&](int pt) {
    for (const StoredRtp* media : stream.media) {
      if (media->pt == pt) return true;
    }
    return false;
  };
  for (const StoredRtp& packet : packets) {
    if (packet.dst_port != stream.dst_port || packet.src_ip != stream.src_ip || packet.dst_ip != stream.dst_ip ||
        packet.src_port != stream.src_port) {
      continue;
    }
    const PayloadDesc* desc = payload_desc(packet.pt);
    if (!desc || desc->role != Role::Rtx || packet.payload.size() < 2) continue;
    const auto fid = rtx_to_media.find(packet.ssrc);
    if (fid != rtx_to_media.end()) {
      if (fid->second != stream.ssrc) continue;
    } else if (desc->apt < 0 || !sends_pt(desc->apt)) {
      continue;
    }
    stream.rtx_signaled = true;
    report.rtx_received++;
    RtxCopy copy;
    copy.time = packet.time;
    copy.osn = static_cast<uint16_t>((packet.payload[0] << 8) | packet.payload[1]);
    stream.rtxs.push_back(copy);
  }

  if (section) {
    for (const auto& item : section->payloads) {
      if (item.second.role == Role::Rtx) stream.rtx_signaled = true;
      if (item.second.role == Role::Red) stream.red_signaled = true;
      if (item.second.role == Role::Ulpfec) stream.ulpfec_signaled = true;
      if (item.second.role == Role::Flexfec) stream.flexfec_signaled = true;
      if (item.second.opus && item.second.useinbandfec) stream.opus_inband = true;
    }
    if (!section->fec_fr.empty()) stream.flexfec_signaled = true;
  }
  if (stream.saw_flexfec_packet) stream.flexfec_signaled = true;

  report.media_packets = stream.media.size();
  report.opus_inband_fec = stream.opus_inband;
  report.nack = stream.nack_signaled || report.nack_packets > 0;
  report.rtx = stream.rtx_signaled || report.rtx_received > 0;
  report.red = stream.red_signaled;
  report.ulpfec = stream.ulpfec_signaled;
  report.flexfec = stream.flexfec_signaled;

  if (stream.media.empty()) {
    report.residual_lost = 0;
    report.series.push_back({0, 0, 0});
    return;
  }

  int64_t min_ext = stream.media.front()->ext;
  int64_t max_ext = min_ext;
  for (const StoredRtp* packet : stream.media) {
    min_ext = std::min(min_ext, packet->ext);
    max_ext = std::max(max_ext, packet->ext);
  }
  std::set<int64_t> wire;
  for (int64_t seq = min_ext; seq <= max_ext; ++seq) {
    if (!stream.received_ext.count(seq)) wire.insert(seq);
  }
  report.wire_lost = wire.size();

  std::map<int64_t, double> observed;
  if (!stream.media.empty()) {
    int64_t previous = stream.media.front()->ext;
    for (size_t i = 1; i < stream.media.size(); ++i) {
      const int64_t ext = stream.media[i]->ext;
      if (ext > previous + 1) {
        for (int64_t seq = previous + 1; seq < ext; ++seq) {
          if (wire.count(seq)) observed[seq] = stream.media[i]->time;
        }
      }
      previous = ext;
    }
  }

  const int64_t hint = (min_ext + max_ext) / 2;
  std::map<int64_t, std::vector<Attempt>> attempts;
  for (const RtxCopy& copy : stream.rtxs) {
    const int64_t ext = align_seq(copy.osn, hint);
    if (!wire.count(ext)) continue;
    const auto seen = observed.find(ext);
    const double loss_time = seen == observed.end() ? copy.time : seen->second;
    double nack_time = 0;
    bool have_nack = false;
    for (const NackMessage& message : stream.nacks) {
      for (uint16_t seq : message.seqs) {
        if (seq == copy.osn) {
          if (!have_nack || message.time < nack_time) nack_time = message.time;
          have_nack = true;
        }
      }
    }
    Attempt attempt;
    attempt.technique = "rtx";
    attempt.time = copy.time;
    attempt.basis = have_nack ? "nack" : "loss";
    const double reference = have_nack ? nack_time : loss_time;
    attempt.delay = copy.time - reference;
    attempt.late = attempt.delay > options.playout_window_s + kLatenessToleranceS;
    attempts[ext].push_back(attempt);
    report.rtx_delays_s.push_back(attempt.delay);
  }

  for (int64_t ext : wire) {
    uint32_t timestamp = 0;
    if (!infer_timestamp(stream.timestamp_of, ext, timestamp)) continue;
    for (const RedCopy& copy : stream.reds) {
      if (copy.timestamp != timestamp) continue;
      const double loss_time = observed.count(ext) ? observed[ext] : copy.time;
      Attempt attempt;
      attempt.technique = "red";
      attempt.time = copy.time;
      attempt.basis = "loss";
      attempt.delay = copy.time - loss_time;
      attempt.late = attempt.delay > options.playout_window_s + kLatenessToleranceS;
      attempts[ext].push_back(attempt);
    }
  }

  // One FEC packet recovers a loss only when every other sequence in its mask
  // is already known. A received packet is known. A packet recovered by RTX,
  // RED, or an earlier pass of this loop is known only when that recovery is
  // no later than the playout deadline of the packet this mask would repair.
  // That is the same cutoff FlexFEC uses, with the repair-window in place of
  // the playout window when SDP provides one. A packet recovered here becomes
  // known for the next pass, so overlapping masks can fill more than one hole.
  // A direct recovery keeps the FEC packet's arrival time, which is what a
  // single pass recorded.
  {
    std::map<int64_t, double> recovered_at;
    auto locate = [&](uint16_t raw, bool& in_wire, bool& in_received, int64_t& ext) {
      in_wire = false;
      in_received = false;
      ext = 0;
      for (int64_t candidate : wire) {
        if (!same_raw(candidate, raw)) continue;
        in_wire = true;
        ext = candidate;
        return;
      }
      for (int64_t candidate : stream.received_ext) {
        if (!same_raw(candidate, raw)) continue;
        in_received = true;
        ext = candidate;
        return;
      }
    };
    for (int guard = 0; guard < 256; ++guard) {
      std::map<int64_t, double> proposals;
      for (const FecCopy& fec : stream.fecs) {
        struct Entry {
          int64_t ext = 0;
          bool received = false;
        };
        std::vector<Entry> entries;
        std::set<int64_t> seen;
        bool blocked = false;
        for (uint16_t raw : fec.seqs) {
          bool in_wire = false;
          bool in_received = false;
          int64_t ext = 0;
          locate(raw, in_wire, in_received, ext);
          if (!in_wire && !in_received) {
            blocked = true;
            break;
          }
          if (!seen.insert(ext).second) continue;
          Entry entry;
          entry.ext = ext;
          entry.received = in_received;
          entries.push_back(entry);
        }
        if (blocked) continue;
        for (const Entry& candidate : entries) {
          if (candidate.received || recovered_at.count(candidate.ext)) continue;
          double deadline = 0;
          const bool have_deadline =
              usefulness_deadline(stream, observed, candidate.ext, options.playout_window_s, deadline);
          double ready = fec.time;
          bool ok = true;
          for (const Entry& other : entries) {
            if (other.ext == candidate.ext || other.received) continue;
            double supplied = 0;
            bool have_supplied = false;
            const auto prior = recovered_at.find(other.ext);
            if (prior != recovered_at.end()) {
              supplied = prior->second;
              have_supplied = true;
            }
            const auto found = attempts.find(other.ext);
            if (found != attempts.end()) {
              for (const Attempt& attempt : found->second) {
                if (attempt.technique != "rtx" && attempt.technique != "red") continue;
                if (!have_supplied || attempt.time < supplied) supplied = attempt.time;
                have_supplied = true;
              }
            }
            if (!have_supplied || (have_deadline && supplied > deadline)) {
              ok = false;
              break;
            }
            if (supplied > ready) ready = supplied;
          }
          if (!ok || !wire.count(candidate.ext)) continue;
          const auto already = recovered_at.find(candidate.ext);
          if (already != recovered_at.end() && already->second <= ready + kTimeTieToleranceS) continue;
          const auto prop = proposals.find(candidate.ext);
          if (prop == proposals.end() || ready < prop->second) proposals[candidate.ext] = ready;
        }
      }
      if (proposals.empty()) break;
      bool changed = false;
      for (const auto& prop : proposals) {
        const auto have = recovered_at.find(prop.first);
        if (have != recovered_at.end() && have->second <= prop.second + kTimeTieToleranceS) continue;
        recovered_at[prop.first] = prop.second;
        changed = true;
      }
      if (!changed) break;
    }
    for (const auto& item : recovered_at) {
      const int64_t missing_ext = item.first;
      const double when = item.second;
      const double loss_time = observed.count(missing_ext) ? observed.at(missing_ext) : when;
      Attempt attempt;
      attempt.technique = "fec";
      attempt.time = when;
      attempt.basis = "loss";
      double nack_time = 0;
      bool have_nack = false;
      for (const NackMessage& message : stream.nacks) {
        for (uint16_t seq : message.seqs) {
          if (!same_raw(missing_ext, seq)) continue;
          if (!have_nack || message.time < nack_time) nack_time = message.time;
          have_nack = true;
        }
      }
      if (have_nack) {
        attempt.basis = "nack";
        attempt.delay = when - nack_time;
      } else {
        attempt.delay = when - loss_time;
      }
      attempt.late = attempt.delay > options.playout_window_s + kLatenessToleranceS;
      attempts[missing_ext].push_back(attempt);
    }
  }

  flex_outcome = apply_flexfec(stream, section, flex_repairs, presence, wire, observed, hint, attempts, options);
  report.flexfec_decoded = flex_outcome.decoded;
  report.flexfec_repair_window = flex_outcome.have_repair_window;
  if (flex_outcome.have_repair_window) {
    report.flexfec_repair_window_s = static_cast<double>(flex_outcome.repair_window_us) / 1000000.0;
  }

  if (stream.opus_inband) {
    std::map<int64_t, double> lbrr_at;
    for (const StoredRtp* packet : stream.media) {
      if (packet->payload.empty()) continue;
      const uint8_t* opus = nullptr;
      size_t opus_size = 0;
      const PayloadDesc* desc = payload_desc(packet->pt);
      if (desc && desc->opus) {
        opus = packet->payload.data();
        opus_size = packet->payload.size();
      } else if (desc && desc->role == Role::Red) {
        std::vector<RedBlock> blocks;
        if (parse_red(packet->payload.data(), packet->payload.size(), blocks)) {
          for (const RedBlock& block : blocks) {
            if (!block.primary || block.length == 0) continue;
            const PayloadDesc* inner = payload_desc(block.pt);
            if (!inner || !inner->opus) continue;
            if (block.offset + block.length > packet->payload.size()) break;
            opus = packet->payload.data() + block.offset;
            opus_size = block.length;
          }
        }
      }
      if (opus == nullptr || !opus_packet_has_lbrr(opus, opus_size)) continue;
      const int64_t prev = packet->ext - 1;
      if (!wire.count(prev)) continue;
      const auto have = lbrr_at.find(prev);
      if (have != lbrr_at.end() && have->second <= packet->time) continue;
      lbrr_at[prev] = packet->time;
    }
    for (const auto& item : lbrr_at) {
      const int64_t ext = item.first;
      const double when = item.second;
      const double loss_time = observed.count(ext) ? observed.at(ext) : when;
      Attempt attempt;
      attempt.technique = "LBRR";
      attempt.time = when;
      attempt.basis = "loss";
      double nack_time = 0;
      bool have_nack = false;
      for (const NackMessage& message : stream.nacks) {
        for (uint16_t seq : message.seqs) {
          if (!same_raw(ext, seq)) continue;
          if (!have_nack || message.time < nack_time) nack_time = message.time;
          have_nack = true;
        }
      }
      if (have_nack) {
        attempt.basis = "nack";
        attempt.delay = when - nack_time;
      } else {
        attempt.delay = when - loss_time;
      }
      attempt.late = attempt.delay > options.playout_window_s + kLatenessToleranceS;
      attempts[ext].push_back(attempt);
      report.opus_inband_fec_counted = true;
    }
  }

  std::map<int64_t, Attempt> credited;
  for (auto& item : attempts) {
    std::sort(item.second.begin(), item.second.end(), [](const Attempt& left, const Attempt& right) {
      if (left.late != right.late) return !left.late;
      if (left.time != right.time) return left.time < right.time;
      const int left_rank = left.technique == "LBRR" ? 1 : 0;
      const int right_rank = right.technique == "LBRR" ? 1 : 0;
      return left_rank < right_rank;
    });
    const Attempt* chosen = nullptr;
    for (const Attempt& attempt : item.second) {
      if (!attempt.late) {
        chosen = &attempt;
        break;
      }
    }
    if (!chosen && !item.second.empty()) chosen = &item.second.front();
    if (chosen) credited[item.first] = *chosen;
  }

  for (int64_t ext : wire) {
    MitigationLoss loss;
    loss.seq = static_cast<int>(static_cast<uint16_t>(ext));
    loss.loss_time_s = observed.count(ext) ? normalized(observed[ext]) : 0;
    double nack_abs = 0;
    for (const NackMessage& message : stream.nacks) {
      for (uint16_t seq : message.seqs) {
        if (!same_raw(ext, seq)) continue;
        if (!loss.have_nack || message.time < nack_abs) nack_abs = message.time;
        loss.have_nack = true;
      }
    }
    if (loss.have_nack) loss.nack_time_s = normalized(nack_abs);
    const auto found = credited.find(ext);
    if (found != credited.end()) {
      loss.have_recovery = true;
      loss.recovery_time_s = normalized(found->second.time);
      loss.technique = found->second.technique;
      loss.basis = found->second.basis;
      loss.delay_s = found->second.delay;
      loss.late = found->second.late;
      loss.in_time = !found->second.late;
      if (loss.in_time) {
        report.recovered++;
        if (loss.technique == "rtx") report.recovered_rtx++;
        else if (loss.technique == "red") report.recovered_red++;
        else if (loss.technique == "fec" || loss.technique == "FlexFEC") report.recovered_fec++;
        else if (loss.technique == "LBRR") report.recovered_lbrr++;
      } else {
        report.late_recoveries++;
      }
      MitigationRecovery marker;
      marker.t = loss.recovery_time_s;
      marker.seq = loss.seq;
      marker.technique = loss.technique;
      marker.delay_s = loss.delay_s;
      marker.basis = loss.basis;
      marker.late = loss.late;
      report.recoveries.push_back(marker);
    }
    report.losses.push_back(loss);
  }
  report.residual_lost = report.wire_lost - report.recovered;

  if (!stream.media.empty()) {
    int64_t previous = stream.media.front()->ext;
    double previous_time = normalized(stream.media.front()->time);
    for (size_t i = 1; i < stream.media.size(); ++i) {
      const int64_t ext = stream.media[i]->ext;
      const double time = normalized(stream.media[i]->time);
      if (ext > previous + 1) {
        MitigationGap gap;
        gap.prev_t = previous_time;
        gap.t = time;
        for (int64_t seq = previous + 1; seq < ext; ++seq) {
          if (!wire.count(seq)) continue;
          gap.lost++;
          const auto found = credited.find(seq);
          if (found != credited.end() && !found->second.late) gap.recovered++;
          else if (found != credited.end() && found->second.late) gap.late++;
        }
        gap.residual = gap.lost - gap.recovered;
        if (gap.lost > 0) report.gaps.push_back(gap);
      }
      previous = ext;
      previous_time = time;
    }
  }

  struct Change {
    double t;
    int wire_delta;
    int residual_delta;
  };
  std::vector<Change> changes;
  for (const MitigationLoss& loss : report.losses) {
    changes.push_back({loss.loss_time_s, 1, 1});
    if (loss.in_time) changes.push_back({loss.recovery_time_s, 0, -1});
  }
  std::sort(changes.begin(), changes.end(), [](const Change& left, const Change& right) {
    if (left.t != right.t) return left.t < right.t;
    return left.wire_delta > right.wire_delta;
  });
  report.series.push_back({0, 0, 0});
  int wire_now = 0;
  int residual_now = 0;
  for (size_t i = 0; i < changes.size();) {
    const double time = changes[i].t;
    while (i < changes.size() && changes[i].t == time) {
      wire_now += changes[i].wire_delta;
      residual_now += changes[i].residual_delta;
      ++i;
    }
    report.series.push_back({time, static_cast<uint32_t>(std::max(wire_now, 0)),
                              static_cast<uint32_t>(std::max(residual_now, 0))});
  }

  std::ostringstream window;
  window << std::fixed << std::setprecision(0) << (options.playout_window_s * 1000.0);
  if (report.flexfec && report.flexfec_decoded) {
    std::string note =
        "FlexFEC counts a lost media packet when one repair packet protects it and exactly one protected packet is still missing. A packet recovered by RTX, RED, ULPFEC, or an earlier FlexFEC pass counts as present only when that recovery is no later than the deadline of the packet being repaired. After that recovery, the masks are tried again, so row and column repair can fill more than one loss. The Technique value is FlexFEC. A mask that still has two or more holes recovers none of them.";
    if (flex_outcome.have_repair_window) {
      note += " SDP repair-window is " + std::to_string(flex_outcome.repair_window_us / 1000) +
              " ms and is the FlexFEC lateness limit.";
    } else {
      note += " SDP has no repair-window, so FlexFEC lateness uses the playout window.";
    }
    report.notes.push_back(note);
  } else if (report.flexfec) {
    report.notes.push_back(
        "FlexFEC is signaled, but no decodable repair packet was associated with this stream, so FlexFEC is not counted as recovered.");
  }
  if (report.opus_inband_fec) {
    report.notes.push_back(
        "Opus in-band FEC is signaled by useinbandfec=1. A lost packet is recovered by LBRR when the next sequence arrives in time and the first byte of its first SILK frame has the LBRR flag set. That flag sits after the VAD flags inside the SILK frame, not in the TOC byte. LBRR is a low-bitrate copy of the previous frame, counted separately from full-fidelity FEC. The Technique value is LBRR.");
  }
  if (report.ulpfec) {
    report.notes.push_back(
        "ULPFEC counts a lost media packet when one FEC packet's mask covers it and every other sequence in that mask is known. A received packet is known. A packet recovered by RTX, RED, or another ULPFEC packet is known only when that recovery is no later than the playout deadline of the packet being repaired, the same rule FlexFEC uses with its repair-window or the playout window. The masks are tried again until no further packet can be recovered. A mask that still has two or more holes recovers none of them. The Technique value is fec.");
  }
  if (report.nack || report.rtx || report.red || report.ulpfec || report.flexfec || report.opus_inband_fec || report.wire_lost) {
    std::string late_note =
        "A recovery is late when it arrives more than " + window.str() +
        " ms after the NACK that named the sequence, or after the media packet that revealed the loss when no NACK named it. The window is an approximation of playout for audio and video, not a measured jitter buffer.";
    if (report.flexfec) {
      late_note += " FlexFEC uses the SDP repair-window instead of this window when the session provides one.";
    }
    report.notes.push_back(late_note);
  }

  std::ostringstream csv;
  csv << "Stream Key, Sequence, Loss Time (s), NACK Time (s), Recovery Time (s), Technique, Delay (s), Delay Basis, Late\n";
  for (const MitigationLoss& loss : report.losses) {
    csv << report.key << ", " << loss.seq << ", " << format_fixed(loss.loss_time_s) << ", ";
    if (loss.have_nack) csv << format_fixed(loss.nack_time_s);
    csv << ", ";
    if (loss.have_recovery) csv << format_fixed(loss.recovery_time_s);
    csv << ", " << loss.technique << ", ";
    if (loss.have_recovery) csv << format_fixed(loss.delay_s);
    csv << ", " << loss.basis << ", " << (loss.late ? 1 : 0) << "\n";
  }
  report.csv = csv.str();
}

std::string csv_header() {
  return "Stream Key, Sequence, Loss Time (s), NACK Time (s), Recovery Time (s), Technique, Delay (s), Delay Basis, Late\n";
}

}  // namespace

std::vector<MitigationReport> analyze_mitigation(const uint8_t* data, size_t size,
                                                 const std::vector<std::string>& stream_keys,
                                                 const MitigationOptions& options, std::string& error) {
  std::vector<MitigationReport> reports;
  error.clear();
  global_options_.ignore_sip_sdp_ = false;
  global_options_.ignore_port_rules_ = false;
  if (data == nullptr && size != 0) {
    error = "cannot read capture";
    return reports;
  }

  std::map<std::string, MediaSection> sections;
  std::vector<StoredRtp> packets;
  std::vector<NackMessage> nacks;
  const bool read = read_capture_buffer(data, size, [&](const CapturePacketView& view) {
    if (!error.empty() || !supported_link(view.link_type)) {
      if (!supported_link(view.link_type) && error.empty()) {
        error = "unsupported link-layer type " + std::to_string(view.link_type);
      }
      return;
    }
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(view.data), view.size, 0, view.link_type);
    if (auto sip = parsed->session_initiation_protocol()) {
      if (sip->has_sdp()) {
        try {
          parse_sdp(sip->sip_sdp(), sections);
        } catch (...) {
        }
      }
    }
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!udp || !ip) return;
    size_t payload_size = 0;
    const uint8_t* payload = udp_payload(parsed, payload_size);
    if (!payload || payload_size < 2) return;
    if (is_stun(payload, payload_size) || is_dtls(payload, payload_size)) return;
    const uint8_t version = static_cast<uint8_t>(payload[0] >> 6);
    if (version != 2) return;
    const uint8_t second = payload[1];
    const bool rtcp = second == 192 || second == 193 || second == 195 || (second >= 200 && second <= 207);
    if (rtcp) {
      parse_nack_packet(payload, payload_size, view.timestamp_seconds, nacks);
      return;
    }
    auto rtp = parsed->realtime_transport_protocol();
    if (!rtp || rtp->version() != 2) return;
    StoredRtp stored;
    stored.time = view.timestamp_seconds;
    stored.src_ip = ip->ip_address_src();
    stored.dst_ip = ip->ip_address_dst();
    stored.src_port = udp->port_src();
    stored.dst_port = udp->port_dst();
    try {
      stored.pt = std::stoi(rtp->payload_type());
      stored.ssrc = static_cast<uint32_t>(std::stoul(rtp->ssrc(), nullptr, 16));
    } catch (...) {
      return;
    }
    stored.seq = rtp->seq_num();
    stored.timestamp = rtp->timestamp();
    if (payload_size >= 12) {
      const unsigned csrc_count = payload[0] & 0x0f;
      if (payload_size >= 12u + static_cast<size_t>(csrc_count) * 4u) {
        for (unsigned i = 0; i < csrc_count; ++i) stored.csrcs.push_back(read_be32(payload + 12 + i * 4));
      }
    }
    if (rtp->payload() && rtp->payload_size() > 0) {
      stored.payload.assign(rtp->payload(), rtp->payload() + rtp->payload_size());
    }
    packets.push_back(std::move(stored));
  }, error);
  if (!read || !error.empty()) {
    if (error.empty()) error = "cannot read capture";
    return {};
  }

  std::map<uint32_t, uint32_t> rtx_to_media;
  for (const auto& item : sections) {
    for (const auto& fid : item.second.fid) rtx_to_media[fid.second] = fid.first;
  }

  auto section_for = [&](const std::string& port) -> const MediaSection* {
    const auto found = sections.find(port);
    if (found == sections.end()) return nullptr;
    return &found->second;
  };
  std::map<std::string, Unwrapper> flow_unwrap;
  std::map<std::string, Presence> presence;
  std::vector<FlexRepair> flex_repairs;
  for (const StoredRtp& packet : packets) {
    const MediaSection* section = section_for(packet.dst_port);
    const PayloadDesc* desc = nullptr;
    if (section) {
      const auto found = section->payloads.find(packet.pt);
      if (found != section->payloads.end()) desc = &found->second;
    }
    const Role role = desc ? desc->role : Role::Media;
    const std::string id = flow_id(packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port, packet.ssrc);
    const int64_t ext = flow_unwrap[id].add(packet.seq);
    Presence& slot = presence[id];
    if (role == Role::Rtx || role == Role::Ulpfec || role == Role::Flexfec) {
      const auto occupied = slot.occupied.find(ext);
      if (occupied == slot.occupied.end() || packet.time < occupied->second) slot.occupied[ext] = packet.time;
    } else {
      const auto arrived = slot.arrived.find(ext);
      if (arrived == slot.arrived.end() || packet.time < arrived->second) slot.arrived[ext] = packet.time;
      if (!slot.have) {
        slot.min_ext = ext;
        slot.max_ext = ext;
        slot.have = true;
      } else {
        slot.min_ext = std::min(slot.min_ext, ext);
        slot.max_ext = std::max(slot.max_ext, ext);
      }
    }
    if (role == Role::Flexfec && desc && desc->flex != FlexVariant::None) {
      FlexRepair repair;
      repair.time = packet.time;
      repair.repair_ssrc = packet.ssrc;
      repair.src_ip = packet.src_ip;
      repair.dst_ip = packet.dst_ip;
      repair.src_port = packet.src_port;
      repair.dst_port = packet.dst_port;
      if (desc->have_repair_window) repair.repair_window_us = desc->repair_window_us;
      if (parse_flexfec_payload(desc->flex, packet.payload.data(), packet.payload.size(), packet.csrcs, repair.groups)) {
        flex_repairs.push_back(std::move(repair));
      }
    }
  }

  std::map<std::string, StreamAcc> by_key;
  for (const std::string& key : stream_keys) {
    StreamAcc& stream = by_key[key];
    stream.key = key;
  }
  for (const StoredRtp& packet : packets) {
    const std::string key = make_rtp_stream_key(packet.src_ip, std::stoi(packet.src_port), packet.dst_ip,
                                                std::stoi(packet.dst_port), format_ssrc(packet.ssrc));
    const auto found = by_key.find(key);
    if (found == by_key.end()) continue;
    found->second.seen = true;
    found->second.ssrc = packet.ssrc;
    found->second.dst_port = packet.dst_port;
    found->second.src_ip = packet.src_ip;
    found->second.dst_ip = packet.dst_ip;
    found->second.src_port = packet.src_port;
    const auto section = sections.find(packet.dst_port);
    if (section != sections.end()) {
      const auto desc = section->second.payloads.find(packet.pt);
      if (desc != section->second.payloads.end() && desc->second.opus && desc->second.useinbandfec) {
        found->second.opus_inband = true;
      }
      for (const auto& item : section->second.payloads) {
        if (item.second.opus && item.second.useinbandfec) found->second.opus_inband = true;
      }
    }
  }

  for (const std::string& key : stream_keys) {
    StreamAcc& stream = by_key[key];
    const MediaSection* section = nullptr;
    const auto found = sections.find(stream.dst_port);
    if (found != sections.end()) section = &found->second;
    MitigationReport report;
    if (stream.seen) finish_stream(stream, section, rtx_to_media, packets, nacks, flex_repairs, presence, options, report);
    else {
      report.key = key;
      report.playout_window_s = options.playout_window_s;
      report.series.push_back({0, 0, 0});
      report.csv = csv_header();
    }
    if (report.csv.empty()) report.csv = csv_header();
    reports.push_back(std::move(report));
  }
  return reports;
}

std::string mitigation_report_json(const MitigationReport& report) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(6);
  out << "{\"playout_window_s\":" << format_fixed(report.playout_window_s);
  out << ",\"nack\":" << (report.nack ? "true" : "false");
  out << ",\"rtx\":" << (report.rtx ? "true" : "false");
  out << ",\"red\":" << (report.red ? "true" : "false");
  out << ",\"ulpfec\":" << (report.ulpfec ? "true" : "false");
  out << ",\"flexfec\":" << (report.flexfec ? "true" : "false");
  out << ",\"flexfec_decoded\":" << (report.flexfec_decoded ? "true" : "false");
  out << ",\"flexfec_repair_window\":" << (report.flexfec_repair_window ? "true" : "false");
  out << ",\"flexfec_repair_window_s\":" << format_fixed(report.flexfec_repair_window_s);
  out << ",\"opus_inband_fec\":" << (report.opus_inband_fec ? "true" : "false");
  out << ",\"opus_inband_fec_counted\":" << (report.opus_inband_fec_counted ? "true" : "false");
  out << ",\"media_packets\":" << report.media_packets;
  out << ",\"wire_lost\":" << report.wire_lost;
  out << ",\"nack_packets\":" << report.nack_packets;
  out << ",\"nack_requests\":" << report.nack_requests;
  out << ",\"rtx_received\":" << report.rtx_received;
  out << ",\"recovered_rtx\":" << report.recovered_rtx;
  out << ",\"recovered_red\":" << report.recovered_red;
  out << ",\"recovered_fec\":" << report.recovered_fec;
  out << ",\"recovered_lbrr\":" << report.recovered_lbrr;
  out << ",\"recovered\":" << report.recovered;
  out << ",\"late_recoveries\":" << report.late_recoveries;
  out << ",\"residual_lost\":" << report.residual_lost;
  out << ",\"notes\":[";
  for (size_t i = 0; i < report.notes.size(); ++i) {
    if (i) out << ",";
    out << json_escape(report.notes[i]);
  }
  out << "],\"series\":[";
  for (size_t i = 0; i < report.series.size(); ++i) {
    if (i) out << ",";
    out << "{\"t\":" << format_fixed(report.series[i].t) << ",\"wire\":" << report.series[i].wire
        << ",\"residual\":" << report.series[i].residual << "}";
  }
  out << "],\"recoveries\":[";
  for (size_t i = 0; i < report.recoveries.size(); ++i) {
    if (i) out << ",";
    const MitigationRecovery& item = report.recoveries[i];
    out << "{\"t\":" << format_fixed(item.t) << ",\"seq\":" << item.seq << ",\"technique\":" << json_escape(item.technique)
        << ",\"delay_s\":" << format_fixed(item.delay_s) << ",\"basis\":" << json_escape(item.basis)
        << ",\"late\":" << (item.late ? "true" : "false") << "}";
  }
  out << "],\"rtx_delays_s\":[";
  for (size_t i = 0; i < report.rtx_delays_s.size(); ++i) {
    if (i) out << ",";
    out << format_fixed(report.rtx_delays_s[i]);
  }
  out << "],\"gaps\":[";
  for (size_t i = 0; i < report.gaps.size(); ++i) {
    if (i) out << ",";
    const MitigationGap& gap = report.gaps[i];
    out << "{\"prev_t\":" << format_fixed(gap.prev_t) << ",\"t\":" << format_fixed(gap.t) << ",\"lost\":" << gap.lost
        << ",\"recovered\":" << gap.recovered << ",\"late\":" << gap.late << ",\"residual\":" << gap.residual << "}";
  }
  out << "]}";
  return out.str();
}

std::string mitigation_reports_json(const std::vector<MitigationReport>& reports) {
  std::ostringstream out;
  out << "{\"streams\":[";
  for (size_t i = 0; i < reports.size(); ++i) {
    if (i) out << ",";
    out << "{\"key\":" << json_escape(reports[i].key) << ",\"mitigation\":" << mitigation_report_json(reports[i]) << "}";
  }
  out << "]}";
  return out.str();
}

std::string mitigation_reports_csv(const std::vector<MitigationReport>& reports) {
  std::ostringstream out;
  out << "Stream Key, Sequence, Loss Time (s), NACK Time (s), Recovery Time (s), Technique, Delay (s), Delay Basis, Late\n";
  for (const MitigationReport& report : reports) {
    const std::string& csv = report.csv;
    const size_t newline = csv.find('\n');
    if (newline == std::string::npos) continue;
    out << csv.substr(newline + 1);
  }
  return out.str();
}
