#include "pcap_file.hpp"

#include <cstring>
#include <vector>

namespace {

uint16_t read_u16(const uint8_t* p, bool swap) {
  uint16_t value;
  std::memcpy(&value, p, 2);
  if (swap) value = static_cast<uint16_t>((value >> 8) | (value << 8));
  return value;
}

uint32_t read_u32(const uint8_t* p, bool swap) {
  uint32_t value;
  std::memcpy(&value, p, 4);
  if (swap) {
    value = ((value & 0x000000ffu) << 24) | ((value & 0x0000ff00u) << 8) |
            ((value & 0x00ff0000u) >> 8) | ((value & 0xff000000u) >> 24);
  }
  return value;
}

bool read_classic(const uint8_t* bytes, size_t size, bool swap, bool nanoseconds,
                  const std::function<void(const CapturePacketView&)>& on_packet, std::string& error) {
  if (size < 24) {
    error = "pcap file is too small";
    return false;
  }
  const int link_type = static_cast<int>(read_u32(bytes + 20, swap));
  size_t offset = 24;
  while (offset + 16 <= size) {
    const uint32_t ts_sec = read_u32(bytes + offset, swap);
    const uint32_t ts_frac = read_u32(bytes + offset + 4, swap);
    const uint32_t captured = read_u32(bytes + offset + 8, swap);
    const uint32_t original = read_u32(bytes + offset + 12, swap);
    offset += 16;
    if (offset + captured > size) {
      error = "pcap packet extends past the end of the file";
      return false;
    }
    const uint32_t use = captured <= original ? captured : original;
    CapturePacketView packet;
    packet.timestamp_seconds = static_cast<double>(ts_sec) +
        static_cast<double>(ts_frac) / (nanoseconds ? 1000000000.0 : 1000000.0);
    packet.link_type = link_type;
    packet.data = bytes + offset;
    packet.size = use;
    on_packet(packet);
    offset += captured;
  }
  return true;
}

size_t padded(size_t length) { return (length + 3u) & ~size_t{3}; }

bool read_pcapng(const uint8_t* bytes, size_t size,
                 const std::function<void(const CapturePacketView&)>& on_packet, std::string& error) {
  if (size < 28) {
    error = "pcapng file is too small";
    return false;
  }
  bool swap = false;
  std::vector<int> link_types;
  std::vector<double> ticks_per_second;
  size_t offset = 0;
  while (offset + 12 <= size) {
    const uint32_t raw_type = read_u32(bytes + offset, false);
    if (raw_type == 0x0A0D0D0Au) {
      const uint32_t length_le = read_u32(bytes + offset + 4, false);
      swap = length_le > 0x00ffffffu;
      const uint32_t block_length = read_u32(bytes + offset + 4, swap);
      if (block_length < 28 || offset + block_length > size) {
        error = "pcapng section header is truncated";
        return false;
      }
      const uint32_t order = read_u32(bytes + offset + 8, swap);
      if (order != 0x1A2B3C4Du) {
        error = "pcapng byte-order magic is not recognized";
        return false;
      }
      link_types.clear();
      ticks_per_second.clear();
      offset += block_length;
      continue;
    }
    const uint32_t block_type = read_u32(bytes + offset, swap);
    const uint32_t block_length = read_u32(bytes + offset + 4, swap);
    if (block_length < 12 || offset + block_length > size) {
      error = "pcapng block is truncated";
      return false;
    }
    const uint8_t* body = bytes + offset + 8;
    const size_t body_size = block_length - 12;
    if (block_type == 0x00000001u) {
      if (body_size < 8) {
        error = "pcapng interface block is truncated";
        return false;
      }
      link_types.push_back(static_cast<int>(read_u16(body, swap)));
      double ticks = 1000000.0;
      size_t opt = 8;
      while (opt + 4 <= body_size) {
        const uint16_t code = read_u16(body + opt, swap);
        const uint16_t length = read_u16(body + opt + 2, swap);
        if (code == 0) break;
        if (code == 9 && length >= 1 && opt + 4 < body_size) {
          const uint8_t resol = body[opt + 4];
          if (resol & 0x80) {
            ticks = static_cast<double>(1u << (resol & 0x7f));
          } else {
            ticks = 1.0;
            for (uint8_t i = 0; i < (resol & 0x7f); ++i) ticks *= 10.0;
          }
        }
        opt += 4 + padded(length);
      }
      ticks_per_second.push_back(ticks == 0.0 ? 1000000.0 : ticks);
    } else if (block_type == 0x00000006u) {
      if (body_size < 20) {
        error = "pcapng packet block is truncated";
        return false;
      }
      const uint32_t interface_id = read_u32(body, swap);
      const uint32_t ts_high = read_u32(body + 4, swap);
      const uint32_t ts_low = read_u32(body + 8, swap);
      const uint32_t captured = read_u32(body + 12, swap);
      if (20u + captured > body_size) {
        error = "pcapng packet extends past its block";
        return false;
      }
      const double scale = interface_id < ticks_per_second.size() ? ticks_per_second[interface_id] : 1000000.0;
      const int link = interface_id < link_types.size() ? link_types[interface_id] : 1;
      const uint64_t ticks = (static_cast<uint64_t>(ts_high) << 32) | ts_low;
      CapturePacketView packet;
      packet.timestamp_seconds = static_cast<double>(ticks) / scale;
      packet.link_type = link;
      packet.data = body + 20;
      packet.size = captured;
      on_packet(packet);
    }
    offset += block_length;
  }
  return true;
}

}  // namespace

bool read_capture_buffer(const uint8_t* bytes, size_t size,
                         const std::function<void(const CapturePacketView&)>& on_packet,
                         std::string& error) {
  if (bytes == nullptr || size < 4) {
    error = "capture is empty";
    return false;
  }
  const uint32_t magic = read_u32(bytes, false);
  if (magic == 0x0A0D0D0Au) return read_pcapng(bytes, size, on_packet, error);
  if (magic == 0xa1b2c3d4u) return read_classic(bytes, size, false, false, on_packet, error);
  if (magic == 0xd4c3b2a1u) return read_classic(bytes, size, true, false, on_packet, error);
  if (magic == 0xa1b23c4du) return read_classic(bytes, size, false, true, on_packet, error);
  if (magic == 0x4d3cb2a1u) return read_classic(bytes, size, true, true, on_packet, error);
  error = "not a classic pcap or pcapng file";
  return false;
}
