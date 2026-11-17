#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

// Minimal classic-pcap and pcapng reader for the WebAssembly build, where
// libpcap is not available. The native tools keep using libpcap.

struct CapturePacketView {
  double timestamp_seconds = 0;
  int link_type = 0;
  const uint8_t* data = nullptr;
  size_t size = 0;
};

// Calls `on_packet` once per packet. Returns false and sets `error` on a
// truncated or unrecognized file. `on_packet` may not retain `data`.
bool read_capture_buffer(const uint8_t* bytes, size_t size,
                         const std::function<void(const CapturePacketView&)>& on_packet,
                         std::string& error);
