#pragma once

#include <cstdint>
#include <string>

// RFC 6716 section 3.1 TOC byte, and the per-packet CSV columns derived from it.
//
// The byte is config (5 bits), stereo flag, then the frame-count code:
//
//        0 1 2 3 4 5 6 7
//       +-+-+-+-+-+-+-+-+
//       | config  |s| c |
//       +-+-+-+-+-+-+-+-+
//
// config selects the coding mode, audio bandwidth, and the duration of one
// frame (RFC 6716 Table 2). The stereo bit is this packet's channel count and
// can change from packet to packet. The frame-count code is not a column: a
// packet that carries several frames still reports the duration of one frame.
//
// These columns are appended to a stream's CSV only when opus_toc_csv_enabled
// is true. That is an Opus codec whose payload is in the clear. SDP marks a
// port encrypted when its m= line uses RTP/SAVP (including RTP/SAVPF). This
// tool does not decrypt SRTP, so an encrypted stream does not get the columns
// at all. Callers leave non-Opus CSVs unchanged.

struct OpusToc {
  const char* mode;  // "SILK", "hybrid", or "CELT"
  const char* bandwidth;  // "NB", "MB", "WB", "SWB", or "FB"
  int sample_rate_hz;  // effective audio rate: 8000, 12000, 16000, 24000, or 48000
  int frame_duration_tenths_ms;  // 25 is 2.5 ms; every other TOC duration is a whole number of ms
  int channels;  // 1 or 2
};

// Inserted after "Average Bitrate (kbps)" and before the RFC2833 columns.
inline constexpr char kOpusTocCsvHeader[] =
    ", Opus Coding Mode, Opus Bandwidth, Opus Sample Rate (Hz), Opus Frame Duration (ms), Opus Channels";

// Five empty fields, each followed by a comma, so a row stays aligned when a
// clear Opus stream has a packet that is not an Opus payload.
inline constexpr char kOpusTocCsvEmpty[] = ",,,,,";

inline bool opus_toc_csv_enabled(const std::string& codec, bool payload_encrypted) {
  return !payload_encrypted && codec.find("opus") != std::string::npos;
}

inline bool parse_opus_toc(uint8_t toc, OpusToc& info) {
  struct Config {
    const char* mode;
    const char* bandwidth;
    int sample_rate_hz;
    int frame_duration_tenths_ms;
  };
  // RFC 6716 section 3.1. Index is the 5-bit config number.
  static constexpr Config kConfigs[32] = {
      {"SILK", "NB", 8000, 100},  {"SILK", "NB", 8000, 200},  {"SILK", "NB", 8000, 400},  {"SILK", "NB", 8000, 600},
      {"SILK", "MB", 12000, 100}, {"SILK", "MB", 12000, 200}, {"SILK", "MB", 12000, 400}, {"SILK", "MB", 12000, 600},
      {"SILK", "WB", 16000, 100}, {"SILK", "WB", 16000, 200}, {"SILK", "WB", 16000, 400}, {"SILK", "WB", 16000, 600},
      {"hybrid", "SWB", 24000, 100}, {"hybrid", "SWB", 24000, 200},
      {"hybrid", "FB", 48000, 100},  {"hybrid", "FB", 48000, 200},
      {"CELT", "NB", 8000, 25},  {"CELT", "NB", 8000, 50},  {"CELT", "NB", 8000, 100},  {"CELT", "NB", 8000, 200},
      {"CELT", "WB", 16000, 25}, {"CELT", "WB", 16000, 50}, {"CELT", "WB", 16000, 100}, {"CELT", "WB", 16000, 200},
      {"CELT", "SWB", 24000, 25}, {"CELT", "SWB", 24000, 50}, {"CELT", "SWB", 24000, 100}, {"CELT", "SWB", 24000, 200},
      {"CELT", "FB", 48000, 25}, {"CELT", "FB", 48000, 50}, {"CELT", "FB", 48000, 100}, {"CELT", "FB", 48000, 200},
  };
  const Config& row = kConfigs[toc >> 3];
  info.mode = row.mode;
  info.bandwidth = row.bandwidth;
  info.sample_rate_hz = row.sample_rate_hz;
  info.frame_duration_tenths_ms = row.frame_duration_tenths_ms;
  info.channels = (toc & 0x04) ? 2 : 1;
  return true;
}

inline std::string format_opus_frame_ms(int tenths) {
  if (tenths % 10 == 0) return std::to_string(tenths / 10);
  return std::to_string(tenths / 10) + "." + std::to_string(tenths % 10);
}

// Fields for one packet, each followed by a comma. Empty when the payload has
// no TOC byte. Does not decide whether the stream's CSV has these columns.
inline std::string opus_toc_csv_fields(const uint8_t* payload, int payload_size) {
  if (payload == nullptr || payload_size < 1) return kOpusTocCsvEmpty;
  OpusToc toc;
  parse_opus_toc(payload[0], toc);
  std::string fields;
  fields += toc.mode;
  fields += ',';
  fields += toc.bandwidth;
  fields += ',';
  fields += std::to_string(toc.sample_rate_hz);
  fields += ',';
  fields += format_opus_frame_ms(toc.frame_duration_tenths_ms);
  fields += ',';
  fields += std::to_string(toc.channels);
  fields += ',';
  return fields;
}

// Samples at the 48 kHz RTP clock for one clear Opus packet. Every frame in
// the packet has the TOC duration (RFC 6716 section 3.2). The native decoder
// writes that many mono samples, and the CSV's normalized-sum column uses the
// count from the previous packet. Zero when a code-3 packet is too short to
// carry its frame count. The Opus packet limit is 120 ms (5760 samples).
inline unsigned opus_packet_rtp_samples(const uint8_t* payload, int payload_size) {
  if (payload == nullptr || payload_size < 1) return 0;
  OpusToc toc;
  parse_opus_toc(payload[0], toc);
  const unsigned code = payload[0] & 0x03u;
  unsigned frames = 1;
  if (code == 1 || code == 2) {
    frames = 2;
  } else if (code == 3) {
    if (payload_size < 2) return 0;
    frames = static_cast<unsigned>(payload[1] & 0x3F);
    if (frames == 0) return 0;
  }
  const unsigned per_frame = static_cast<unsigned>(toc.frame_duration_tenths_ms) * 48u / 10u;
  const unsigned samples = frames * per_frame;
  return samples > 5760u ? 5760u : samples;
}
