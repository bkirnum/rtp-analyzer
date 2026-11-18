#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Decode one selected audio stream to a 16-bit WAV.
// PCMU and PCMA use the linear PCM already produced from the G.711 tables,
// so those samples stay identical to native rtp_process. Other audio codecs
// go through the slim LGPL FFmpeg build. Video returns an empty result.
// EVS, EVRC, and other codecs FFmpeg does not ship set status "unsupported".

struct AudioWav {
  std::string status;
  std::string message;
  std::string name;
  std::vector<uint8_t> bytes;
  int sample_rate = 0;
  int channels = 0;
};

AudioWav decode_stream_wav(const std::string& codec, const std::string& media_kind,
                           const std::string& filename_stem,
                           const std::vector<std::vector<uint8_t>>& payloads,
                           const std::vector<uint8_t>& g711_pcm, int g711_rate, int g711_channels);
