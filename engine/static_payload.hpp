#pragma once

#include <map>
#include <string>

// Payload types with a fixed encoding in RFC 3551. detect, process, and the
// macOS pcap parser share this table. A second copy is how a CN packet beside
// PCMU used to abort the job (PR #10).
inline const std::map<std::string, std::string>& static_payload_codecs() {
  static const std::map<std::string, std::string> codecs = {
      {"0", "PCMU/8000"},
      {"2", "G721/8000"},
      {"3", "GSM/8000"},
      {"4", "G723/8000"},
      {"8", "PCMA/8000"},
      {"9", "G722/8000"},
      {"13", "CN/8000"},
      {"18", "G729/8000"},
      {"34", "H263/90000"},
  };
  return codecs;
}

inline bool lookup_static_payload_codec(const std::string& payload_type, std::string& codec) {
  const auto found = static_payload_codecs().find(payload_type);
  if (found == static_payload_codecs().end()) return false;
  codec = found->second;
  return true;
}

inline bool is_sidecar_codec(const std::string& codec) {
  return codec.rfind("CN/", 0) == 0 || codec.rfind("telephone-event/", 0) == 0;
}

inline bool is_undecoded_audio_codec(const std::string& codec) {
  return codec.rfind("EVS", 0) == 0 || codec.rfind("EVRC", 0) == 0;
}

// PCM and WAV written for Opus are one channel. opus/48000/2 is the usual
// rtpmap, and using that 2 as the file's channel count plays the mono samples
// at twice their real duration.
inline int decoded_pcm_channels(const std::string& codec, int negotiated) {
  if (codec.find("opus") != std::string::npos) return 1;
  return negotiated > 0 ? negotiated : 1;
}
