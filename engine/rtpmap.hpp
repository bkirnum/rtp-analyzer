#pragma once

#include <string>

// RFC 4566 rtpmap encoding:
//   <encoding name>/<clock rate>[/<encoding parameters>]
// The clock rate is always the second field. The optional third field is
// encoding parameters (for audio, the channel count), not another clock.

struct RtpmapEncoding {
  std::string name;
  int clock_rate = 0;
  std::string parameters;
};

inline bool parse_rtpmap_encoding(const std::string& text, RtpmapEncoding& out) {
  out = RtpmapEncoding{};
  std::string fields[3];
  int count = 0;
  std::string current;
  for (char ch : text) {
    if (ch == '/' && count < 2) {
      fields[count++] = current;
      current.clear();
    } else {
      current.push_back(ch);
    }
  }
  fields[count++] = current;
  if (count < 2 || fields[0].empty() || fields[1].empty()) return false;
  try {
    size_t used = 0;
    const int rate = std::stoi(fields[1], &used);
    if (used != fields[1].size()) return false;
    out.name = fields[0];
    out.clock_rate = rate;
    if (count == 3) out.parameters = fields[2];
    return true;
  } catch (...) {
    return false;
  }
}

inline int rtpmap_clock_rate(const std::string& text) {
  RtpmapEncoding parsed;
  if (!parse_rtpmap_encoding(text, parsed)) return 0;
  return parsed.clock_rate;
}

inline std::string rtpmap_with_parameters(const std::string& codec, const std::string& parameters) {
  if (codec.empty() || parameters.empty()) return codec;
  return codec + "/" + parameters;
}
